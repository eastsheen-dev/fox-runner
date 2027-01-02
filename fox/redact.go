package fox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// RedactMode controls how sensitive headers, cookies, body fields, variables,
// and error messages are sanitized before logging or writing reports.
type RedactMode string

const (
	// RedactOff disables redaction (default fast-path; zero overhead).
	RedactOff RedactMode = "off"
	// RedactMask partially masks sensitive values and appends a deterministic length+sha256 tag.
	RedactMask RedactMode = "mask"
	// RedactStrict replaces sensitive values entirely with [REDACTED len=N sha256:8hex].
	RedactStrict RedactMode = "strict"
)

// ParseRedactSpec parses a CLI/env/config redact specification such as
// "off", "mask", "strict", "mask,pii", or "strict,pii".
func ParseRedactSpec(spec string) (RedactMode, bool, error) {
	trimmed := strings.ToLower(strings.TrimSpace(spec))
	if trimmed == "" || trimmed == "off" || trimmed == "false" || trimmed == "none" {
		return RedactOff, false, nil
	}
	parts := strings.Split(trimmed, ",")
	mode := RedactOff
	pii := false
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			continue
		}
		switch tok {
		case "off", "none":
			mode = RedactOff
		case "mask":
			mode = RedactMask
		case "strict":
			mode = RedactStrict
		case "pii":
			pii = true
		default:
			return RedactOff, false, newFoxErrf(ErrConfig, "", "invalid redact mode %q (expected off, mask, strict, mask,pii, or strict,pii)", spec)
		}
	}
	if mode == RedactOff && pii {
		mode = RedactMask
	}
	return mode, pii, nil
}

var (
	cnMobileRe = regexp.MustCompile(`1[3-9]\d{9}`)

	sensitiveExactWords = map[string]bool{
		"password":      true,
		"passwords":     true,
		"passwd":        true,
		"pwd":           true,
		"secret":        true,
		"secrets":       true,
		"token":         true,
		"cookie":        true,
		"cookies":       true,
		"authorization": true,
		"auth":          true,
		"credential":    true,
		"credentials":   true,
		"vcode":         true,
		"vcodes":        true,
		"otp":           true,
		"pin":           true,
		"jwt":           true,
		"sessionid":     true,
		"signature":     true,
		"signatures":    true,
		"sign":          true,
		"apikey":        true,
		"apikeys":       true,
		"accesskey":     true,
		"accesskeys":    true,
		"secretkey":     true,
		"secretkeys":    true,
		"privatekey":    true,
		"privatekeys":   true,
		"clientsecret":  true,
		"clientsecrets": true,
		"csrf":          true,
		"xsrf":          true,
	}

	llmTokenCountPrefixes = map[string]bool{
		"prompt":     true,
		"completion": true,
		"total":      true,
		"input":      true,
		"output":     true,
		"max":        true,
		"min":        true,
		"num":        true,
		"cached":     true,
		"reasoning":  true,
	}
)

// splitIdentifierTokens splits snake_case, kebab-case, dot.case, and camelCase
// keys into lowercase word tokens so words like "sign" or "auth" never
// false-match domain fields like "signal", "assign", "designName", or "author".
func splitIdentifierTokens(key string) []string {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	runes := []rune(key)
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	return tokens
}

func isSensitiveName(name string) bool {
	return isBuiltInSensitiveKey(name)
}

// isBuiltInSensitiveKey reports whether key matches built-in sensitive token
// rules using strict word-boundary matching.
func isBuiltInSensitiveKey(key string) bool {
	tokens := splitIdentifierTokens(key)
	for i, tok := range tokens {
		if sensitiveExactWords[tok] {
			return true
		}
		if tok == "tokens" && (i == 0 || !llmTokenCountPrefixes[tokens[i-1]]) {
			return true
		}
		if i+1 < len(tokens) {
			next := tokens[i+1]
			switch {
			case tok == "set" && (next == "cookie" || next == "cookies"):
				return true
			case (tok == "api" || tok == "subscription" || tok == "access" || tok == "private" || tok == "secret" || tok == "session") && (next == "key" || next == "keys"):
				return true
			case tok == "client" && (next == "secret" || next == "secrets"):
				return true
			case (tok == "verify" || tok == "sms") && (next == "code" || next == "codes"):
				return true
			}
		}
	}
	return false
}

// Redactor sanitizes sensitive values across HTTP records, variables, logs, and reports.
type Redactor struct {
	mode                RedactMode
	pii                 bool
	mu                  sync.RWMutex
	extraKeys           map[string]bool
	aliasValues         map[string]string
	rowAliases          *strings.Replacer
	secrets             map[string]bool
	credentials         map[string]bool
	mapKeySecrets       map[string]bool
	mapKeyReplacer      *strings.Replacer
	mapKeyReplacerDirty bool
	harvestIncomplete   bool
}

// NewRedactor creates a Redactor with the requested mode, PII flag, and optional extra key names.
func NewRedactor(mode RedactMode, pii bool, extraKeys ...string) *Redactor {
	if mode == "" {
		mode = RedactOff
	}
	r := &Redactor{
		mode:          mode,
		pii:           pii,
		extraKeys:     make(map[string]bool, len(extraKeys)),
		secrets:       make(map[string]bool),
		credentials:   make(map[string]bool),
		mapKeySecrets: make(map[string]bool),
	}
	for _, k := range extraKeys {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" {
			r.extraKeys[k] = true
		}
	}
	return r
}

// IsOff reports whether redaction is disabled.
func (r *Redactor) IsOff() bool {
	return r == nil || r.mode == RedactOff
}

// Mode returns the effective RedactMode ("off", "mask", or "strict").
func (r *Redactor) Mode() RedactMode {
	if r == nil || r.mode == "" {
		return RedactOff
	}
	return r.mode
}

// PII reports whether CN mobile PII masking is active.
func (r *Redactor) PII() bool {
	return r != nil && r.pii
}

// CloneWith creates a case-scoped child Redactor inheriting extra keys and
// discovered secrets without mutating the parent Redactor across suite cases.
func (r *Redactor) CloneWith(modeOverride RedactMode, piiOverride *bool, extraKeys ...string) *Redactor {
	mode := RedactOff
	pii := false
	if r != nil {
		mode = r.mode
		pii = r.pii
	}
	if modeOverride != "" {
		mode = modeOverride
	}
	if piiOverride != nil {
		pii = *piiOverride
	}
	child := NewRedactor(mode, pii, extraKeys...)
	if r != nil {
		r.mu.RLock()
		child.rowAliases = r.rowAliases
		if len(r.aliasValues) > 0 {
			child.aliasValues = make(map[string]string, len(r.aliasValues))
			for k, v := range r.aliasValues {
				child.aliasValues[k] = v
			}
		}
		for k := range r.extraKeys {
			child.extraKeys[k] = true
		}
		for s := range r.secrets {
			child.secrets[s] = true
		}
		for c := range r.credentials {
			child.credentials[c] = true
		}
		for mk := range r.mapKeySecrets {
			if child.mapKeySecrets == nil {
				child.mapKeySecrets = make(map[string]bool, len(r.mapKeySecrets))
			}
			child.mapKeySecrets[mk] = true
			child.mapKeyReplacerDirty = true
		}
		child.harvestIncomplete = r.harvestIncomplete
		r.mu.RUnlock()
	}
	return child
}

func (r *Redactor) markHarvestIncomplete() {
	if r == nil || r.IsOff() {
		return
	}
	r.mu.Lock()
	r.harvestIncomplete = true
	r.mu.Unlock()
}

func (r *Redactor) isHarvestIncomplete() bool {
	if r == nil || r.IsOff() {
		return false
	}
	r.mu.RLock()
	v := r.harvestIncomplete
	r.mu.RUnlock()
	return v
}

// AddSensitiveKeys registers case-level sensitive variable/field names.
func (r *Redactor) AddSensitiveKeys(keys ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	for _, k := range keys {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" {
			r.extraKeys[k] = true
		}
	}
	r.mu.Unlock()
}

// IsSensitiveKey checks whether key is considered sensitive under built-in
// word-boundary rules or explicit SensitiveVars.
func (r *Redactor) IsSensitiveKey(key string) bool {
	raw := strings.TrimSpace(key)
	if raw == "" {
		return false
	}
	if isBuiltInSensitiveKey(raw) {
		return true
	}
	if r == nil {
		return false
	}
	t := strings.ToLower(raw)
	trimmed := strings.Trim(t, "_")
	r.mu.RLock()
	ok := r.extraKeys[t] || (trimmed != "" && r.extraKeys[trimmed])
	r.mu.RUnlock()
	return ok
}

// TrackSecret records a known sensitive runtime string for free-text scrubbing.
// Short (< 12 chars) or pure-digit values (such as 6-digit vcodes) are excluded
// from global substring replacement so timestamps and IDs are never corrupted.
func (r *Redactor) TrackSecret(val string) {
	if r.IsOff() {
		return
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	r.TrackMapKeySecret(val)
	if len(val) < 12 || isPureDigits(val) {
		return
	}
	r.mu.Lock()
	r.secrets[val] = true
	r.mu.Unlock()
}

// isAlreadyMaskedLiteral guards against harvesting an already-redacted
// Fox-generated placeholder string during offline re-redaction passes, while
// never misclassifying real credentials that happen to contain asterisks
// (such as "ki****wi" or "******").
func isAlreadyMaskedLiteral(s string) bool {
	if s == "" {
		return false
	}
	if alreadyStrictRe.MatchString(s) {
		return true
	}
	switch s {
	case "[REDACTED]", "[<redacted>]", "[<redacted-key>]", "[<redacted-path>]", "[<dict-key>]":
		return true
	}
	if spans := findMaskTagSpans(s); len(spans) == 1 && spans[0].start == 0 && spans[0].end == len(s) {
		return true
	}
	return false
}

func isCompositeMapKeySubCandidate(s string) bool {
	if len(s) < 4 {
		return false
	}
	switch strings.ToLower(s) {
	case "true", "false", "null":
		return false
	}
	return true
}

// TrackMapKeySecret records a confirmed sensitive/identity string for JSON
// object key masking in RedactMask / RedactStrict reports:
//   - Exact JSON map-key match applies to ALL non-empty values (including short
//     digits like "123" and literal-like strings such as "true"/"false"/"null").
//   - Controlled composite map-key substring match applies only to >= 4-char
//     non-boolean/null tokens without enabling global free-text scrubbing.
func (r *Redactor) TrackMapKeySecret(val string) {
	if r == nil || r.IsOff() {
		return
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isAlreadyMaskedLiteral(trimmed) {
		return
	}
	r.mu.Lock()
	if r.mapKeySecrets == nil {
		r.mapKeySecrets = make(map[string]bool)
	}
	if !r.mapKeySecrets[trimmed] {
		r.mapKeySecrets[trimmed] = true
		if isCompositeMapKeySubCandidate(trimmed) {
			r.mapKeyReplacerDirty = true
		}
	}
	if val != trimmed && !isAlreadyMaskedLiteral(val) {
		r.mapKeySecrets[val] = true
	}
	r.mu.Unlock()
}

func isShortStructuredTokenCandidate(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || len(trimmed) >= 4 || isAlreadyMaskedLiteral(trimmed) {
		return false
	}
	switch strings.ToLower(trimmed) {
	case "true", "false", "null":
		return false
	}
	return true
}

// ContainsStructuredTokenSecret reports whether label matches any token in
// shortSecrets either exactly or along non-alphanumeric identifier boundaries
// (such as '_', '-', '.', '/', space, or start/end, e.g. "file_123", "id_123.txt",
// "file_abc") without matching embedded substrings inside normal identifiers
// like "sha256", "utf8", "table", or "id_1234.txt".
func ContainsStructuredTokenSecret(label string, shortSecrets []string) bool {
	if label == "" || len(shortSecrets) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(label)
	for _, tok := range shortSecrets {
		if tok == "" {
			continue
		}
		if label == tok || trimmed == tok {
			return true
		}
		cur := 0
		for cur < len(label) {
			idx := strings.Index(label[cur:], tok)
			if idx < 0 {
				break
			}
			pos := cur + idx
			end := pos + len(tok)
			leftOK := true
			rightOK := true
			if pos > 0 {
				prev, _ := utf8.DecodeLastRuneInString(label[:pos])
				leftOK = !isUnicodeAlnum(prev)
			}
			if end < len(label) {
				next, _ := utf8.DecodeRuneInString(label[end:])
				rightOK = !isUnicodeAlnum(next)
			}
			if leftOK && rightOK {
				return true
			}
			cur = pos + 1
		}
	}
	return false
}

func (r *Redactor) collectShortStructuredSecrets() []string {
	if r == nil || r.IsOff() {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.mapKeySecrets) == 0 && len(r.credentials) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, src := range []map[string]bool{r.mapKeySecrets, r.credentials} {
		for k := range src {
			t := strings.TrimSpace(k)
			if isShortStructuredTokenCandidate(t) && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return out
}

func (r *Redactor) matchesMapKeySecret(val string) bool {
	if r == nil || val == "" {
		return false
	}
	trimmed := strings.TrimSpace(val)
	r.mu.RLock()
	if r.mapKeySecrets[val] || r.mapKeySecrets[trimmed] {
		r.mu.RUnlock()
		return true
	}
	needCompile := r.mapKeyReplacerDirty
	repl := r.mapKeyReplacer
	r.mu.RUnlock()

	if needCompile {
		r.mu.Lock()
		if r.mapKeyReplacerDirty {
			subs := make([]string, 0, len(r.mapKeySecrets))
			for mk := range r.mapKeySecrets {
				if isCompositeMapKeySubCandidate(mk) {
					subs = append(subs, mk)
				}
			}
			slices.SortFunc(subs, func(a, b string) int {
				if len(a) != len(b) {
					return len(b) - len(a)
				}
				return strings.Compare(a, b)
			})
			if len(subs) == 0 {
				r.mapKeyReplacer = nil
			} else {
				pairs := make([]string, 0, len(subs)*2)
				for _, s := range subs {
					pairs = append(pairs, s, "")
				}
				r.mapKeyReplacer = strings.NewReplacer(pairs...)
			}
			r.mapKeyReplacerDirty = false
		}
		repl = r.mapKeyReplacer
		r.mu.Unlock()
	}
	if repl != nil && len(repl.Replace(val)) != len(val) {
		return true
	}
	if short := r.collectShortStructuredSecrets(); len(short) > 0 && ContainsStructuredTokenSecret(val, short) {
		return true
	}
	return false
}

// TrackCredential records an explicit framework-managed credential (such as an AI
// provider api_key or platform callback token) even when shorter than 12 characters
// or composed of pure digits, and even while RedactOff is active so cross-origin
// redirect guards can still strip custom headers carrying that credential.
func (r *Redactor) TrackCredential(val string) {
	if r == nil {
		return
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	r.mu.Lock()
	r.credentials[val] = true
	r.mu.Unlock()
}

// mergeTrackedSecretsFrom propagates runtime-discovered secrets, explicit
// credentials, and map-key/identity literals from a child sub-case Redactor
// back into the parent Redactor without copying sub-case-only extraKeys.
func (r *Redactor) mergeTrackedSecretsFrom(src *Redactor) {
	if r == nil || src == nil || r == src {
		return
	}
	src.mu.RLock()
	creds := make([]string, 0, len(src.credentials))
	for c := range src.credentials {
		creds = append(creds, c)
	}
	secs := make([]string, 0, len(src.secrets))
	for s := range src.secrets {
		secs = append(secs, s)
	}
	mks := make([]string, 0, len(src.mapKeySecrets))
	for mk := range src.mapKeySecrets {
		mks = append(mks, mk)
	}
	incomplete := src.harvestIncomplete
	src.mu.RUnlock()

	if incomplete {
		r.markHarvestIncomplete()
	}

	for _, c := range creds {
		r.TrackCredential(c)
	}
	if r.IsOff() {
		return
	}
	for _, s := range secs {
		r.TrackSecret(s)
	}
	for _, mk := range mks {
		r.TrackMapKeySecret(mk)
	}
}

func goQuotedInnerEscape(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	q := strconv.Quote(s)
	if len(q) < 2 {
		return "", false
	}
	inner := q[1 : len(q)-1]
	if inner == s {
		return "", false
	}
	return inner, true
}

func goQuotedInnerValue(s string) string {
	q := strconv.Quote(s)
	if len(q) >= 2 {
		return q[1 : len(q)-1]
	}
	return s
}

// ContainsTrackedSecret reports whether s contains any tracked runtime secret or
// explicit credential (raw, URL-query-escaped, or Go-quote-escaped).
func (r *Redactor) ContainsTrackedSecret(s string) bool {
	if r == nil || s == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return containsSecretValue(s, r.credentials) || containsSecretValue(s, r.secrets)
}

func containsSecretValue(s string, values map[string]bool) bool {
	for value := range values {
		if strings.Contains(s, value) {
			return true
		}
		if esc := url.QueryEscape(value); esc != value && strings.Contains(s, esc) {
			return true
		}
		if qInner, ok := goQuotedInnerEscape(value); ok && strings.Contains(s, qInner) {
			return true
		}
	}
	return false
}

// safeCause avoids retaining a provider's echoed credential in an unwrap
// chain. Keep cancellation and deadline sentinels available to errors.Is.
func (r *Redactor) safeCause(err error) error {
	if err == nil {
		return nil
	}
	raw := err.Error()
	r.mu.RLock()
	exposed := containsSecretValue(raw, r.credentials) || containsSecretValue(raw, r.secrets) || containsSecretValue(raw, r.mapKeySecrets)
	r.mu.RUnlock()
	if !exposed {
		return err
	}
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func (r *Redactor) scrubLogText(msg string) string {
	if !r.IsOff() {
		return r.scrubDiagnosticText(msg)
	}
	if r != nil {
		r.mu.RLock()
		for key := range r.credentials {
			msg = scrubAISecretText(key, msg)
		}
		r.mu.RUnlock()
	}
	return msg
}

func (r *Redactor) isExactCredential(s string) bool {
	if r == nil || s == "" {
		return false
	}
	trimmed := strings.TrimSpace(s)
	r.mu.RLock()
	ok := r.credentials[s] || (trimmed != "" && r.credentials[trimmed])
	r.mu.RUnlock()
	return ok
}

// ObserveMap registers values of sensitive keys inside vars (including nested
// maps/slices, guarded against reference cycles) into the secret tracker.
func (r *Redactor) ObserveMap(vars map[string]any) {
	if r.IsOff() || len(vars) == 0 {
		return
	}
	visited := make(map[uintptr]bool)
	r.observeMapVisited(vars, visited)
}

func (r *Redactor) observeMapVisited(vars map[string]any, visited map[uintptr]bool) {
	ptr := reflect.ValueOf(vars).Pointer()
	if ptr != 0 {
		if visited[ptr] {
			return
		}
		visited[ptr] = true
	}
	for k, v := range vars {
		sens := r.IsSensitiveKey(k)
		switch sub := v.(type) {
		case map[string]any:
			r.observeMapVisited(sub, visited)
		case map[string]string:
			for sk, sv := range sub {
				if sens || r.IsSensitiveKey(sk) {
					r.TrackSecret(sv)
				}
			}
		case []any:
			r.observeSliceVisited(sub, sens, visited)
		case []string:
			if sens {
				for _, sv := range sub {
					r.TrackSecret(sv)
				}
			}
		default:
			if sens {
				r.TrackSecret(formatScalar(v))
			}
		}
	}
}

func (r *Redactor) observeSliceVisited(items []any, parentSensitive bool, visited map[uintptr]bool) {
	if len(items) == 0 {
		return
	}
	ptr := reflect.ValueOf(items).Pointer()
	if ptr != 0 {
		if visited[ptr] {
			return
		}
		visited[ptr] = true
	}
	for _, item := range items {
		switch sub := item.(type) {
		case map[string]any:
			r.observeMapVisited(sub, visited)
		case map[string]string:
			for sk, sv := range sub {
				if parentSensitive || r.IsSensitiveKey(sk) {
					r.TrackSecret(sv)
				}
			}
		case []any:
			r.observeSliceVisited(sub, parentSensitive, visited)
		default:
			if parentSensitive {
				r.TrackSecret(formatScalar(item))
			}
		}
	}
}

func isPureDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func shortSHA256Hex8(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// redactModeRank orders redaction strength: off < mask < strict.
func redactModeRank(mode RedactMode) int {
	switch mode {
	case RedactStrict:
		return 2
	case RedactMask:
		return 1
	default:
		return 0
	}
}

// clampRedactMode returns floor if mode is weaker than floor.
func clampRedactMode(mode, floor RedactMode) RedactMode {
	if redactModeRank(mode) < redactModeRank(floor) {
		return floor
	}
	return mode
}

var (
	alreadyStrictRe = regexp.MustCompile(`^\[REDACTED len=\d+ sha256:[0-9a-f]{8}\]$`)
	strictTagInText = regexp.MustCompile(`\[REDACTED len=\d+ sha256:[0-9a-f]{8}\]`)
	urlInTextRe     = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

type existingRedactSpan struct {
	start    int
	end      int
	tagInner string // "len=<N> sha256:<8hex>"
	isStrict bool
}

// findMaskTagSpans scans s for exact MaskValue outputs:
//   - long form (byteLen >= 12): <3 UTF-8 runes>***<2 UTF-8 runes> [len=<N> sha256:<8hex>]
//   - short form:                *** [len=<N> sha256:<8hex>]
//
// Because it anchors on the deterministic " [len=<N> sha256:<8hex>]" trailer and
// decodes exact UTF-8 rune counts backward, it supports arbitrary characters in
// the 3-rune prefix and 2-rune suffix (including Base64 "==", "=", spaces, quotes,
// brackets, and newlines) without character-class gaps or regex backtracking.
func findMaskTagSpans(s string) []existingRedactSpan {
	if !strings.Contains(s, " [len=") {
		return nil
	}
	var spans []existingRedactSpan
	lastEnd := 0
	pos := 0
	for pos < len(s) {
		idx := strings.Index(s[pos:], " [len=")
		if idx < 0 {
			break
		}
		anchor := pos + idx
		p := anchor + 6 // right after " [len="
		digitStart := p
		byteLen := 0
		for p < len(s) && s[p] >= '0' && s[p] <= '9' {
			if byteLen < 1<<28 {
				byteLen = byteLen*10 + int(s[p]-'0')
			}
			p++
		}
		if p == digitStart || !strings.HasPrefix(s[p:], " sha256:") {
			pos = anchor + 6
			continue
		}
		p += 8
		if p+8 >= len(s) || !isLowerHex8(s[p:p+8]) || s[p+8] != ']' {
			pos = anchor + 6
			continue
		}
		tagEnd := p + 9
		tagInner := s[anchor+2 : p+8]

		window := s[lastEnd:anchor]
		matched := false
		tagStart := 0
		if byteLen >= 12 {
			if _, w2 := utf8.DecodeLastRuneInString(window); w2 > 0 {
				rem1 := window[:len(window)-w2]
				if _, w1 := utf8.DecodeLastRuneInString(rem1); w1 > 0 {
					afterStars := len(rem1) - w1
					if afterStars >= 3 && window[afterStars-3:afterStars] == "***" {
						beforeStars := window[:afterStars-3]
						_, wp3 := utf8.DecodeLastRuneInString(beforeStars)
						if wp3 > 0 {
							_, wp2 := utf8.DecodeLastRuneInString(beforeStars[:len(beforeStars)-wp3])
							if wp2 > 0 {
								_, wp1 := utf8.DecodeLastRuneInString(beforeStars[:len(beforeStars)-wp3-wp2])
								if wp1 > 0 && (wp1+wp2+wp3+w1+w2+7 <= byteLen) {
									tagStart = lastEnd + len(beforeStars) - wp3 - wp2 - wp1
									matched = true
								}
							}
						}
					}
				}
			}
		}
		if !matched && strings.HasSuffix(window, "***") {
			tagStart = anchor - 3
			matched = true
		}
		if !matched {
			pos = tagEnd
			continue
		}
		spans = append(spans, existingRedactSpan{
			start:    tagStart,
			end:      tagEnd,
			tagInner: tagInner,
			isStrict: false,
		})
		lastEnd = tagEnd
		pos = tagEnd
	}
	return spans
}

func isLowerHex8(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < 8; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func upgradeMaskTagsToStrict(s string) string {
	spans := findMaskTagSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(spans)*8)
	last := 0
	for _, sp := range spans {
		b.WriteString(s[last:sp.start])
		b.WriteString("[REDACTED ")
		b.WriteString(sp.tagInner)
		b.WriteByte(']')
		last = sp.end
	}
	b.WriteString(s[last:])
	return b.String()
}

func findAllExistingRedactionSpans(s string) []existingRedactSpan {
	maskSpans := findMaskTagSpans(s)
	strictIdxs := strictTagInText.FindAllStringIndex(s, -1)
	if len(maskSpans) == 0 && len(strictIdxs) == 0 {
		return nil
	}
	all := make([]existingRedactSpan, 0, len(maskSpans)+len(strictIdxs))
	all = append(all, maskSpans...)
	for _, loc := range strictIdxs {
		all = append(all, existingRedactSpan{
			start:    loc[0],
			end:      loc[1],
			isStrict: true,
		})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].start < all[j].start })
	// Filter any overlapping spans conservatively.
	filtered := all[:0]
	lastEnd := 0
	for _, sp := range all {
		if sp.start >= lastEnd {
			filtered = append(filtered, sp)
			lastEnd = sp.end
		}
	}
	return filtered
}

// MaskValue masks a single known-sensitive scalar value according to r.mode.
// It is idempotent on values already masked by Fox (and upgrades mask -> strict).
func (r *Redactor) MaskValue(raw string) string {
	if r.IsOff() || raw == "" {
		return raw
	}
	if alreadyStrictRe.MatchString(raw) {
		return raw
	}
	if spans := findMaskTagSpans(raw); len(spans) == 1 && spans[0].start == 0 && spans[0].end == len(raw) {
		if r.mode == RedactStrict {
			return "[REDACTED " + spans[0].tagInner + "]"
		}
		return raw
	}
	r.TrackSecret(raw)
	tag := fmt.Sprintf("[len=%d sha256:%s]", len(raw), shortSHA256Hex8(raw))
	if r.mode == RedactStrict {
		return fmt.Sprintf("[REDACTED len=%d sha256:%s]", len(raw), shortSHA256Hex8(raw))
	}
	runes := []rune(raw)
	if len(runes) >= 12 {
		return string(runes[:3]) + "***" + string(runes[len(runes)-2:]) + " " + tag
	}
	return "*** " + tag
}

func (r *Redactor) maskAuthHeaderValue(val string) string {
	if r.IsOff() || val == "" {
		return val
	}
	if idx := strings.IndexByte(val, ' '); idx > 0 {
		scheme := val[:idx]
		tok := strings.TrimSpace(val[idx+1:])
		if tok != "" {
			return scheme + " " + r.MaskValue(tok)
		}
	}
	return r.MaskValue(val)
}

func (r *Redactor) trackHeaderSecret(key, val string) {
	if r.IsOff() || val == "" {
		return
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "authorization" || lower == "proxy-authorization" {
		if idx := strings.IndexByte(val, ' '); idx > 0 {
			if tok := strings.TrimSpace(val[idx+1:]); tok != "" {
				r.TrackSecret(tok)
				return
			}
		}
		r.TrackSecret(val)
		return
	}
	if lower == "cookie" || lower == "set-cookie" {
		_ = r.maskCookieHeader(val, lower == "set-cookie")
		return
	}
	if IsURLHeaderName(lower) {
		HarvestURLStringSecrets(val, lower == "refresh", func(k string) bool {
			return isSensitiveOrIdentityFieldName(k, r)
		}, func(sec string) {
			r.TrackSecret(sec)
		})
		return
	}
	if r.IsSensitiveKey(key) {
		r.TrackSecret(val)
	}
}

// IsURLHeaderName reports whether key is an HTTP header whose value carries a
// URL or URL redirect/relation target (such as Referer, Location,
// Content-Location, Link, Origin, Refresh, or X-Original-Url).
func IsURLHeaderName(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "referer", "referrer", "location", "content-location", "link", "origin", "refresh",
		"x-original-url", "x-rewrite-url", "x-forwarded-url", "content-base":
		return true
	default:
		return false
	}
}

type rfc8288LinkParam struct {
	rawSep string
	key    string
	val    string
	quoted bool
	hasEq  bool
}

type rfc8288LinkEntry struct {
	leadWS string
	uriRef string
	params []rfc8288LinkParam
}

func parseRFC8288LinkHeader(raw string) ([]rfc8288LinkEntry, bool) {
	var entries []rfc8288LinkEntry
	n := len(raw)
	i := 0
	for i < n {
		wsStart := i
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n || raw[i] != '<' {
			return nil, false
		}
		leadWS := raw[wsStart:i]
		i++ // skip '<'
		uriStart := i
		for i < n && raw[i] != '>' {
			ch := raw[i]
			if ch == '<' || ch <= 0x20 || ch == 0x7f {
				return nil, false
			}
			i++
		}
		if i >= n || raw[i] != '>' {
			return nil, false
		}
		uriRef := raw[uriStart:i]
		if uriRef == "" {
			return nil, false
		}
		i++ // skip '>'

		entry := rfc8288LinkEntry{leadWS: leadWS, uriRef: uriRef}
		for i < n {
			pStart := i
			for i < n && (raw[i] == ' ' || raw[i] == '\t') {
				i++
			}
			if i >= n {
				break
			}
			if raw[i] == ',' {
				i++
				if i >= n {
					return nil, false
				}
				break
			}
			if raw[i] != ';' {
				return nil, false
			}
			i++ // skip ';'
			for i < n && (raw[i] == ' ' || raw[i] == '\t') {
				i++
			}
			rawSep := raw[pStart:i]
			kStart := i
			for i < n && raw[i] != '=' && raw[i] != ';' && raw[i] != ',' && raw[i] != ' ' && raw[i] != '\t' {
				if raw[i] == '<' || raw[i] == '>' || raw[i] == '"' {
					return nil, false
				}
				i++
			}
			paramKey := raw[kStart:i]
			if paramKey == "" {
				return nil, false
			}
			for i < n && (raw[i] == ' ' || raw[i] == '\t') {
				i++
			}
			if i >= n || raw[i] != '=' {
				entry.params = append(entry.params, rfc8288LinkParam{rawSep: rawSep, key: paramKey})
				continue
			}
			i++ // skip '='
			for i < n && (raw[i] == ' ' || raw[i] == '\t') {
				i++
			}
			if i < n && raw[i] == '"' {
				i++ // skip opening '"'
				var sb strings.Builder
				closed := false
				for i < n {
					if raw[i] == '\\' {
						if i+1 >= n {
							return nil, false
						}
						sb.WriteByte(raw[i+1])
						i += 2
						continue
					}
					if raw[i] == '"' {
						i++
						closed = true
						break
					}
					sb.WriteByte(raw[i])
					i++
				}
				if !closed {
					return nil, false
				}
				entry.params = append(entry.params, rfc8288LinkParam{
					rawSep: rawSep,
					key:    paramKey,
					val:    sb.String(),
					quoted: true,
					hasEq:  true,
				})
			} else {
				vStart := i
				for i < n && raw[i] != ';' && raw[i] != ',' && raw[i] != ' ' && raw[i] != '\t' {
					if raw[i] == '"' || raw[i] == '<' || raw[i] == '>' {
						return nil, false
					}
					i++
				}
				entry.params = append(entry.params, rfc8288LinkParam{
					rawSep: rawSep,
					key:    paramKey,
					val:    raw[vStart:i],
					hasEq:  true,
				})
			}
		}
		entries = append(entries, entry)
	}
	return entries, len(entries) > 0
}

func extractRefreshHeaderURL(raw string) (prefix, target string, ok bool) {
	semi := strings.IndexByte(raw, ';')
	if semi < 0 {
		return "", "", false
	}
	lead := strings.TrimSpace(raw[:semi])
	if lead == "" || !isPureDigits(lead) {
		return "", "", false
	}
	rest := raw[semi+1:]
	trimmedRest := strings.TrimLeft(rest, " \t")
	if len(trimmedRest) < 4 || !strings.EqualFold(trimmedRest[:4], "url=") {
		return "", "", false
	}
	wsLen := len(rest) - len(trimmedRest)
	urlPart := strings.TrimSpace(trimmedRest[4:])
	if urlPart == "" {
		return "", "", false
	}
	if len(urlPart) >= 2 && ((urlPart[0] == '"' && urlPart[len(urlPart)-1] == '"') || (urlPart[0] == '\'' && urlPart[len(urlPart)-1] == '\'')) {
		quote := string(urlPart[0])
		inner := strings.TrimSpace(urlPart[1 : len(urlPart)-1])
		if inner == "" {
			return "", "", false
		}
		return raw[:semi+1+wsLen+4] + quote, inner + "\x00" + quote, true
	}
	return raw[:semi+1+wsLen+4], urlPart, true
}

type urlTokenUnescapeMode uint8

const (
	urlUnescapeNone urlTokenUnescapeMode = iota
	urlUnescapeQuery
	urlUnescapePathOrFrag
)

func unescapeURLToken(raw string, mode urlTokenUnescapeMode) string {
	switch mode {
	case urlUnescapeQuery:
		if u, err := url.QueryUnescape(raw); err == nil {
			return u
		}
	case urlUnescapePathOrFrag:
		if u, err := url.PathUnescape(raw); err == nil {
			if !isAlreadyMaskedLiteral(u) && strings.Contains(raw, "+") {
				if qu, qErr := url.QueryUnescape(raw); qErr == nil && isAlreadyMaskedLiteral(qu) {
					return qu
				}
			}
			return u
		}
	}
	return raw
}

// encodeRawURLStrictToken percent-encodes every byte outside RFC 3986 unreserved
// characters (A-Z, a-z, 0-9, '-', '.', '_', '~') so masked placeholders placed
// inside raw URL matrix path segments or raw URL fragments never introduce
// structural delimiters ('/', ';', '&', '=', '?', '#', ' ', '[', ']') and remain
// strictly valid under net/url.URL RawPath and RawFragment checks.
func encodeRawURLStrictToken(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&0x0f])
		}
	}
	return b.String()
}

// For secret discovery only, preserve malformed percent signs literally and
// decode the remaining valid escapes, as lenient HTTP parsers do. Never use
// this representation to validate a URL or split its structural delimiters.
func escapeInvalidPercents(s string) string {
	var b strings.Builder
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 < len(s) && isASCIIHexByte(s[i+1]) && isASCIIHexByte(s[i+2]) {
			i += 2
			continue
		}
		b.WriteString(s[start:i])
		b.WriteString("%25")
		start = i + 1
	}
	if start == 0 {
		return s
	}
	b.WriteString(s[start:])
	return b.String()
}

func emitHarvestedURLTokenVariants(rawV string, mode urlTokenUnescapeMode, emit func(string)) {
	if emit == nil {
		return
	}
	// An encoded framework placeholder must remain stable on re-render.
	if strings.Contains(rawV, "%") && isAlreadyMaskedLiteral(unescapeURLToken(rawV, mode)) {
		return
	}
	seen := make([]string, 0, 4)
	emitOnce := func(s string) {
		t := strings.TrimSpace(s)
		if t == "" || isAlreadyMaskedLiteral(t) {
			return
		}
		for _, prev := range seen {
			if prev == t {
				return
			}
		}
		seen = append(seen, t)
		emit(t)
	}
	// Keep the original value and at most two decoding passes. Split query
	// pairs before decoding, and account for both interpretations of '+'.
	emitOnce(rawV)
	if mode == urlUnescapeNone {
		return
	}
	first := 0
	for pass := 0; pass < 2 && first < len(seen); pass++ {
		end := len(seen)
		for _, candidate := range seen[first:end] {
			escaped := escapeInvalidPercents(candidate)
			emitOnce(unescapeURLToken(escaped, urlUnescapePathOrFrag))
			if mode == urlUnescapeQuery && strings.Contains(escaped, "+") {
				emitOnce(unescapeURLToken(escaped, urlUnescapeQuery))
			}
		}
		first = end
	}
}

func harvestDelimitedKVPairsMode(raw string, mode urlTokenUnescapeMode, isKeySensitive func(string) bool, emit func(string)) {
	start := 0
	for i := 0; i <= len(raw); i++ {
		isEnd := i == len(raw)
		if !isEnd && raw[i] != '&' && raw[i] != ';' {
			continue
		}
		seg := raw[start:i]
		if seg != "" {
			if rawK, rawV, hasEq := strings.Cut(seg, "="); hasEq {
				k := unescapeURLToken(rawK, mode)
				keySens := isKeySensitive != nil && isKeySensitive(k)
				if !keySens && isKeySensitive != nil && strings.Contains(k, "%") {
					if k2, err := url.PathUnescape(k); err == nil && isKeySensitive(k2) {
						keySens = true
					}
				}
				if keySens {
					emitHarvestedURLTokenVariants(rawV, mode, emit)
				}
			}
		}
		start = i + 1
	}
}

func harvestDelimitedKVPairs(raw string, unescape bool, isKeySensitive func(string) bool, emit func(string)) {
	mode := urlUnescapeNone
	if unescape {
		mode = urlUnescapeQuery
	}
	harvestDelimitedKVPairsMode(raw, mode, isKeySensitive, emit)
}

// HarvestURLStringSecrets extracts credentials and sensitive/identity query,
// matrix-path, fragment, and userinfo tokens from an absolute or relative URL,
// a Refresh header (when isRefresh is true), or an RFC 8288 Link header.
func HarvestURLStringSecrets(raw string, isRefresh bool, isKeySensitive func(string) bool, emit func(string)) {
	if emit == nil {
		return
	}
	target := strings.TrimSpace(raw)
	if target == "" || isAlreadyMaskedLiteral(target) {
		return
	}
	if !isRefresh && strings.Contains(target, "<") && strings.Contains(target, ">") {
		if entries, ok := parseRFC8288LinkHeader(target); ok {
			for _, ent := range entries {
				harvestSingleURLStringSecrets(ent.uriRef, isKeySensitive, emit)
				for _, p := range ent.params {
					if p.hasEq && isKeySensitive != nil && isKeySensitive(p.key) {
						vTrim := strings.TrimSpace(p.val)
						if vTrim != "" && !isAlreadyMaskedLiteral(vTrim) {
							emit(vTrim)
						}
					}
				}
			}
			return
		}
		// Best-effort scan of any <URI-Reference> spans even when trailing Link parameters are malformed.
		rem := target
		for {
			open := strings.IndexByte(rem, '<')
			if open < 0 {
				break
			}
			closeRel := strings.IndexByte(rem[open+1:], '>')
			if closeRel < 0 {
				break
			}
			harvestSingleURLStringSecrets(rem[open+1:open+1+closeRel], isKeySensitive, emit)
			rem = rem[open+1+closeRel+1:]
		}
		return
	}
	if isRefresh {
		_, extracted, ok := extractRefreshHeaderURL(target)
		if !ok {
			return
		}
		if idx := strings.IndexByte(extracted, '\x00'); idx >= 0 {
			target = extracted[:idx]
		} else {
			target = extracted
		}
	}
	harvestSingleURLStringSecrets(target, isKeySensitive, emit)
}

func extractRawURLFragment(rawURL string) (beforeFrag, rawFrag string, hasFrag bool) {
	if idx := strings.IndexByte(rawURL, '#'); idx >= 0 {
		return rawURL[:idx], rawURL[idx+1:], true
	}
	return rawURL, "", false
}

func harvestSingleURLStringSecrets(target string, isKeySensitive func(string) bool, emit func(string)) {
	target = strings.TrimSpace(target)
	if target == "" || isAlreadyMaskedLiteral(target) {
		return
	}
	_, rawFragFromInput, hasRawFrag := extractRawURLFragment(target)
	u, err := url.Parse(target)
	if err != nil || u == nil || u.Opaque != "" {
		// Best-effort query/fragment scan on raw encoded delimiters even on malformed URLs.
		rest := target
		if fIdx := strings.IndexByte(rest, '#'); fIdx >= 0 {
			harvestDelimitedKVPairsMode(rest[fIdx+1:], urlUnescapePathOrFrag, isKeySensitive, emit)
			rest = rest[:fIdx]
		}
		if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
			harvestDelimitedKVPairsMode(rest[qIdx+1:], urlUnescapeQuery, isKeySensitive, emit)
			rest = rest[:qIdx]
		}
		for _, seg := range strings.Split(rest, "/") {
			if semi := strings.IndexByte(seg, ';'); semi >= 0 {
				harvestDelimitedKVPairsMode(seg[semi+1:], urlUnescapePathOrFrag, isKeySensitive, emit)
			}
		}
		return
	}

	if u.User != nil {
		if user := strings.TrimSpace(u.User.Username()); user != "" && !isAlreadyMaskedLiteral(user) {
			emit(user)
		}
		if pwd, hasPwd := u.User.Password(); hasPwd {
			if p := strings.TrimSpace(pwd); p != "" && !isAlreadyMaskedLiteral(p) {
				emit(p)
			}
		}
	}
	if escPath := u.EscapedPath(); escPath != "" {
		for _, seg := range strings.Split(escPath, "/") {
			if semi := strings.IndexByte(seg, ';'); semi >= 0 {
				harvestDelimitedKVPairsMode(seg[semi+1:], urlUnescapePathOrFrag, isKeySensitive, emit)
			}
		}
	}
	if u.RawQuery != "" {
		harvestDelimitedKVPairsMode(u.RawQuery, urlUnescapeQuery, isKeySensitive, emit)
	}
	rawFrag := u.EscapedFragment()
	if hasRawFrag {
		rawFrag = rawFragFromInput
	}
	if rawFrag != "" {
		harvestDelimitedKVPairsMode(rawFrag, urlUnescapePathOrFrag, isKeySensitive, emit)
	}
}

func splitCookieSegmentsOutsideQuotes(val string) []string {
	var parts []string
	start := 0
	inQuotes := false
	escaped := false
	for i := 0; i < len(val); i++ {
		c := val[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if c == ';' && !inQuotes {
			parts = append(parts, val[start:i])
			start = i + 1
		}
	}
	parts = append(parts, val[start:])
	return parts
}

func (r *Redactor) maskCookieHeader(val string, isSetCookie bool) string {
	if r.IsOff() || val == "" {
		return val
	}
	parts := splitCookieSegmentsOutsideQuotes(val)
	attrAttrs := map[string]bool{
		"path": true, "domain": true, "expires": true, "max-age": true,
		"samesite": true, "secure": true, "httponly": true, "partitioned": true,
	}
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		prefixWS := ""
		if strings.HasPrefix(part, " ") {
			prefixWS = " "
		}
		k, v, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			if isSetCookie && i > 0 && attrAttrs[strings.ToLower(trimmed)] {
				continue
			}
			// RFC 6265 nameless cookie value (e.g. Set-Cookie: secret_tok; Path=/; HttpOnly)
			parts[i] = prefixWS + r.MaskValue(trimmed)
			continue
		}
		kClean := strings.TrimSpace(k)
		if isSetCookie && i > 0 && attrAttrs[strings.ToLower(kClean)] {
			continue
		}
		vClean := strings.TrimSpace(v)
		if len(vClean) >= 2 && vClean[0] == '"' && vClean[len(vClean)-1] == '"' {
			parts[i] = prefixWS + kClean + `="` + r.MaskValue(vClean[1:len(vClean)-1]) + `"`
		} else {
			parts[i] = prefixWS + kClean + "=" + r.MaskValue(vClean)
		}
	}
	return strings.Join(parts, ";")
}

// observeRowAliases protects composite row labels copied into report payloads
// under unrelated field names. It never changes the variables used on the wire.
func (r *Redactor) observeRowAliases(rows []ParameterRow) {
	if r.IsOff() || len(rows) == 0 {
		return
	}
	aliases := map[string]string{}
	sensitiveValues := map[string]bool{}
	for _, row := range rows {
		var pairs []rowKVPair
		r.collectRowVarScalars(row.Vars, true, map[uintptr]bool{}, &pairs, sensitiveValues, map[string]bool{})
	}
	for _, row := range rows {
		for key, v := range row.Vars {
			raw, ok := v.(string)
			if !ok || raw == "" || sensitiveValues[raw] || r.IsSensitiveKey(key) {
				continue
			}
			safe := raw
			for _, active := range rows {
				safe = r.RedactParamRowNameWithFallback(safe, active.Vars, active.Name)
			}
			if safe != raw {
				aliases[raw] = safe
			}
		}
	}
	if len(aliases) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.aliasValues == nil {
		r.aliasValues = make(map[string]string)
	}
	for k, v := range aliases {
		r.aliasValues[k] = v
	}
	keys := make([]string, 0, len(r.aliasValues))
	for k := range r.aliasValues {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	pairs := make([]string, 0, 2*len(keys))
	for _, k := range keys {
		pairs = append(pairs, k, r.aliasValues[k])
	}
	r.rowAliases = strings.NewReplacer(pairs...)
}

// ScrubText replaces any tracked high-entropy secrets (>=12 non-digit chars) and,
// when PII mode is active, masks standalone 11-digit CN mobile numbers.
func (r *Redactor) ScrubText(text string) string {
	if r.IsOff() || text == "" {
		return text
	}
	out := text
	r.mu.RLock()
	if r.rowAliases != nil {
		out = r.rowAliases.Replace(out)
	}
	if len(r.secrets) > 0 || len(r.credentials) > 0 {
		seen := make(map[string]bool, len(r.secrets)+len(r.credentials))
		secrets := make([]string, 0, len(r.secrets)+len(r.credentials)*2)
		for s := range r.secrets {
			if !seen[s] {
				seen[s] = true
				secrets = append(secrets, s)
			}
		}
		for c := range r.credentials {
			// Guard against tiny pure-digit test values (e.g. "1" or "200") corrupting
			// HTTP status codes in free text, while protecting 6+ digit numeric keys
			// and any 3+ char mixed/alphanumeric keys.
			if isPureDigits(c) && len(c) < 6 {
				continue
			}
			if len(c) < 3 {
				continue
			}
			if !seen[c] {
				seen[c] = true
				secrets = append(secrets, c)
			}
		}
		r.mu.RUnlock()
		// Replace longer secrets first so prefixes don't partially consume superstrings.
		sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
		for _, sec := range secrets {
			masked := r.MaskValue(sec)
			if strings.Contains(out, sec) {
				out = strings.ReplaceAll(out, sec, masked)
			}
			if esc := url.QueryEscape(sec); esc != "" && esc != sec && strings.Contains(out, esc) {
				out = strings.ReplaceAll(out, esc, url.QueryEscape(masked))
			}
			if qInner, ok := goQuotedInnerEscape(sec); ok && strings.Contains(out, qInner) {
				out = strings.ReplaceAll(out, qInner, goQuotedInnerValue(masked))
			}
		}
	} else {
		r.mu.RUnlock()
	}
	if r.mode == RedactStrict {
		out = upgradeMaskTagsToStrict(out)
	}
	if r.pii {
		out = maskCNMobileNumbers(out)
	}
	return out
}

func maskCNMobileNumbers(s string) string {
	idxs := cnMobileRe.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range idxs {
		start, end := loc[0], loc[1]
		prevDigit := start > 0 && s[start-1] >= '0' && s[start-1] <= '9'
		nextDigit := end < len(s) && s[end] >= '0' && s[end] <= '9'
		if prevDigit || nextDigit {
			continue
		}
		b.WriteString(s[last:start])
		m := s[start:end]
		b.WriteString(m[:3] + "****" + m[7:])
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// RedactURL masks userinfo credentials, matrix path parameters, sensitive query
// parameters (both '&' and ';' delimited, preserving parameter order), URL fragments,
// and tracked secrets across all URL components.
func (r *Redactor) RedactURL(rawURL string) string {
	if r.IsOff() || rawURL == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return r.redactKeyValLabels(rawURL)
	}
	changed := false

	if u.User != nil {
		user := u.User.Username()
		pwd, hasPwd := u.User.Password()
		newUser := user
		newPwd := pwd
		if user != "" {
			newUser = r.MaskValue(user)
		}
		if hasPwd && pwd != "" {
			newPwd = r.MaskValue(pwd)
		}
		if newUser != user || newPwd != pwd {
			if hasPwd {
				u.User = url.UserPassword(newUser, newPwd)
			} else {
				u.User = url.User(newUser)
			}
			changed = true
		}
	}

	if u.Opaque != "" {
		newOpaque := r.redactKeyValLabels(u.Opaque)
		if newOpaque != u.Opaque {
			u.Opaque = newOpaque
			changed = true
		}
	}

	if escPath := u.EscapedPath(); escPath != "" {
		if newEscPath, pChanged := r.redactEscapedURLPath(escPath); pChanged {
			if unescPath, pErr := url.PathUnescape(newEscPath); pErr == nil {
				u.Path = unescPath
				u.RawPath = newEscPath
				changed = true
			}
		}
	}

	if u.RawQuery != "" {
		if newQuery, qChanged := r.redactDelimitedQuery(u.RawQuery); qChanged {
			u.RawQuery = newQuery
			changed = true
		}
	}

	_, rawFragFromInput, hasRawFrag := extractRawURLFragment(rawURL)
	rawFrag := u.EscapedFragment()
	if hasRawFrag {
		rawFrag = rawFragFromInput
	}
	if rawFrag != "" {
		if newEscFrag, fChanged := r.redactEscapedURLFragment(rawFrag); fChanged {
			if unescFrag, fErr := url.PathUnescape(newEscFrag); fErr == nil {
				u.Fragment = unescFrag
				u.RawFragment = newEscFrag
				changed = true
			}
		}
	}

	if changed {
		return u.String()
	}
	return r.ScrubText(rawURL)
}

func (r *Redactor) redactRawDelimitedParams(rawParams string, queryMode bool) (string, bool) {
	unescMode := urlUnescapePathOrFrag
	encodeVal := encodeRawURLStrictToken
	if queryMode {
		unescMode = urlUnescapeQuery
		encodeVal = url.QueryEscape
	}
	var b strings.Builder
	b.Grow(len(rawParams))
	changed := false
	start := 0
	for i := 0; i <= len(rawParams); i++ {
		isEnd := i == len(rawParams)
		if !isEnd && rawParams[i] != '&' && rawParams[i] != ';' {
			continue
		}
		seg := rawParams[start:i]
		if seg != "" {
			rawK, rawV, hasEq := strings.Cut(seg, "=")
			if !hasEq {
				unesc := unescapeURLToken(rawK, unescMode)
				clean := r.ScrubText(unesc)
				if clean != unesc {
					b.WriteString(encodeVal(clean))
					changed = true
				} else {
					b.WriteString(seg)
				}
			} else {
				key := unescapeURLToken(rawK, unescMode)
				val := unescapeURLToken(rawV, unescMode)
				if isAlreadyMaskedLiteral(val) {
					masked := r.MaskValue(val)
					enc := encodeVal(masked)
					if masked != val {
						changed = true
						b.WriteString(rawK)
						b.WriteByte('=')
						b.WriteString(enc)
					} else {
						b.WriteString(seg)
					}
				} else if isSensitiveOrIdentityFieldName(key, r) || r.isExactCredential(val) || r.isExactNonTrivialMapKeySecret(val) {
					if val != "" {
						masked := r.MaskValue(val)
						enc := encodeVal(masked)
						if enc != rawV {
							changed = true
						}
						b.WriteString(rawK)
						b.WriteByte('=')
						b.WriteString(enc)
					} else {
						b.WriteString(seg)
					}
				} else {
					clean := r.redactKeyValLabels(r.scrubURLsInText(val))
					if clean != val {
						b.WriteString(rawK)
						b.WriteByte('=')
						b.WriteString(encodeVal(clean))
						changed = true
					} else {
						b.WriteString(seg)
					}
				}
			}
		}
		if !isEnd {
			b.WriteByte(rawParams[i])
		}
		start = i + 1
	}
	if !changed {
		return rawParams, false
	}
	return b.String(), true
}

func (r *Redactor) redactEscapedURLFragment(rawFrag string) (string, bool) {
	if strings.Contains(rawFrag, "=") {
		if out, changed := r.redactRawDelimitedParams(rawFrag, false); changed {
			return out, true
		}
	}
	unesc := unescapeURLToken(rawFrag, urlUnescapePathOrFrag)
	clean := r.redactKeyValLabels(r.scrubURLsInText(unesc))
	if clean != unesc {
		return encodeRawURLStrictToken(clean), true
	}
	return rawFrag, false
}

func (r *Redactor) redactEscapedURLPath(rawEscPath string) (string, bool) {
	parts := strings.Split(rawEscPath, "/")
	changed := false
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		baseSeg, matrixRest, hasSemi := strings.Cut(seg, ";")
		unescBase := unescapeURLToken(baseSeg, urlUnescapePathOrFrag)
		cleanBase := r.redactKeyValLabels(unescBase)
		newBase := baseSeg
		if cleanBase != unescBase {
			newBase = encodeRawURLStrictToken(cleanBase)
			changed = true
		}
		if !hasSemi {
			parts[i] = newBase
			continue
		}
		newMatrix, mChanged := r.redactRawDelimitedParams(matrixRest, false)
		if mChanged {
			changed = true
		}
		parts[i] = newBase + ";" + newMatrix
	}
	if !changed {
		return rawEscPath, false
	}
	return strings.Join(parts, "/"), true
}

func (r *Redactor) redactDelimitedQuery(rawQuery string) (string, bool) {
	return r.redactRawDelimitedParams(rawQuery, true)
}

func (r *Redactor) isExactNonTrivialMapKeySecret(val string) bool {
	if r == nil || val == "" {
		return false
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	switch strings.ToLower(trimmed) {
	case "true", "false", "null":
		return false
	}
	if isPureDigits(trimmed) && len(trimmed) < 4 {
		return false
	}
	r.mu.RLock()
	ok := r.mapKeySecrets[val] || r.mapKeySecrets[trimmed]
	r.mu.RUnlock()
	return ok
}

func isAllowedWebURLHeaderScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "", "http", "https", "ws", "wss":
		return true
	default:
		return false
	}
}

func hasMalformedPercentEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isASCIIHexByte(s[i+1]) || !isASCIIHexByte(s[i+2]) {
				return true
			}
			i += 2
		}
	}
	return false
}

func isASCIIHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (r *Redactor) redactStrictParsedURL(rawURL string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return rawURL, true
	}
	if isAlreadyMaskedLiteral(trimmed) {
		return r.MaskValue(trimmed), true
	}
	for _, ch := range trimmed {
		if unicode.IsControl(ch) || unicode.IsSpace(ch) {
			return "", false
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.Opaque != "" || !isAllowedWebURLHeaderScheme(u.Scheme) {
		return "", false
	}
	// Reject relative schemeless authority-like strings containing '@' before path/?/#
	// that Go's url.Parse placed into Path rather than User (e.g. "violet@host/path").
	if u.Scheme == "" && u.Host == "" && strings.ContainsRune(u.Path, '@') {
		slashIdx := strings.IndexByte(u.Path, '/')
		atIdx := strings.IndexByte(u.Path, '@')
		if slashIdx < 0 || atIdx < slashIdx {
			return "", false
		}
	}
	if hasMalformedPercentEscape(trimmed) || hasMalformedPercentEscape(u.RawQuery) || hasMalformedPercentEscape(u.EscapedPath()) {
		return "", false
	}
	return r.RedactURL(trimmed), true
}

// RedactURLHeaderValue sanitizes URL-bearing HTTP headers (Referer, Location,
// Content-Location, Origin, Refresh, X-Original-Url, etc.), handling absolute
// and relative URLs, userinfo credentials, matrix/query/fragment tokens, and
// failing closed by masking the entire value whenever the header cannot be
// unambiguously parsed as a valid URL.
func (r *Redactor) RedactURLHeaderValue(headerName, val string) string {
	if r.IsOff() || val == "" {
		return val
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return val
	}
	if isAlreadyMaskedLiteral(trimmed) {
		return r.MaskValue(trimmed)
	}
	if strings.EqualFold(strings.TrimSpace(headerName), "Link") {
		entries, ok := parseRFC8288LinkHeader(val)
		if !ok {
			return r.MaskValue(val)
		}
		var sb strings.Builder
		for idx, ent := range entries {
			if idx > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(ent.leadWS)
			cleanURI, uOK := r.redactStrictParsedURL(ent.uriRef)
			if !uOK {
				return r.MaskValue(val)
			}
			sb.WriteByte('<')
			sb.WriteString(cleanURI)
			sb.WriteByte('>')
			for _, p := range ent.params {
				sb.WriteString(p.rawSep)
				sb.WriteString(p.key)
				if !p.hasEq {
					continue
				}
				sb.WriteByte('=')
				safeVal := p.val
				if isSensitiveOrIdentityFieldName(p.key, r) || r.isExactCredential(p.val) || r.isExactNonTrivialMapKeySecret(p.val) {
					if p.val != "" {
						safeVal = r.MaskValue(p.val)
					}
				} else {
					safeVal = r.scrubDiagnosticText(p.val)
				}
				if p.quoted || strings.ContainsAny(safeVal, " \t;,\"<>") {
					sb.WriteString(strconv.Quote(safeVal))
				} else {
					sb.WriteString(safeVal)
				}
			}
		}
		return sb.String()
	}
	if strings.EqualFold(strings.TrimSpace(headerName), "Refresh") {
		prefix, extracted, ok := extractRefreshHeaderURL(val)
		if !ok {
			return r.MaskValue(val)
		}
		quote := ""
		target := extracted
		if idx := strings.IndexByte(extracted, '\x00'); idx >= 0 {
			target = extracted[:idx]
			quote = extracted[idx+1:]
		}
		cleanURL, uOK := r.redactStrictParsedURL(target)
		if !uOK {
			return r.MaskValue(val)
		}
		return prefix + cleanURL + quote
	}
	cleanURL, ok := r.redactStrictParsedURL(trimmed)
	if !ok {
		return r.MaskValue(val)
	}
	return cleanURL
}

// RedactHeaderMap returns a sanitized copy of request headers.
func (r *Redactor) RedactHeaderMap(hdrs map[string]string) map[string]string {
	if r.IsOff() || len(hdrs) == 0 {
		return hdrs
	}
	out := make(map[string]string, len(hdrs))
	for k, v := range hdrs {
		lower := strings.ToLower(strings.TrimSpace(k))
		switch {
		case lower == "cookie":
			out[k] = r.maskCookieHeader(v, false)
		case lower == "set-cookie":
			out[k] = r.maskCookieHeader(v, true)
		case lower == "authorization" || lower == "proxy-authorization":
			out[k] = r.maskAuthHeaderValue(v)
		case IsURLHeaderName(lower):
			out[k] = r.RedactURLHeaderValue(lower, v)
		case r.IsSensitiveKey(k) || r.isExactCredential(v):
			out[k] = r.MaskValue(v)
		default:
			out[k] = r.scrubDiagnosticText(v)
		}
	}
	return out
}

// RedactHTTPHeader returns a sanitized copy of http.Header.
func (r *Redactor) RedactHTTPHeader(hdrs http.Header) http.Header {
	if r.IsOff() || len(hdrs) == 0 {
		return hdrs
	}
	out := make(http.Header, len(hdrs))
	for k, vals := range hdrs {
		lower := strings.ToLower(strings.TrimSpace(k))
		cp := make([]string, len(vals))
		for i, v := range vals {
			switch {
			case lower == "set-cookie":
				cp[i] = r.maskCookieHeader(v, true)
			case lower == "cookie":
				cp[i] = r.maskCookieHeader(v, false)
			case lower == "authorization" || lower == "proxy-authorization":
				cp[i] = r.maskAuthHeaderValue(v)
			case IsURLHeaderName(lower):
				cp[i] = r.RedactURLHeaderValue(lower, v)
			case r.IsSensitiveKey(k) || r.isExactCredential(v):
				cp[i] = r.MaskValue(v)
			default:
				cp[i] = r.scrubDiagnosticText(v)
			}
		}
		out[k] = cp
	}
	return out
}

const (
	maxRawMultipartParseBytes     = 8 << 20   // 8 MiB bounded raw multipart parse budget
	maxRawMultipartParts          = 1024      // maximum parts per raw multipart message
	maxRawMultipartTextFieldBytes = 256 << 10 // 256 KiB maximum per non-file text field
)

type rawMultipartPartSummary struct {
	name        string
	value       string
	fileName    string
	contentType string
	size        int64
	isFile      bool
}

type parsedRawMultipart struct {
	parts             []rawMultipartPartSummary
	ok                bool
	harvestIncomplete bool
	failReason        schemaSecretScanFailure
}

func isFoxMultipartSummaryBody(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	lines := strings.Split(trimmed, "\n")
	start := 0
	first := strings.TrimSpace(lines[0])
	if strings.HasPrefix(first, "[multipart/") && strings.Contains(first, "; wireBytes=") && strings.HasSuffix(first, "]") {
		start = 1
	}
	if start == len(lines) {
		return start == 1
	}
	for _, line := range lines[start:] {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, `-- field "`) && !strings.HasPrefix(l, `-- file  "`) && !strings.HasPrefix(l, `-- file "`) {
			return false
		}
	}
	return true
}

func asciiHasPrefixFold(b []byte, lowerPrefix string) bool {
	if len(b) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func asciiHasMultipartHeaderAfterBoundary(afterLine []byte) bool {
	window := afterLine
	if len(window) > 4096 {
		window = window[:4096]
	}
	offset := 0
	for offset < len(window) {
		nlRel := bytes.IndexByte(window[offset:], '\n')
		var line []byte
		if nlRel < 0 {
			line = window[offset:]
			offset = len(window)
		} else {
			line = window[offset : offset+nlRel]
			offset += nlRel + 1
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			// Blank line ends MIME part headers without any Content-Disposition/Content-Type.
			return false
		}
		if asciiHasPrefixFold(trimmed, "content-disposition:") || asciiHasPrefixFold(trimmed, "content-type:") {
			return true
		}
	}
	return false
}

// findMultipartBoundaryBounded scans raw using zero-allocation byte jumps for
// RFC 2046 "--<boundary>" lines followed by MIME part headers, eliminating fixed
// 4 KiB preamble windows while bounding actual multipart parsing to 8 MiB.
func findMultipartBoundaryBounded(raw []byte) (boundary string, boundaryOffset int, overflowMultipart bool) {
	if len(raw) == 0 {
		return "", 0, false
	}
	checkCandidateAt := func(lineStart int) (string, int, bool) {
		nlRel := bytes.IndexByte(raw[lineStart:], '\n')
		var line []byte
		var nextPos int
		if nlRel < 0 {
			line = raw[lineStart:]
			nextPos = len(raw)
		} else {
			line = raw[lineStart : lineStart+nlRel]
			nextPos = lineStart + nlRel + 1
		}
		trimmedLine := bytes.TrimSpace(line)
		if len(trimmedLine) <= 2 || len(trimmedLine) > 260 || !bytes.HasPrefix(trimmedLine, []byte("--")) {
			return "", nextPos, false
		}
		if bytes.HasPrefix(trimmedLine, []byte(`-- field "`)) || bytes.HasPrefix(trimmedLine, []byte(`-- file `)) {
			return "", nextPos, false
		}
		cand := strings.TrimSuffix(string(trimmedLine[2:]), "--")
		if cand == "" || len(cand) > 256 {
			return "", nextPos, false
		}
		if nextPos < len(raw) && asciiHasMultipartHeaderAfterBoundary(raw[nextPos:]) {
			return cand, nextPos, true
		}
		return "", nextPos, false
	}

	firstNonWS := 0
	for firstNonWS < len(raw) && (raw[firstNonWS] == ' ' || raw[firstNonWS] == '\t' || raw[firstNonWS] == '\r' || raw[firstNonWS] == '\n') {
		firstNonWS++
	}
	if firstNonWS+2 < len(raw) && raw[firstNonWS] == '-' && raw[firstNonWS+1] == '-' {
		if cand, _, ok := checkCandidateAt(firstNonWS); ok {
			if firstNonWS >= maxRawMultipartParseBytes {
				return "", 0, true
			}
			return cand, firstNonWS, false
		}
	}

	pos := 0
	for pos < len(raw) {
		idx := bytes.Index(raw[pos:], []byte("\n--"))
		if idx < 0 {
			break
		}
		lineStart := pos + idx + 1
		cand, nextPos, ok := checkCandidateAt(lineStart)
		if ok {
			if lineStart >= maxRawMultipartParseBytes {
				return "", 0, true
			}
			return cand, lineStart, false
		}
		if nextPos <= pos {
			pos = lineStart + 2
		} else {
			pos = nextPos
		}
	}
	return "", 0, false
}

func looksLikeRawMultipartPayload(ctLower string, trimmed []byte) bool {
	if len(trimmed) == 0 || isFoxMultipartSummaryBody(string(trimmed)) {
		return false
	}
	if strings.Contains(ctLower, "multipart/form-data") {
		return true
	}
	cand, _, overflow := findMultipartBoundaryBounded(trimmed)
	return cand != "" || overflow
}

func sniffLeadingMultipartBoundary(raw []byte) (string, int, bool) {
	if cand, off, overflow := findMultipartBoundaryBounded(raw); cand != "" || overflow {
		return cand, off, overflow
	}
	firstNonWS := 0
	for firstNonWS < len(raw) && (raw[firstNonWS] == ' ' || raw[firstNonWS] == '\t' || raw[firstNonWS] == '\r' || raw[firstNonWS] == '\n') {
		firstNonWS++
	}
	trimmed := raw[firstNonWS:]
	if !bytes.HasPrefix(trimmed, []byte("--")) {
		return "", 0, false
	}
	nl := bytes.IndexByte(trimmed, '\n')
	if nl <= 2 || nl > 260 {
		return "", 0, false
	}
	cand := strings.TrimSpace(string(trimmed[2:nl]))
	cand = strings.TrimSuffix(cand, "--")
	if cand == "" || len(cand) > 256 {
		return "", 0, false
	}
	return cand, firstNonWS, false
}

func truncateValidUTF8Prefix(b []byte) string {
	end := len(b)
	for end > 0 && !utf8.Valid(b[:end]) {
		end--
	}
	return string(b[:end])
}

func parseRawMultipartBounded(raw []byte, contentType string) parsedRawMultipart {
	if len(raw) == 0 {
		return parsedRawMultipart{ok: false, harvestIncomplete: true, failReason: schemaScanErrMultipartMalformed}
	}
	var out parsedRawMultipart
	forceFailClosed := false
	scanSlice := raw
	if len(scanSlice) > maxRawMultipartParseBytes {
		scanSlice = scanSlice[:maxRawMultipartParseBytes]
		forceFailClosed = true
		out.harvestIncomplete = true
		out.failReason = schemaScanErrMultipartTotalBudgetExceeded
	}
	var boundary string
	boundaryStart := 0
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err == nil && strings.EqualFold(mediaType, "multipart/form-data") {
		boundary = params["boundary"]
	} else {
		forceFailClosed = true
		if out.failReason == schemaScanOK {
			out.failReason = schemaScanErrMultipartMissingBoundary
		}
	}
	if boundary == "" || len(boundary) > 256 {
		forceFailClosed = true
		if out.failReason == schemaScanOK {
			out.failReason = schemaScanErrMultipartMissingBoundary
		}
		var overflow bool
		boundary, boundaryStart, overflow = sniffLeadingMultipartBoundary(raw)
		if overflow {
			out.failReason = schemaScanErrMultipartTotalBudgetExceeded
			out.harvestIncomplete = true
			return out
		}
		if boundary == "" {
			out.harvestIncomplete = true
			return out
		}
	} else {
		// Advance past any long single-line RFC 2046 preamble (>4 KiB without '\n')
		// that would otherwise trigger bufio.ErrBufferFull inside mime/multipart.Reader.
		delim := []byte("--" + boundary)
		if !bytes.HasPrefix(bytes.TrimLeft(scanSlice, " \t\r\n"), delim) {
			if idx := bytes.Index(scanSlice, append([]byte("\n--"), []byte(boundary)...)); idx >= 0 {
				boundaryStart = idx + 1
			}
		}
	}
	if boundaryStart > 0 && boundaryStart < len(scanSlice) {
		scanSlice = scanSlice[boundaryStart:]
	}
	mr := multipart.NewReader(bytes.NewReader(scanSlice), boundary)
	var totalBytes int64
	for partIdx := 0; ; partIdx++ {
		if partIdx >= maxRawMultipartParts {
			out.ok = false
			out.harvestIncomplete = true
			if out.failReason == schemaScanOK || out.failReason == schemaScanErrMultipartMissingBoundary {
				out.failReason = schemaScanErrMultipartTotalBudgetExceeded
			}
			return out
		}
		part, pErr := mr.NextRawPart()
		if errors.Is(pErr, io.EOF) {
			out.ok = !forceFailClosed
			return out
		}
		if pErr != nil {
			out.ok = false
			out.harvestIncomplete = true
			if out.failReason == schemaScanOK || out.failReason == schemaScanErrMultipartMissingBoundary {
				out.failReason = schemaScanErrMultipartMalformed
			}
			return out
		}
		cd := part.Header.Get("Content-Disposition")
		disp, dispParams, cdErr := mime.ParseMediaType(cd)
		if cdErr != nil || !strings.EqualFold(disp, "form-data") {
			_ = part.Close()
			out.ok = false
			out.harvestIncomplete = true
			if out.failReason == schemaScanOK || out.failReason == schemaScanErrMultipartMissingBoundary {
				out.failReason = schemaScanErrMultipartMalformed
			}
			return out
		}
		fieldName := dispParams["name"]
		fileName, hasFile := dispParams["filename"]
		if !hasFile {
			fileName, hasFile = dispParams["filename*"]
		}
		partCT := strings.TrimSpace(part.Header.Get("Content-Type"))
		if hasFile {
			// Skip file contents without buffering file payload into memory.
			rem := int64(maxRawMultipartParseBytes) - totalBytes
			if rem < 0 {
				rem = 0
			}
			n, copyErr := io.Copy(io.Discard, io.LimitReader(part, rem+1))
			_ = part.Close()
			totalBytes += n
			if copyErr != nil || totalBytes > maxRawMultipartParseBytes {
				out.ok = false
				out.harvestIncomplete = true
				out.failReason = schemaScanErrMultipartTotalBudgetExceeded
				return out
			}
			out.parts = append(out.parts, rawMultipartPartSummary{
				name:        fieldName,
				fileName:    fileName,
				contentType: partCT,
				size:        n,
				isFile:      true,
			})
			continue
		}
		buf, rErr := io.ReadAll(io.LimitReader(part, maxRawMultipartTextFieldBytes+1))
		totalBytes += int64(len(buf))
		if rErr != nil {
			_ = part.Close()
			out.ok = false
			out.harvestIncomplete = true
			if out.failReason == schemaScanOK || out.failReason == schemaScanErrMultipartMissingBoundary {
				out.failReason = schemaScanErrMultipartMalformed
			}
			return out
		}
		if len(buf) > maxRawMultipartTextFieldBytes {
			forceFailClosed = true
			out.harvestIncomplete = true
			if out.failReason == schemaScanOK || out.failReason == schemaScanErrMultipartMissingBoundary {
				out.failReason = schemaScanErrMultipartFieldTooLarge
			}
			if fieldName != "" {
				if prefix := truncateValidUTF8Prefix(buf[:maxRawMultipartTextFieldBytes]); prefix != "" {
					out.parts = append(out.parts, rawMultipartPartSummary{
						name:        fieldName,
						value:       prefix,
						contentType: partCT,
					})
				}
			}
			// Drain remainder of oversized non-file part within the 8 MiB stream budget
			// so subsequent sensitive fields (such as password) are still harvested!
			rem := int64(maxRawMultipartParseBytes) - totalBytes
			if rem < 0 {
				_ = part.Close()
				out.ok = false
				out.failReason = schemaScanErrMultipartTotalBudgetExceeded
				return out
			}
			n, copyErr := io.Copy(io.Discard, io.LimitReader(part, rem+1))
			_ = part.Close()
			totalBytes += n
			if copyErr != nil || totalBytes > maxRawMultipartParseBytes {
				out.ok = false
				out.failReason = schemaScanErrMultipartTotalBudgetExceeded
				return out
			}
			continue
		}
		_ = part.Close()
		if totalBytes > maxRawMultipartParseBytes || !utf8.Valid(buf) {
			forceFailClosed = true
			out.harvestIncomplete = true
			if totalBytes > maxRawMultipartParseBytes {
				out.failReason = schemaScanErrMultipartTotalBudgetExceeded
				return out
			}
			if out.failReason == schemaScanOK || out.failReason == schemaScanErrMultipartMissingBoundary {
				out.failReason = schemaScanErrMultipartMalformed
			}
			continue
		}
		out.parts = append(out.parts, rawMultipartPartSummary{
			name:        fieldName,
			value:       string(buf),
			contentType: partCT,
		})
	}
}

func (r *Redactor) harvestMultipartTextSecret(fieldName, val, partCT string) {
	if r == nil || r.IsOff() || val == "" {
		return
	}
	if isSensitiveOrIdentityFieldName(fieldName, r) {
		r.TrackSecret(val)
		return
	}
	trimmed := strings.TrimSpace(val)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var parsed any
		if dec.Decode(&parsed) == nil {
			var visits int
			r.harvestJSONMapKeySecrets(parsed, false, 0, &visits)
		}
	} else if strings.Contains(strings.ToLower(partCT), "application/x-www-form-urlencoded") {
		harvestDelimitedKVPairs(val, true, func(k string) bool {
			return isSensitiveOrIdentityFieldName(k, r)
		}, func(sec string) {
			r.TrackSecret(sec)
		})
	}
}

var (
	safeMediaTypeTokenRe                    = regexp.MustCompile(`^[A-Za-z0-9!#$&.+^_-]+/[A-Za-z0-9!#$&.+^_-]+$`)
	exactMalformedStructPlaceholderRe       = regexp.MustCompile(`^\[redacted malformed (?:json|xml) body: bytes=\d+ sha256=[0-9a-f]{8}\]$`)
	exactUnparseableMultipartPlaceholderRe  = regexp.MustCompile(`^\[redacted unparseable multipart body: content-type="(?:unknown|[A-Za-z0-9!#$&.+^_-]+/[A-Za-z0-9!#$&.+^_-]+)?" bytes=\d+ sha256=[0-9a-f]{8}\]$`)
	exactTruncatedBodyPlaceholderRe         = regexp.MustCompile(`^\[redacted truncated body: content-type="(?:unknown|[A-Za-z0-9!#$&.+^_-]+/[A-Za-z0-9!#$&.+^_-]+)?"(?: captured=\d+)? total=\d+ bytes sha256=(?:[0-9a-f]{8}|[0-9a-f]{64})\]$`)
	exactIncompleteHarvestRespPlaceholderRe = regexp.MustCompile(`^\[redacted response body: incomplete request secret harvest bytes=\d+ sha256=[0-9a-f]{8}\]$`)
	exactMultipartPayloadPlaceholderRe      = regexp.MustCompile(`^\[REDACTED multipart payload: content-type="(?:unknown|[A-Za-z0-9!#$&.+^_-]+/[A-Za-z0-9!#$&.+^_-]+)?" size=\d+ bytes\]$`)
	exactBinarySummaryPlaceholderRe         = regexp.MustCompile(`^\[binary body: content-type="(?:unknown|[A-Za-z0-9!#$&.+^_-]+/[A-Za-z0-9!#$&.+^_-]+)?" size=\d+ bytes sha256=(?:[0-9a-f]{8}|[0-9a-f]{64})\]$`)
	exactJUnitOmittedMultipartPlaceholderRe = regexp.MustCompile(`^\[[a-z0-9!#$&.+^_-]+/[a-z0-9!#$&.+^_-]+; raw payload omitted, size=\d+ bytes\]$`)
)

func sanitizePlaceholderMediaType(contentType string) string {
	trimmed := strings.TrimSpace(contentType)
	if trimmed == "" {
		return ""
	}
	if mediaType, _, err := mime.ParseMediaType(trimmed); err == nil {
		mt := strings.ToLower(strings.TrimSpace(mediaType))
		if safeMediaTypeTokenRe.MatchString(mt) {
			return mt
		}
	}
	base, _, _ := strings.Cut(trimmed, ";")
	base = strings.ToLower(strings.TrimSpace(base))
	if safeMediaTypeTokenRe.MatchString(base) {
		return base
	}
	return "unknown"
}

func isExactFoxRedactedBodyPlaceholder(trimmed string) bool {
	if trimmed == "" || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return false
	}
	return alreadyStrictRe.MatchString(trimmed) ||
		exactMalformedStructPlaceholderRe.MatchString(trimmed) ||
		exactUnparseableMultipartPlaceholderRe.MatchString(trimmed) ||
		exactTruncatedBodyPlaceholderRe.MatchString(trimmed) ||
		exactIncompleteHarvestRespPlaceholderRe.MatchString(trimmed) ||
		exactMultipartPayloadPlaceholderRe.MatchString(trimmed) ||
		exactBinarySummaryPlaceholderRe.MatchString(trimmed)
}

func startsWithRedactedBracket(s string) bool {
	return len(s) >= 9 && s[0] == '[' && strings.EqualFold(s[:9], "[redacted") &&
		(len(s) == 9 || !isUnicodeAlnum(rune(s[9])))
}

func hasCaseInsensitiveRedactedBracket(s string) bool {
	for i := 0; i+9 <= len(s); i++ {
		if s[i] == '[' && strings.EqualFold(s[i:i+9], "[redacted") {
			if i+9 == len(s) || !isUnicodeAlnum(rune(s[i+9])) {
				return true
			}
		}
	}
	return false
}

// scrubForgedRedactedSpans fails closed on any bracketed "[redacted ...]" or
// "[REDACTED ...]" span that does not strictly match one of Fox's own fixed
// placeholder schemas, preventing forged placeholder envelopes (e.g.
// "[redacted malformed json body: bytes=10 sha256=NOTHEX12]") from smuggling
// secrets in non-sensitive fields.
func (r *Redactor) scrubForgedRedactedSpans(s string) string {
	if r == nil || r.IsOff() || len(s) < 9 || !hasCaseInsensitiveRedactedBracket(s) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for i < len(s) {
		if i+9 <= len(s) && s[i] == '[' && strings.EqualFold(s[i:i+9], "[redacted") &&
			(i+9 == len(s) || !isUnicodeAlnum(rune(s[i+9]))) {
			depth := 1
			end := i + 9
			for end < len(s) && depth > 0 {
				switch s[end] {
				case '[':
					depth++
				case ']':
					depth--
				}
				end++
			}
			// Swallow any unmatched trailing ']' on the same line so forged
			// "[redacted foo ] sha256=SECRET]" cannot split early at the inner ']'.
			extraDepth := 0
			for k := end; k < len(s) && s[k] != '\n' && s[k] != '\r'; k++ {
				if s[k] == '[' {
					extraDepth++
				} else if s[k] == ']' {
					if extraDepth == 0 {
						end = k + 1
					} else {
						extraDepth--
					}
				}
			}
			cand := s[i:end]
			if cand == "[REDACTED]" || isExactFoxRedactedBodyPlaceholder(cand) {
				out.WriteString(cand)
			} else {
				out.WriteString(r.MaskValue(cand))
			}
			i = end
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// RedactBody sanitizes JSON, form-urlencoded, structured/raw multipart, XML, or free-text HTTP bodies.
func (r *Redactor) RedactBody(body, contentType string) string {
	if r.IsOff() || body == "" {
		return body
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "[REDACTED]" || isExactFoxRedactedBodyPlaceholder(trimmed) {
		return body
	}
	out := r.redactBodyInner(body, trimmed, contentType)
	if startsWithRedactedBracket(trimmed) {
		outTrim := strings.TrimSpace(out)
		if outTrim != "[REDACTED]" && !isExactFoxRedactedBodyPlaceholder(outTrim) && !isFoxMultipartSummaryBody(outTrim) {
			return r.MaskValue(trimmed)
		}
	}
	return out
}

func (r *Redactor) redactBodyInner(body, trimmed, contentType string) string {
	ctLower := strings.ToLower(contentType)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err == nil {
			var visits int
			r.harvestJSONMapKeySecrets(parsed, false, 0, &visits)
			redacted := r.redactAny("", parsed)
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if strings.Contains(body, "\n  ") {
				enc.SetIndent("", "  ")
			}
			if err := enc.Encode(redacted); err == nil {
				return strings.TrimSuffix(buf.String(), "\n")
			}
		}
	}
	if isFoxMultipartSummaryBody(trimmed) {
		return r.redactMultipartSummaryBody(body)
	}
	if isMultipartContentType(contentType) || looksLikeRawMultipartPayload(ctLower, []byte(trimmed)) || looksLikeRawMultipartBody(trimmed) {
		return r.redactRawMultipartBody(body, contentType)
	}
	if strings.Contains(ctLower, "application/x-www-form-urlencoded") {
		harvestDelimitedKVPairs(body, true, func(k string) bool {
			return isSensitiveOrIdentityFieldName(k, r)
		}, func(sec string) {
			r.TrackSecret(sec)
		})
		if vals, err := url.ParseQuery(body); err == nil && len(vals) > 0 && !strings.Contains(body, ";") {
			if out, changed := r.redactDelimitedQuery(body); changed {
				return out
			}
			return r.scrubDiagnosticText(body)
		}
		if out, changed := r.redactDelimitedQuery(body); changed {
			return out
		}
	}
	if strings.Contains(ctLower, "xml") || (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) {
		return r.redactXMLTags(body)
	}
	if strings.HasPrefix(trimmed, "<") {
		return r.redactXMLTags(body)
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.Contains(ctLower, "json") {
		return r.redactMalformedJSONBody(body)
	}
	return r.scrubDiagnosticText(body)
}

var (
	multipartSummaryFieldRe  = regexp.MustCompile(`(?m)^(-- field ")((?:[^"\\]|\\.)*)": "(.*)"$`)
	multipartSummaryFileLead = regexp.MustCompile(`^(\s*-- file\s+)"((?:[^"\\]|\\.)*)"(:.*)$`)
	multipartSummaryFileName = regexp.MustCompile(`filename="((?:[^"\\]|\\.)*)"`)
	multipartSummarySourceRe = regexp.MustCompile(`\(source=([^)\r\n]+)\)`)
	malformedJSONStringKVRe  = regexp.MustCompile(`"((?:[^"\\]|\\.)+)"(\s*:\s*)"((?:[^"\\]|\\.)*)"`)
	malformedJSONScalarKVRe  = regexp.MustCompile(`"((?:[^"\\]|\\.)+)"(\s*:\s*)(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false)`)
	malformedJSONKeyColonRe  = regexp.MustCompile(`"((?:[^"\\]|\\.)+)"\s*:\s*`)
	xmlTagOrAttrIdentRe      = regexp.MustCompile(`(?:<\s*[/?!]?\s*([A-Za-z_][A-Za-z0-9_.:-]*)|([A-Za-z_][A-Za-z0-9_.:-]*)\s*=)`)
)

func isCrossPlatformAbsPath(p string) bool {
	s := strings.TrimSpace(p)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
		return true
	}
	if len(s) >= 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' {
		return true
	}
	return false
}

func extractSafeBaseFileName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, "//") {
		norm := strings.Trim(strings.ReplaceAll(s, `\`, "/"), "/")
		if norm == "" {
			return ""
		}
		parts := strings.Split(norm, "/")
		if len(parts) <= 2 {
			return ""
		}
		s = parts[len(parts)-1]
	} else {
		if len(s) >= 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' {
			s = s[2:]
		}
		s = strings.TrimRight(s, `/\`)
		if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
			s = s[idx+1:]
		}
	}
	s = strings.TrimSpace(s)
	if s == "" || s == "." || s == ".." {
		return ""
	}
	return s
}

func safeReportUploadFileName(fileName, filePath string) string {
	if base := extractSafeBaseFileName(fileName); base != "" {
		return base
	}
	if base := extractSafeBaseFileName(filePath); base != "" {
		return base
	}
	return "file"
}

func (r *Redactor) redactStructuredFileName(name string) string {
	if r == nil || r.IsOff() || name == "" {
		return name
	}
	out := r.scrubDiagnosticText(name)
	short := r.collectShortStructuredSecrets()
	if len(short) == 0 {
		return out
	}
	for _, tok := range short {
		if !strings.Contains(out, tok) {
			continue
		}
		masked := r.MaskValue(tok)
		spans := findDiagnosticProtectedSpans(out)
		if len(spans) == 0 {
			out = replaceShortTokenWithBoundaries(out, tok, masked, false)
			continue
		}
		var sb strings.Builder
		last := 0
		for _, sp := range spans {
			if sp.start > last {
				sb.WriteString(replaceShortTokenWithBoundaries(out[last:sp.start], tok, masked, false))
			}
			sb.WriteString(out[sp.start:sp.end])
			last = sp.end
		}
		if last < len(out) {
			sb.WriteString(replaceShortTokenWithBoundaries(out[last:], tok, masked, false))
		}
		out = sb.String()
	}
	return out
}

func (r *Redactor) sanitizeFoxMultipartSummaryFileLines(body string) string {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		mLead := multipartSummaryFileLead.FindStringSubmatch(line)
		if len(mLead) != 4 {
			continue
		}
		fieldName := mLead[2]
		if unq, err := strconv.Unquote(`"` + fieldName + `"`); err == nil {
			fieldName = unq
		}
		rest := mLead[3]
		rest = multipartSummaryFileName.ReplaceAllStringFunc(rest, func(seg string) string {
			m := multipartSummaryFileName.FindStringSubmatch(seg)
			if len(m) != 2 {
				return seg
			}
			rawName := m[1]
			if unq, err := strconv.Unquote(`"` + rawName + `"`); err == nil {
				rawName = unq
			}
			baseName := safeReportUploadFileName(rawName, "")
			return fmt.Sprintf("filename=%q", r.redactStructuredFileName(baseName))
		})
		rest = multipartSummarySourceRe.ReplaceAllStringFunc(rest, func(seg string) string {
			m := multipartSummarySourceRe.FindStringSubmatch(seg)
			if len(m) != 2 {
				return seg
			}
			src := strings.TrimSpace(m[1])
			if src != "in-memory" {
				if isCrossPlatformAbsPath(src) {
					src = safeReportUploadFileName("", src)
				}
				src = r.redactStructuredFileName(src)
			}
			return "(source=" + src + ")"
		})
		lines[i] = fmt.Sprintf("%s%q%s", mLead[1], r.redactMapKey(fieldName), rest)
	}
	return strings.Join(lines, "\n")
}

func (r *Redactor) redactMultipartSummaryBody(body string) string {
	out := multipartSummaryFieldRe.ReplaceAllStringFunc(body, func(line string) string {
		m := multipartSummaryFieldRe.FindStringSubmatch(line)
		if len(m) != 4 {
			return line
		}
		fieldName := m[2]
		if unq, err := strconv.Unquote(`"` + fieldName + `"`); err == nil {
			fieldName = unq
		}
		rawVal := m[3]
		if unq, err := strconv.Unquote(`"` + rawVal + `"`); err == nil {
			rawVal = unq
		}
		r.harvestMultipartTextSecret(fieldName, rawVal, "")
		safeName := r.redactMapKey(fieldName)
		if isSensitiveOrIdentityFieldName(fieldName, r) {
			return fmt.Sprintf(`-- field %q: %q`, safeName, r.MaskValue(rawVal))
		}
		if t := strings.TrimSpace(rawVal); (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
			return fmt.Sprintf(`-- field %q: %q`, safeName, r.RedactBody(rawVal, "application/json"))
		}
		return fmt.Sprintf(`-- field %q: %q`, safeName, r.scrubDiagnosticText(rawVal))
	})
	out = r.sanitizeFoxMultipartSummaryFileLines(out)
	return r.scrubDiagnosticText(out)
}

func (r *Redactor) redactMalformedJSONBody(body string) string {
	out := malformedJSONStringKVRe.ReplaceAllStringFunc(body, func(seg string) string {
		m := malformedJSONStringKVRe.FindStringSubmatch(seg)
		if len(m) != 4 {
			return seg
		}
		rawKey := m[1]
		if unqK, err := strconv.Unquote(`"` + rawKey + `"`); err == nil {
			rawKey = unqK
		}
		rawVal := m[3]
		if unqV, err := strconv.Unquote(`"` + rawVal + `"`); err == nil {
			rawVal = unqV
		}
		safeKey := r.redactMapKey(rawKey)
		keyQuoted, _ := json.Marshal(safeKey)
		if isSensitiveOrIdentityFieldName(rawKey, r) || r.isExactCredential(rawVal) {
			r.TrackSecret(rawVal)
			masked := r.MaskValue(rawVal)
			valQuoted, _ := json.Marshal(masked)
			return string(keyQuoted) + m[2] + string(valQuoted)
		}
		cleanVal := r.scrubDiagnosticText(rawVal)
		valQuoted, _ := json.Marshal(cleanVal)
		return string(keyQuoted) + m[2] + string(valQuoted)
	})

	out = malformedJSONScalarKVRe.ReplaceAllStringFunc(out, func(seg string) string {
		m := malformedJSONScalarKVRe.FindStringSubmatch(seg)
		if len(m) != 4 {
			return seg
		}
		rawKey := m[1]
		if unqK, err := strconv.Unquote(`"` + rawKey + `"`); err == nil {
			rawKey = unqK
		}
		rawScalar := m[3]
		safeKey := r.redactMapKey(rawKey)
		keyQuoted, _ := json.Marshal(safeKey)
		if isSensitiveOrIdentityFieldName(rawKey, r) || r.isExactCredential(rawScalar) {
			r.TrackMapKeySecret(rawScalar)
			masked := r.MaskValue(rawScalar)
			valQuoted, _ := json.Marshal(masked)
			return string(keyQuoted) + m[2] + string(valQuoted)
		}
		return string(keyQuoted) + m[2] + rawScalar
	})

	// Fail closed if any sensitive key precedes an array '[', nested object '{',
	// unclosed string '"...', or truncated non-null token in malformed JSON.
	for _, loc := range malformedJSONKeyColonRe.FindAllStringSubmatchIndex(out, -1) {
		if len(loc) < 4 {
			continue
		}
		rawKey := out[loc[2]:loc[3]]
		if unqK, err := strconv.Unquote(`"` + rawKey + `"`); err == nil {
			rawKey = unqK
		}
		if !isSensitiveOrIdentityFieldName(rawKey, r) {
			continue
		}
		valPos := loc[1]
		if valPos >= len(out) {
			return fmt.Sprintf("[redacted malformed json body: bytes=%d sha256=%s]", len(body), shortSHA256Hex8(body))
		}
		switch out[valPos] {
		case '[', '{':
			return fmt.Sprintf("[redacted malformed json body: bytes=%d sha256=%s]", len(body), shortSHA256Hex8(body))
		case '"':
			closed := false
			for p := valPos + 1; p < len(out); p++ {
				if out[p] == '\\' {
					p++
					continue
				}
				if out[p] == '"' {
					closed = true
					break
				}
			}
			if !closed {
				return fmt.Sprintf("[redacted malformed json body: bytes=%d sha256=%s]", len(body), shortSHA256Hex8(body))
			}
		default:
			if !strings.HasPrefix(out[valPos:], "null") {
				return fmt.Sprintf("[redacted malformed json body: bytes=%d sha256=%s]", len(body), shortSHA256Hex8(body))
			}
		}
	}
	return r.scrubDiagnosticText(out)
}

func (r *Redactor) redactRawMultipartBody(body, contentType string) string {
	parsed := parseRawMultipartBounded([]byte(body), contentType)
	for _, p := range parsed.parts {
		if !p.isFile {
			r.harvestMultipartTextSecret(p.name, p.value, p.contentType)
		}
	}
	if parsed.harvestIncomplete {
		r.markHarvestIncomplete()
	}
	if !parsed.ok {
		return fmt.Sprintf("[redacted unparseable multipart body: content-type=%q bytes=%d sha256=%s]", sanitizePlaceholderMediaType(contentType), len(body), shortSHA256Hex8(body))
	}
	lines := make([]string, 0, len(parsed.parts))
	for _, p := range parsed.parts {
		safeName := r.redactMapKey(p.name)
		if p.isFile {
			safeFile := r.redactStructuredFileName(safeReportUploadFileName(p.fileName, ""))
			ct := nonEmptyOr(sanitizePlaceholderMediaType(p.contentType), "application/octet-stream")
			lines = append(lines, fmt.Sprintf(`-- file %q: filename=%q content-type=%q (%d bytes)`, safeName, safeFile, ct, p.size))
			continue
		}
		var safeVal string
		if isSensitiveOrIdentityFieldName(p.name, r) {
			safeVal = r.MaskValue(p.value)
		} else if trimmed := strings.TrimSpace(p.value); (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
			safeVal = r.RedactBody(p.value, nonEmptyOr(p.contentType, "application/json"))
		} else {
			safeVal = r.scrubDiagnosticText(p.value)
		}
		lines = append(lines, fmt.Sprintf(`-- field %q: %q`, safeName, safeVal))
	}
	return strings.Join(lines, "\n")
}

const (
	maxXMLRedactBytes  = 4 << 20
	maxXMLRedactDepth  = 128
	maxXMLRedactTokens = 100000
)

func xmlLocalIdent(name string) string {
	if idx := strings.LastIndexByte(name, ':'); idx >= 0 {
		return name[idx+1:]
	}
	return name
}

func xmlContainsAnySensitiveIdentifier(raw string, r *Redactor) bool {
	window := raw
	if len(window) > maxXMLRedactBytes {
		window = window[:maxXMLRedactBytes]
	}
	idx := 0
	for idx < len(window) {
		lt := strings.IndexByte(window[idx:], '<')
		if lt < 0 {
			break
		}
		tagStart := idx + lt
		gt := strings.IndexByte(window[tagStart:], '>')
		var chunk string
		if gt < 0 {
			chunk = window[tagStart:]
			idx = len(window)
		} else {
			chunk = window[tagStart : tagStart+gt+1]
			idx = tagStart + gt + 1
		}
		for _, m := range xmlTagOrAttrIdentRe.FindAllStringSubmatch(chunk, -1) {
			ident := m[1]
			if ident == "" {
				ident = m[2]
			}
			if ident != "" && isSensitiveOrIdentityFieldName(xmlLocalIdent(ident), r) {
				return true
			}
		}
	}
	return false
}

func xmlEscapeCharData(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func xmlEscapeAttrValue(s string, quote byte) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			if quote == '"' {
				b.WriteString("&quot;")
			} else {
				b.WriteByte('"')
			}
		case '\'':
			if quote == '\'' {
				b.WriteString("&apos;")
			} else {
				b.WriteByte('\'')
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func (r *Redactor) rewriteXMLOpenTagAttrs(rawSlice string, elemSens bool, attrs []xml.Attr) (string, bool) {
	if len(attrs) == 0 {
		return rawSlice, false
	}
	lt := strings.IndexByte(rawSlice, '<')
	if lt < 0 {
		return rawSlice, false
	}
	var out strings.Builder
	out.Grow(len(rawSlice))
	out.WriteString(rawSlice[:lt])
	openTag := rawSlice[lt:]
	n := len(openTag)
	i := 1
	for i < n && openTag[i] != ' ' && openTag[i] != '\t' && openTag[i] != '\r' && openTag[i] != '\n' && openTag[i] != '/' && openTag[i] != '>' {
		i++
	}
	out.WriteString(openTag[:i])
	changed := false
	attrIdx := 0
	for i < n {
		wsStart := i
		for i < n && (openTag[i] == ' ' || openTag[i] == '\t' || openTag[i] == '\r' || openTag[i] == '\n') {
			i++
		}
		out.WriteString(openTag[wsStart:i])
		if i >= n || openTag[i] == '>' || (openTag[i] == '/' && i+1 < n && openTag[i+1] == '>') {
			out.WriteString(openTag[i:])
			break
		}
		nameStart := i
		for i < n && openTag[i] != '=' && openTag[i] != ' ' && openTag[i] != '\t' && openTag[i] != '\r' && openTag[i] != '\n' && openTag[i] != '>' && openTag[i] != '/' {
			i++
		}
		attrRawName := openTag[nameStart:i]
		out.WriteString(attrRawName)
		eqWSStart := i
		for i < n && (openTag[i] == ' ' || openTag[i] == '\t' || openTag[i] == '\r' || openTag[i] == '\n') {
			i++
		}
		if i >= n || openTag[i] != '=' {
			out.WriteString(openTag[eqWSStart:i])
			continue
		}
		i++ // include '='
		for i < n && (openTag[i] == ' ' || openTag[i] == '\t' || openTag[i] == '\r' || openTag[i] == '\n') {
			i++
		}
		out.WriteString(openTag[eqWSStart:i])
		if i >= n || (openTag[i] != '"' && openTag[i] != '\'') {
			out.WriteString(openTag[i:])
			break
		}
		quote := openTag[i]
		out.WriteByte(quote)
		i++
		valEndRel := strings.IndexByte(openTag[i:], quote)
		if valEndRel < 0 {
			out.WriteString(openTag[i:])
			break
		}
		rawAttrVal := openTag[i : i+valEndRel]
		decodedVal := rawAttrVal
		attrLocal := xmlLocalIdent(attrRawName)
		if attrIdx < len(attrs) {
			decodedVal = attrs[attrIdx].Value
			attrLocal = xmlLocalIdent(attrs[attrIdx].Name.Local)
		}
		attrIdx++
		newVal := decodedVal
		if elemSens || r.IsSensitiveKey(attrLocal) || r.isExactCredential(decodedVal) || r.isExactNonTrivialMapKeySecret(decodedVal) {
			if decodedVal != "" {
				newVal = r.MaskValue(decodedVal)
			}
		} else if IsURLHeaderName(attrLocal) || strings.Contains(decodedVal, "://") {
			newVal = r.scrubURLsInText(decodedVal)
		} else {
			newVal = r.scrubDiagnosticText(decodedVal)
		}
		if newVal != decodedVal {
			out.WriteString(xmlEscapeAttrValue(newVal, quote))
			changed = true
		} else {
			out.WriteString(rawAttrVal)
		}
		out.WriteByte(quote)
		i += valEndRel + 1
	}
	if !changed {
		return rawSlice, false
	}
	return out.String(), true
}

func splitLeadingTrailingSpace(s string) (lead, core, trail string) {
	trimmedLeft := strings.TrimLeftFunc(s, unicode.IsSpace)
	if trimmedLeft == "" {
		return s, "", ""
	}
	leadLen := len(s) - len(trimmedLeft)
	core = strings.TrimRightFunc(trimmedLeft, unicode.IsSpace)
	return s[:leadLen], core, trimmedLeft[len(core):]
}

func isXMLGenericValueChildTag(local string) bool {
	switch strings.ToLower(strings.TrimSpace(local)) {
	case "item", "items", "value", "values", "val", "entry", "entries", "element", "elem", "string", "str", "raw", "text", "data":
		return true
	default:
		return false
	}
}

// isXMLAuthWrapperOnlyTag reports whether local is classified as sensitive
// solely due to the word "auth" (e.g. <auth><user>alice</user><password>...</password></auth>).
// Such tags mask direct leaf text/CDATA and generic <item>/<value> children,
// without blanking non-sensitive named sibling fields like <user>alice</user>.
func isXMLAuthWrapperOnlyTag(local string, r *Redactor) bool {
	toks := splitIdentifierTokens(local)
	if len(toks) == 0 {
		return false
	}
	var withoutAuth []string
	sawAuth := false
	for _, tk := range toks {
		if tk == "auth" {
			sawAuth = true
			continue
		}
		withoutAuth = append(withoutAuth, tk)
	}
	if !sawAuth {
		return false
	}
	if len(withoutAuth) == 0 {
		return true
	}
	return !r.IsSensitiveKey(strings.Join(withoutAuth, "_"))
}

// redactXMLTags performs bounded streaming XML redaction using encoding/xml.Decoder
// with in-place byte-offset replacements, covering sensitive leaf elements, CDATA
// sections, mixed text+CDATA runs, nested subtrees under sensitive parent tags,
// and sensitive XML attributes while failing closed on malformed sensitive XML
// and leaving benign non-sensitive HTML error pages readable.
func (r *Redactor) redactXMLTags(body string) string {
	if len(body) > maxXMLRedactBytes {
		if xmlContainsAnySensitiveIdentifier(body, r) {
			return fmt.Sprintf("[redacted malformed xml body: bytes=%d sha256=%s]", len(body), shortSHA256Hex8(body))
		}
		return r.scrubDiagnosticText(body)
	}

	type xmlElemFrame struct {
		space       string
		local       string
		directSens  bool
		subtreeSens bool
		identOnly   bool
		authWrapper bool
	}
	type xmlByteSpanEdit struct {
		start int
		end   int
		repl  string
	}

	dec := xml.NewDecoder(strings.NewReader(body))
	dec.Strict = true
	dec.Entity = xml.HTMLEntity

	var stack []xmlElemFrame
	var edits []xmlByteSpanEdit
	subtreeSensDepth := 0
	sawSensitive := false
	sawElement := false
	parseFailed := false
	tokenCount := 0

	currentCharSens := func() (mask bool, harvestIdent bool) {
		if subtreeSensDepth > 0 {
			return true, false
		}
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.directSens {
				return true, false
			}
			if top.identOnly {
				return false, true
			}
		}
		return false, false
	}

	inCharRun := false
	charRunStart := 0
	charRunEnd := 0
	charRunSens := false
	charRunIdent := false
	var charRunBuf strings.Builder

	flushCharRun := func() {
		if !inCharRun {
			return
		}
		rawText := charRunBuf.String()
		inCharRun = false
		charRunBuf.Reset()
		lead, core, trail := splitLeadingTrailingSpace(rawText)
		if core == "" {
			return
		}
		if charRunSens {
			r.TrackSecret(core)
			masked := r.MaskValue(core)
			edits = append(edits, xmlByteSpanEdit{
				start: charRunStart,
				end:   charRunEnd,
				repl:  lead + xmlEscapeCharData(masked) + trail,
			})
			return
		}
		if charRunIdent {
			r.TrackMapKeySecret(core)
		}
		if strings.Contains(rawText, "://") && (strings.Contains(rawText, "?") || strings.Contains(rawText, "#") || strings.Contains(rawText, "@")) {
			HarvestURLStringSecrets(core, false, func(k string) bool {
				return isSensitiveOrIdentityFieldName(k, r)
			}, func(sec string) {
				r.TrackSecret(sec)
			})
		}
		clean := r.scrubDiagnosticText(rawText)
		if clean != rawText {
			edits = append(edits, xmlByteSpanEdit{
				start: charRunStart,
				end:   charRunEnd,
				repl:  xmlEscapeCharData(clean),
			})
		}
	}

	for {
		tokenCount++
		if tokenCount > maxXMLRedactTokens {
			parseFailed = true
			break
		}
		before := int(dec.InputOffset())
		tok, err := dec.RawToken()
		after := int(dec.InputOffset())
		if errors.Is(err, io.EOF) {
			flushCharRun()
			if len(stack) != 0 || !sawElement {
				parseFailed = true
			}
			break
		}
		if err != nil {
			if inCharRun && charRunSens {
				if _, core, _ := splitLeadingTrailingSpace(charRunBuf.String()); core != "" && utf8.ValidString(core) {
					r.TrackSecret(core)
				}
				inCharRun = false
				charRunBuf.Reset()
			}
			parseFailed = true
			break
		}

		switch t := tok.(type) {
		case xml.CharData:
			if !inCharRun {
				inCharRun = true
				charRunStart = before
				charRunEnd = after
				charRunSens, charRunIdent = currentCharSens()
			} else {
				charRunEnd = after
			}
			charRunBuf.Write(t)
		case xml.StartElement:
			flushCharRun()
			sawElement = true
			if len(stack)+1 > maxXMLRedactDepth {
				parseFailed = true
				break
			}
			local := xmlLocalIdent(t.Name.Local)
			elemKeySens := r.IsSensitiveKey(local)
			authWrap := elemKeySens && isXMLAuthWrapperOnlyTag(local, r)
			parentAuthWrap := len(stack) > 0 && stack[len(stack)-1].authWrapper
			directSens := elemKeySens || (parentAuthWrap && isXMLGenericValueChildTag(local))
			propSubtree := (elemKeySens && !authWrap) || (parentAuthWrap && isXMLGenericValueChildTag(local))
			identOnly := !directSens && IsIdentityFieldName(local)
			if directSens || identOnly {
				sawSensitive = true
			}
			attrForceElemSens := propSubtree || (directSens && !authWrap)
			if len(t.Attr) > 0 {
				for _, attr := range t.Attr {
					aLocal := xmlLocalIdent(attr.Name.Local)
					if attrForceElemSens || r.IsSensitiveKey(aLocal) {
						sawSensitive = true
						if strings.TrimSpace(attr.Value) != "" {
							r.TrackSecret(attr.Value)
						}
					} else if IsIdentityFieldName(aLocal) {
						sawSensitive = true
						if strings.TrimSpace(attr.Value) != "" {
							r.TrackMapKeySecret(attr.Value)
						}
					} else if IsURLHeaderName(aLocal) || strings.Contains(attr.Value, "://") {
						HarvestURLStringSecrets(attr.Value, false, func(k string) bool {
							return isSensitiveOrIdentityFieldName(k, r)
						}, func(sec string) {
							r.TrackSecret(sec)
						})
					}
				}
				if rewritten, ok := r.rewriteXMLOpenTagAttrs(body[before:after], attrForceElemSens, t.Attr); ok {
					edits = append(edits, xmlByteSpanEdit{start: before, end: after, repl: rewritten})
				}
			}
			stack = append(stack, xmlElemFrame{
				space:       t.Name.Space,
				local:       t.Name.Local,
				directSens:  directSens,
				subtreeSens: propSubtree,
				identOnly:   identOnly,
				authWrapper: authWrap,
			})
			if propSubtree {
				subtreeSensDepth++
			}
		case xml.EndElement:
			flushCharRun()
			if len(stack) == 0 {
				parseFailed = true
				break
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if top.space != t.Name.Space || top.local != t.Name.Local {
				parseFailed = true
				break
			}
			if top.subtreeSens {
				subtreeSensDepth--
			}
		case xml.Comment:
			flushCharRun()
			origC := string(t)
			cSens, _ := currentCharSens()
			spanStart := before
			if lt := strings.IndexByte(body[before:after], '<'); lt > 0 {
				spanStart = before + lt
			}
			if cSens {
				if trimmedC := strings.TrimSpace(origC); trimmedC != "" {
					r.TrackSecret(trimmedC)
					masked := strings.ReplaceAll(r.MaskValue(trimmedC), "--", "- -")
					edits = append(edits, xmlByteSpanEdit{start: spanStart, end: after, repl: "<!--" + masked + "-->"})
				}
			} else if cleanC := r.scrubDiagnosticText(origC); cleanC != origC {
				edits = append(edits, xmlByteSpanEdit{start: spanStart, end: after, repl: "<!--" + strings.ReplaceAll(cleanC, "--", "- -") + "-->"})
			}
		case xml.ProcInst:
			flushCharRun()
			cSens, cIdent := currentCharSens()
			instRaw := string(t.Inst)
			instTrim := strings.TrimSpace(instRaw)
			targetTrim := strings.TrimSpace(t.Target)
			isRootXMLDecl := len(stack) == 0 && strings.EqualFold(targetTrim, "xml")
			spanStart := before
			if lt := strings.IndexByte(body[before:after], '<'); lt > 0 {
				spanStart = before + lt
			}
			if cSens {
				if instTrim != "" {
					r.TrackSecret(instTrim)
				}
				if targetTrim != "" && !strings.EqualFold(targetTrim, "xml") {
					if instTrim == "" {
						r.TrackSecret(targetTrim)
					} else {
						r.TrackMapKeySecret(targetTrim)
					}
				}
				combined := strings.TrimSpace(targetTrim + " " + instTrim)
				masked := xmlEscapeCharData(r.MaskValue(nonEmptyOr(combined, "pi")))
				edits = append(edits, xmlByteSpanEdit{start: spanStart, end: after, repl: masked})
			} else if cIdent && instTrim != "" {
				r.TrackMapKeySecret(instTrim)
			} else if !isRootXMLDecl {
				if clean := r.scrubDiagnosticText(instRaw); clean != instRaw {
					safeClean := strings.ReplaceAll(clean, "?>", "? >")
					edits = append(edits, xmlByteSpanEdit{start: spanStart, end: after, repl: "<?" + t.Target + " " + safeClean + "?>"})
				}
			}
		case xml.Directive:
			flushCharRun()
			cSens, cIdent := currentCharSens()
			dirRaw := string(t)
			dirTrim := strings.TrimSpace(dirRaw)
			spanStart := before
			if lt := strings.IndexByte(body[before:after], '<'); lt > 0 {
				spanStart = before + lt
			}
			if cSens {
				if dirTrim != "" {
					r.TrackSecret(dirTrim)
					for _, tok := range strings.Fields(dirTrim) {
						tok = strings.Trim(tok, `"'`)
						if tok != "" && !strings.EqualFold(tok, "NOTATION") && !strings.EqualFold(tok, "ENTITY") &&
							!strings.EqualFold(tok, "SYSTEM") && !strings.EqualFold(tok, "PUBLIC") && !strings.EqualFold(tok, "DOCTYPE") {
							r.TrackMapKeySecret(tok)
						}
					}
				}
				masked := xmlEscapeCharData(r.MaskValue(nonEmptyOr(dirTrim, "directive")))
				edits = append(edits, xmlByteSpanEdit{start: spanStart, end: after, repl: masked})
			} else {
				if cIdent && dirTrim != "" {
					r.TrackMapKeySecret(dirTrim)
				}
				if clean := r.scrubDiagnosticText(dirRaw); clean != dirRaw {
					safeClean := strings.ReplaceAll(strings.ReplaceAll(clean, "<", "&lt;"), ">", "&gt;")
					edits = append(edits, xmlByteSpanEdit{start: spanStart, end: after, repl: "<!--" + strings.ReplaceAll(safeClean, "--", "- -") + "-->"})
				}
			}
		default:
			flushCharRun()
		}
		if parseFailed {
			break
		}
	}

	cSensNow, _ := currentCharSens()
	if parseFailed {
		if sawSensitive || cSensNow || xmlContainsAnySensitiveIdentifier(body, r) {
			return fmt.Sprintf("[redacted malformed xml body: bytes=%d sha256=%s]", len(body), shortSHA256Hex8(body))
		}
		return r.scrubDiagnosticText(body)
	}
	if len(edits) == 0 {
		return r.scrubDiagnosticText(body)
	}
	var out strings.Builder
	out.Grow(len(body) + len(edits)*24)
	cursor := 0
	for _, ed := range edits {
		if ed.start < cursor || ed.end < ed.start || ed.end > len(body) {
			continue
		}
		out.WriteString(body[cursor:ed.start])
		out.WriteString(ed.repl)
		cursor = ed.end
	}
	out.WriteString(body[cursor:])
	return r.scrubDiagnosticText(out.String())
}

func (r *Redactor) harvestJSONMapKeySecrets(v any, inheritedSens bool, depth int, visits *int) {
	if r == nil || r.IsOff() || v == nil || depth > 68 {
		return
	}
	*visits++
	if *visits > maxSchemaVisitOps {
		return
	}
	switch val := v.(type) {
	case string:
		if inheritedSens && strings.TrimSpace(val) != "" {
			r.TrackSecret(val)
		} else if strings.Contains(val, "://") && (strings.Contains(val, "?") || strings.Contains(val, "#") || strings.Contains(val, "@")) {
			HarvestURLStringSecrets(val, false, func(k string) bool {
				return isSensitiveOrIdentityFieldName(k, r)
			}, func(sec string) {
				r.TrackSecret(sec)
			})
		}
	case json.Number:
		if inheritedSens {
			r.TrackMapKeySecret(val.String())
		}
	case map[string]any:
		for k, child := range val {
			childSens := inheritedSens || isSensitiveOrIdentityFieldName(k, r)
			r.harvestJSONMapKeySecrets(child, childSens, depth+1, visits)
		}
	case []any:
		for _, elem := range val {
			r.harvestJSONMapKeySecrets(elem, inheritedSens, depth+1, visits)
		}
	}
}

func (r *Redactor) redactMapKey(k string) string {
	if r.IsOff() || k == "" {
		return k
	}
	trimmed := strings.TrimSpace(k)
	if r.isExactCredential(k) || r.matchesMapKeySecret(k) || credPrefixKeyRe.MatchString(trimmed) || jwtPrefixKeyRe.MatchString(trimmed) {
		return r.MaskValue(k)
	}
	return r.ScrubText(k)
}

func (r *Redactor) redactAny(key string, val any) any {
	if r.IsOff() {
		return val
	}
	sensKey := key != "" && r.IsSensitiveKey(key)
	switch v := val.(type) {
	case string:
		if sensKey || r.isExactCredential(v) {
			return r.MaskValue(v)
		}
		if strings.Contains(v, "://") {
			return r.scrubForgedRedactedSpans(r.scrubURLsInText(v))
		}
		return r.scrubForgedRedactedSpans(r.ScrubText(v))
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			childKey := k
			if sensKey && !r.IsSensitiveKey(k) {
				childKey = key
			}
			out[r.redactMapKey(k)] = r.redactAny(childKey, item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, item := range v {
			safeK := r.redactMapKey(k)
			if sensKey || r.IsSensitiveKey(k) {
				out[safeK] = r.MaskValue(item)
			} else if strings.Contains(item, "://") {
				out[safeK] = r.scrubURLsInText(item)
			} else {
				out[safeK] = r.ScrubText(item)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		elemKey := ""
		if sensKey {
			elemKey = key
		}
		for i, item := range v {
			out[i] = r.redactAny(elemKey, item)
		}
		return out
	case []string:
		out := make([]string, len(v))
		for i, item := range v {
			if sensKey {
				out[i] = r.MaskValue(item)
			} else if strings.Contains(item, "://") {
				out[i] = r.scrubURLsInText(item)
			} else {
				out[i] = r.ScrubText(item)
			}
		}
		return out
	default:
		if sensKey {
			if val == nil {
				return nil
			}
			return r.MaskValue(formatScalar(val))
		}
		if val != nil && r.isExactCredential(formatScalar(val)) {
			return r.MaskValue(formatScalar(val))
		}
		return val
	}
}

// RedactCaseReport sanitizes a CaseReport in place using this Redactor.
// When c has not yet been redacted at r.Mode() (e.g. post-run export of a
// RedactOff run), truncated structured bodies that cannot be safely JSON-parsed
// are replaced with safe summaries.
func (r *Redactor) RedactCaseReport(c *CaseReport) {
	if r.IsOff() || c == nil {
		return
	}
	replaceUnsafeTruncated := redactModeRank(RedactMode(c.RedactMode)) < redactModeRank(r.Mode())
	r.redactCaseReport(c, replaceUnsafeTruncated)
}

func (r *Redactor) harvestCaseSecrets(c *CaseReport) {
	if r.IsOff() || c == nil {
		return
	}
	if len(c.Exports) > 0 {
		r.ObserveMap(c.Exports)
	}
	for i := range c.Steps {
		r.harvestStepSecrets(&c.Steps[i])
	}
}

func (r *Redactor) harvestMultipartCurlSecrets(items []string) {
	if r == nil || r.IsOff() || len(items) == 0 {
		return
	}
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if isSensitiveOrIdentityFieldName(k, r) {
			if v != "" && !isAlreadyMaskedLiteral(v) {
				r.TrackSecret(v)
			}
			continue
		}
		if strings.HasPrefix(v, "@") {
			continue
		}
		r.harvestMultipartTextSecret(k, v, "")
	}
}

func (r *Redactor) harvestStepSecrets(st *StepReport) {
	if r.IsOff() || st == nil {
		return
	}
	for i := range st.LoopExchanges {
		lx := &st.LoopExchanges[i]
		r.harvestStepSecrets(&StepReport{
			Attempts:  lx.Attempts,
			Redirects: lx.Redirects,
			Request:   lx.Request,
			Response:  lx.Response,
		})
	}
	if st.Request != nil {
		HarvestURLStringSecrets(st.Request.URL, false, func(k string) bool {
			return isSensitiveOrIdentityFieldName(k, r)
		}, func(sec string) {
			r.TrackSecret(sec)
		})
		for k, v := range st.Request.Headers {
			r.trackHeaderSecret(k, v)
		}
		for _, mf := range st.Request.MultipartFields {
			if !mf.IsFile {
				r.harvestMultipartTextSecret(mf.Name, mf.Value, mf.ContentType)
			}
		}
		if len(st.Request.MultipartFields) == 0 && len(st.Request.MultipartCurl) > 0 {
			r.harvestMultipartCurlSecrets(st.Request.MultipartCurl)
		}
		ct := headerValueCI(st.Request.Headers, "Content-Type")
		_ = r.RedactBody(st.Request.Body, ct)
	}
	for i := range st.Redirects {
		for _, hopURL := range []string{st.Redirects[i].FromURL, st.Redirects[i].ToURL} {
			HarvestURLStringSecrets(hopURL, false, func(k string) bool {
				return isSensitiveOrIdentityFieldName(k, r)
			}, func(sec string) {
				r.TrackSecret(sec)
			})
		}
	}
	if st.Response != nil {
		for k, vals := range st.Response.Headers {
			for _, v := range vals {
				r.trackHeaderSecret(k, v)
			}
		}
		ct := st.Response.Headers.Get("Content-Type")
		_ = r.RedactBody(st.Response.Body, ct)
	}
	for i := range st.Extractions {
		ex := &st.Extractions[i]
		if r.IsSensitiveKey(ex.Name) || r.isSensitiveExtractionExpr(ex.Expr, ex.Type) {
			r.TrackSecret(formatScalar(ex.Value))
		}
	}
	if st.SubCase != nil {
		subRed := r
		if len(st.SubCase.SensitiveVars) > 0 {
			subRed = r.CloneWith(r.Mode(), nil, st.SubCase.SensitiveVars...)
		}
		subRed.harvestCaseSecrets(st.SubCase)
		if subRed != r {
			r.mergeTrackedSecretsFrom(subRed)
		}
	}
}

func collectSensitiveExportVarNames(steps []StepReport, r *Redactor, dst map[string]bool) {
	for i := range steps {
		st := &steps[i]
		for j := range st.Extractions {
			ex := &st.Extractions[j]
			if ex.Name != "" && (r.IsSensitiveKey(ex.Name) || r.isSensitiveExtractionExpr(ex.Expr, ex.Type)) {
				dst[ex.Name] = true
			}
		}
		if st.SubCase != nil {
			collectSensitiveExportVarNames(st.SubCase.Steps, r, dst)
		}
	}
}

func (r *Redactor) redactCaseReport(c *CaseReport, replaceUnsafeTruncated bool) {
	if r.IsOff() || c == nil {
		return
	}
	effRed := r
	if len(c.SensitiveVars) > 0 {
		effRed = r.CloneWith(r.Mode(), nil, c.SensitiveVars...)
	}
	effRed.harvestCaseSecrets(c)
	c.RowName = effRed.redactKeyValLabels(c.RowName)
	c.Name = effRed.redactKeyValLabels(c.Name)
	c.BaseURL = effRed.RedactURL(c.BaseURL)
	c.Error = effRed.scrubDiagnosticText(c.Error)
	c.SkipReason = effRed.scrubDiagnosticText(c.SkipReason)
	if len(c.Exports) > 0 {
		sensExports := make(map[string]bool)
		collectSensitiveExportVarNames(c.Steps, effRed, sensExports)
		out := make(map[string]any, len(c.Exports))
		for k, v := range c.Exports {
			redactK := k
			if sensExports[k] && !effRed.IsSensitiveKey(k) {
				redactK = "secret"
			}
			out[k] = effRed.redactDiagnosticAny(redactK, v)
		}
		c.Exports = out
	}
	for i := range c.Steps {
		effRed.redactStepReport(&c.Steps[i], replaceUnsafeTruncated)
	}
	if redactModeRank(RedactMode(c.RedactMode)) < redactModeRank(effRed.Mode()) {
		c.RedactMode = string(effRed.Mode())
	}
	if effRed.PII() {
		c.RedactPII = true
	}
	if redactModeRank(c.redactedInProcessMode) < redactModeRank(effRed.Mode()) {
		c.redactedInProcessMode = effRed.Mode()
	}
	if effRed.PII() {
		c.redactedInProcessPII = true
	}
}

// RedactParamRowName sanitizes a parameter row label or derived step name by
// masking key=value pairs and embedded values whose variable name is sensitive
// under r, falling back to "row-redacted" when an embedded short value has
// ambiguous boundaries.
func (r *Redactor) RedactParamRowName(rawName string, rowVars map[string]any) string {
	return r.RedactParamRowNameWithFallback(rawName, rowVars, "row-redacted")
}

type rowNameSeg struct {
	text     string
	replaced bool
}

type rowKVPair struct {
	key       string
	val       string
	needle    string
	sensitive bool
}

// RedactParamRowNameWithFallback sanitizes a parameter row display name against
// rowVars. If a declared sensitive column's short/numeric value is embedded in a
// custom composite row name without reliable token boundaries (or collides with
// a non-sensitive column value), it degrades the row display name to fallback
// (e.g. "row-1") so neither credentials leak nor timestamps/IDs get corrupted.
func (r *Redactor) RedactParamRowNameWithFallback(rawName string, rowVars map[string]any, fallback string) string {
	if r.IsOff() || rawName == "" {
		return rawName
	}
	if fallback == "" {
		fallback = "row-redacted"
	}

	var kvs []rowKVPair
	sensValsMap := make(map[string]bool)
	nonSensValsMap := make(map[string]bool)
	if len(rowVars) > 0 {
		visited := make(map[uintptr]bool)
		r.collectRowVarScalars(rowVars, true, visited, &kvs, sensValsMap, nonSensValsMap)
	}

	// Exact bare-value match (e.g. row.Name == "7391").
	if sensValsMap[rawName] {
		return r.MaskValue(rawName)
	}

	// Seed segments while protecting any already-redacted Fox tags (including any immediate key= prefix)
	// so repeated calls are strictly idempotent even when len=1 or sha256 hex matches a short var value.
	segs := seedRowNameSegments(rawName, r.mode == RedactStrict)

	if len(kvs) > 0 {
		sort.Slice(kvs, func(i, j int) bool {
			if len(kvs[i].needle) != len(kvs[j].needle) {
				return len(kvs[i].needle) > len(kvs[j].needle)
			}
			if kvs[i].sensitive != kvs[j].sensitive {
				return kvs[i].sensitive
			}
			return kvs[i].needle < kvs[j].needle
		})
		for _, item := range kvs {
			repl := item.needle
			if item.sensitive {
				repl = item.key + "=" + r.MaskValue(item.val)
			}
			segs = replaceInRowSegments(segs, item.needle, repl, !item.sensitive)
		}
	}

	if len(sensValsMap) > 0 {
		sensVals := make([]string, 0, len(sensValsMap))
		for sv := range sensValsMap {
			sensVals = append(sensVals, sv)
		}
		sort.Slice(sensVals, func(i, j int) bool {
			if len(sensVals[i]) != len(sensVals[j]) {
				return len(sensVals[i]) > len(sensVals[j])
			}
			return sensVals[i] < sensVals[j]
		})

		for _, valStr := range sensVals {
			highEntropy := len(valStr) >= 12 && !isPureDigits(valStr)
			for si := 0; si < len(segs); si++ {
				seg := segs[si]
				if seg.replaced || !strings.Contains(seg.text, valStr) {
					continue
				}
				if highEntropy {
					split := splitReplaceLiteral(seg.text, valStr, r.MaskValue(valStr))
					segs = spliceRowSegments(segs, si, split)
					si += len(split) - 1
					continue
				}
				// Short or pure-digit sensitive value embedded in custom free-form row text.
				if len([]rune(valStr)) < 3 || nonSensValsMap[valStr] || !hasCleanNonAlnumBoundaries(segs, si, valStr) {
					return fallback
				}
				split := splitReplaceLiteral(seg.text, valStr, r.MaskValue(valStr))
				segs = spliceRowSegments(segs, si, split)
				si += len(split) - 1
			}
		}
	}

	var b strings.Builder
	for _, seg := range segs {
		b.WriteString(seg.text)
	}
	return r.redactKeyValLabels(b.String())
}

func (r *Redactor) collectRowVarScalars(
	m map[string]any,
	topLevel bool,
	visited map[uintptr]bool,
	kvs *[]rowKVPair,
	sensVals map[string]bool,
	nonSensVals map[string]bool,
) {
	ptr := reflect.ValueOf(m).Pointer()
	if ptr != 0 {
		if visited[ptr] {
			return
		}
		visited[ptr] = true
	}
	for k, v := range m {
		switch sub := v.(type) {
		case map[string]any:
			r.collectRowVarScalars(sub, false, visited, kvs, sensVals, nonSensVals)
		case []any:
			r.collectRowSliceScalars(sub, visited, kvs, sensVals, nonSensVals)
		default:
			valStr := formatScalar(v)
			if valStr == "" {
				continue
			}
			sens := r.IsSensitiveKey(k)
			if sens {
				sensVals[valStr] = true
			} else if k != "name" && k != "caseName" && k != "case_name" && k != "desc" {
				nonSensVals[valStr] = true
			}
			if topLevel || sens {
				*kvs = append(*kvs, rowKVPair{
					key:       k,
					val:       valStr,
					needle:    k + "=" + valStr,
					sensitive: sens,
				})
			}
		}
	}
}

func (r *Redactor) collectRowSliceScalars(
	items []any,
	visited map[uintptr]bool,
	kvs *[]rowKVPair,
	sensVals map[string]bool,
	nonSensVals map[string]bool,
) {
	if len(items) == 0 {
		return
	}
	ptr := reflect.ValueOf(items).Pointer()
	if ptr != 0 {
		if visited[ptr] {
			return
		}
		visited[ptr] = true
	}
	for _, item := range items {
		switch sub := item.(type) {
		case map[string]any:
			r.collectRowVarScalars(sub, false, visited, kvs, sensVals, nonSensVals)
		case []any:
			r.collectRowSliceScalars(sub, visited, kvs, sensVals, nonSensVals)
		}
	}
}

func seedRowNameSegments(raw string, upgradeStrict bool) []rowNameSeg {
	spans := findAllExistingRedactionSpans(raw)
	if len(spans) == 0 {
		return []rowNameSeg{{text: raw, replaced: false}}
	}
	var segs []rowNameSeg
	last := 0
	for _, sp := range spans {
		prefixStart := sp.start
		if prefixStart > last && raw[prefixStart-1] == '=' {
			kStart := prefixStart - 1
			for kStart > last && isKeyIdentByte(raw[kStart-1]) {
				kStart--
			}
			if kStart < prefixStart-1 {
				prefixStart = kStart
			}
		}
		if prefixStart > last {
			segs = append(segs, rowNameSeg{text: raw[last:prefixStart], replaced: false})
		}
		keyPrefix := raw[prefixStart:sp.start]
		tagText := raw[sp.start:sp.end]
		if upgradeStrict && !sp.isStrict {
			tagText = "[REDACTED " + sp.tagInner + "]"
		}
		segs = append(segs, rowNameSeg{text: keyPrefix + tagText, replaced: true})
		last = sp.end
	}
	if last < len(raw) {
		segs = append(segs, rowNameSeg{text: raw[last:], replaced: false})
	}
	return segs
}

func isKeyIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
}

func isKVBoundaryBefore(s string, pos int) bool {
	if pos == 0 {
		return true
	}
	return !isKeyIdentByte(s[pos-1])
}

func isKVBoundaryAfter(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	switch s[end] {
	case '_', ',', ';', '&', ' ', '\t', '\n', '\r', ']', ')':
		return true
	default:
		return false
	}
}

func replaceInRowSegments(segs []rowNameSeg, needle, repl string, requireKVBounds bool) []rowNameSeg {
	var out []rowNameSeg
	for _, seg := range segs {
		if seg.replaced || !strings.Contains(seg.text, needle) {
			out = append(out, seg)
			continue
		}
		s := seg.text
		cur := 0
		for cur < len(s) {
			idx := strings.Index(s[cur:], needle)
			if idx < 0 {
				break
			}
			pos := cur + idx
			end := pos + len(needle)
			if requireKVBounds && (!isKVBoundaryBefore(s, pos) || !isKVBoundaryAfter(s, end)) {
				out = append(out, rowNameSeg{text: s[cur : pos+1], replaced: false})
				cur = pos + 1
				continue
			}
			if pos > cur {
				out = append(out, rowNameSeg{text: s[cur:pos], replaced: false})
			}
			out = append(out, rowNameSeg{text: repl, replaced: true})
			cur = end
		}
		if cur < len(s) {
			out = append(out, rowNameSeg{text: s[cur:], replaced: false})
		}
	}
	return mergeAdjacentUnreplaced(out)
}

func mergeAdjacentUnreplaced(segs []rowNameSeg) []rowNameSeg {
	if len(segs) <= 1 {
		return segs
	}
	out := segs[:0]
	for _, seg := range segs {
		if seg.text == "" {
			continue
		}
		if !seg.replaced && len(out) > 0 && !out[len(out)-1].replaced {
			out[len(out)-1].text += seg.text
			continue
		}
		out = append(out, seg)
	}
	return out
}

func splitReplaceLiteral(s, needle, repl string) []rowNameSeg {
	var out []rowNameSeg
	for {
		idx := strings.Index(s, needle)
		if idx < 0 {
			if s != "" {
				out = append(out, rowNameSeg{text: s, replaced: false})
			}
			break
		}
		if idx > 0 {
			out = append(out, rowNameSeg{text: s[:idx], replaced: false})
		}
		out = append(out, rowNameSeg{text: repl, replaced: true})
		s = s[idx+len(needle):]
	}
	return out
}

func spliceRowSegments(segs []rowNameSeg, at int, repl []rowNameSeg) []rowNameSeg {
	out := make([]rowNameSeg, 0, len(segs)-1+len(repl))
	out = append(out, segs[:at]...)
	out = append(out, repl...)
	out = append(out, segs[at+1:]...)
	return out
}

func isUnicodeAlnum(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func hasCleanNonAlnumBoundaries(segs []rowNameSeg, si int, needle string) bool {
	s := segs[si].text
	cur := 0
	for cur < len(s) {
		idx := strings.Index(s[cur:], needle)
		if idx < 0 {
			break
		}
		pos := cur + idx
		end := pos + len(needle)
		if pos > 0 {
			prev, _ := utf8.DecodeLastRuneInString(s[:pos])
			if isUnicodeAlnum(prev) {
				return false
			}
		} else if si > 0 {
			// Directly adjacent to the end of an earlier replaced segment without any separator.
			return false
		}
		if end < len(s) {
			next, _ := utf8.DecodeRuneInString(s[end:])
			if isUnicodeAlnum(next) {
				return false
			}
		} else if si+1 < len(segs) {
			return false
		}
		cur = end
	}
	return true
}

func isHardKVValueStopByte(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ',', ';', '&', ']', '[', ')', '(', '"', '\'', '<', '>', '}', '{':
		return true
	default:
		return false
	}
}

func isAllEquals(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '=' {
			return false
		}
	}
	return true
}

func isValidNextRowKeyIdent(s string) bool {
	if s == "" {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isKeyIdentByte(s[i]) {
			return false
		}
	}
	return true
}

// findCompositeUnderscoreKeySplit detects whether chunk (the substring starting
// right after `key=` up to the next whitespace/punctuation delimiter) actually
// contains a subsequent `_nextKey=nextVal` Cartesian parameter row segment,
// without prematurely splitting tokens that legitimately contain underscores
// (such as `sk_live_...`, `ghp_...`, or Base64URL JWTs).
func (r *Redactor) findCompositeUnderscoreKeySplit(chunk string) int {
	eqIdx := -1
	for i := 0; i < len(chunk); i++ {
		if chunk[i] == '=' {
			if isAllEquals(chunk[i:]) {
				// Trailing Base64 '=' or '==' padding at end of token, not a key=val pair.
				return -1
			}
			eqIdx = i
			break
		}
	}
	if eqIdx <= 0 {
		return -1
	}
	prefix := chunk[:eqIdx]
	if !strings.ContainsRune(prefix, '_') {
		return -1
	}
	// Prefer the shortest (rightmost) underscore-delimited suffix that is a sensitive key
	// (e.g. `_api_key=` in `token=sk_live_abc_api_key=xyz`).
	for i := len(prefix) - 1; i >= 0; i-- {
		if prefix[i] != '_' {
			continue
		}
		cand := prefix[i+1:]
		if isValidNextRowKeyIdent(cand) && r.IsSensitiveKey(cand) {
			return i
		}
	}
	// Otherwise fall back to the rightmost `_<ident>=` segment (e.g. `_env=sit`).
	if lastU := strings.LastIndexByte(prefix, '_'); lastU >= 0 {
		cand := prefix[lastU+1:]
		if isValidNextRowKeyIdent(cand) {
			return lastU
		}
	}
	return -1
}

func (r *Redactor) upgradeQueryEscapedOrRawMaskTag(val string) (string, bool) {
	if isAlreadyMaskedLiteral(val) {
		return r.MaskValue(val), true
	}
	if strings.ContainsAny(val, "%+") {
		if unesc, err := url.QueryUnescape(val); err == nil && isAlreadyMaskedLiteral(unesc) {
			return url.QueryEscape(r.MaskValue(unesc)), true
		}
	}
	return "", false
}

func (r *Redactor) scanAndMaskKeyValSegment(s string) string {
	if !strings.ContainsRune(s, '=') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		relEq := strings.IndexByte(s[i:], '=')
		if relEq < 0 {
			b.WriteString(s[i:])
			break
		}
		eq := i + relEq
		kStart := eq
		for kStart > i && isKeyIdentByte(s[kStart-1]) {
			kStart--
		}
		if kStart == eq || (kStart > 0 && isKeyIdentByte(s[kStart-1])) {
			b.WriteString(s[i : eq+1])
			i = eq + 1
			continue
		}
		rawKey := s[kStart:eq]
		valStart := eq + 1
		if valStart+1 < len(s) && s[valStart] == '\\' && (s[valStart+1] == '"' || s[valStart+1] == '\'') {
			quote := s[valStart+1]
			closeEsc := -1
			for p := valStart + 2; p+1 < len(s); p++ {
				if s[p] == '\n' || s[p] == '\r' {
					break
				}
				if s[p] == '\\' && s[p+1] == quote {
					closeEsc = p
					break
				}
			}
			if closeEsc > valStart+1 {
				b.WriteString(s[i : valStart+2])
				inner := s[valStart+2 : closeEsc]
				if r.IsSensitiveKey(rawKey) && inner != "" {
					if up, ok := r.upgradeQueryEscapedOrRawMaskTag(inner); ok {
						b.WriteString(up)
					} else {
						b.WriteString(r.MaskValue(inner))
					}
				} else if inner != "" {
					b.WriteString(r.scanAndMaskKeyValSegment(inner))
				}
				b.WriteByte('\\')
				b.WriteByte(quote)
				i = closeEsc + 2
				continue
			}
		}
		if valStart < len(s) && (s[valStart] == '"' || s[valStart] == '\'') {
			quote := s[valStart]
			closeRel := -1
			for p := valStart + 1; p < len(s); p++ {
				if s[p] == '\n' || s[p] == '\r' {
					break
				}
				if s[p] == '\\' && p+1 < len(s) && (s[p+1] == quote || s[p+1] == '\\') {
					p++
					continue
				}
				if s[p] == quote {
					closeRel = p
					break
				}
			}
			if closeRel > valStart {
				b.WriteString(s[i : valStart+1])
				inner := s[valStart+1 : closeRel]
				if r.IsSensitiveKey(rawKey) && inner != "" {
					if up, ok := r.upgradeQueryEscapedOrRawMaskTag(inner); ok {
						b.WriteString(up)
					} else {
						b.WriteString(r.MaskValue(inner))
					}
				} else if inner != "" {
					b.WriteString(r.scanAndMaskKeyValSegment(inner))
				}
				b.WriteByte(quote)
				i = closeRel + 1
				continue
			}
		}

		end := valStart
		for end < len(s) && !isHardKVValueStopByte(s[end]) {
			end++
		}
		chunk := s[valStart:end]
		splitU := r.findCompositeUnderscoreKeySplit(chunk)
		valEnd := end
		hasCompositeSep := false
		if splitU >= 0 {
			valEnd = valStart + splitU
			hasCompositeSep = true
		}
		val := s[valStart:valEnd]
		b.WriteString(s[i:kStart])
		if r.IsSensitiveKey(rawKey) && val != "" {
			b.WriteString(rawKey)
			b.WriteByte('=')
			if up, ok := r.upgradeQueryEscapedOrRawMaskTag(val); ok {
				b.WriteString(up)
			} else {
				b.WriteString(r.MaskValue(val))
			}
		} else {
			b.WriteString(s[kStart:valEnd])
		}
		if hasCompositeSep {
			b.WriteByte('_')
			i = valEnd + 1
		} else {
			i = valEnd
		}
	}
	return b.String()
}

func (r *Redactor) redactKeyValLabels(raw string) string {
	if r.IsOff() || raw == "" {
		return raw
	}
	// Scrub already-tracked full secrets and row aliases first so underscore-bearing
	// tracked tokens are replaced intact before key=value boundary scanning.
	pre := r.ScrubText(raw)
	segs := seedRowNameSegments(pre, r.mode == RedactStrict)
	var b strings.Builder
	for _, seg := range segs {
		if seg.replaced {
			b.WriteString(seg.text)
			continue
		}
		b.WriteString(r.scanAndMaskKeyValSegment(seg.text))
	}
	return r.ScrubText(b.String())
}

func (r *Redactor) scrubURLsInText(text string) string {
	if r.IsOff() || text == "" {
		return text
	}
	replaceSeg := func(seg string) string {
		return urlInTextRe.ReplaceAllStringFunc(seg, func(rawURL string) string {
			trimmed := trimBalancedURLTrailingPunct(rawURL)
			suffix := rawURL[len(trimmed):]
			return r.RedactURL(trimmed) + suffix
		})
	}
	spans := findDiagnosticProtectedSpans(text)
	if len(spans) == 0 {
		return replaceSeg(text)
	}
	var sb strings.Builder
	last := 0
	for _, sp := range spans {
		if sp.start > last {
			sb.WriteString(replaceSeg(text[last:sp.start]))
		}
		if r.mode == RedactStrict && !sp.isStrict {
			sb.WriteString("[REDACTED " + sp.tagInner + "]")
		} else {
			sb.WriteString(text[sp.start:sp.end])
		}
		last = sp.end
	}
	if last < len(text) {
		sb.WriteString(replaceSeg(text[last:]))
	}
	return sb.String()
}

func trimBalancedURLTrailingPunct(rawURL string) string {
	trimmed := rawURL
	for len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		if last == '.' || last == ',' || last == ';' || last == ':' {
			trimmed = trimmed[:len(trimmed)-1]
			continue
		}
		if last == ')' && strings.Count(trimmed, ")") > strings.Count(trimmed, "(") {
			trimmed = trimmed[:len(trimmed)-1]
			continue
		}
		if last == ']' && strings.Count(trimmed, "]") > strings.Count(trimmed, "[") {
			trimmed = trimmed[:len(trimmed)-1]
			continue
		}
		break
	}
	return trimmed
}

func looksLikeUnparseableStructuredBody(body, contentType string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return false
	}
	ctLower := strings.ToLower(contentType)
	looksStructured := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") ||
		strings.HasPrefix(trimmed, "<") || strings.Contains(ctLower, "xml") ||
		strings.Contains(ctLower, "json") || strings.Contains(ctLower, "application/x-www-form-urlencoded")
	return looksStructured && !json.Valid([]byte(trimmed))
}

// RedactStepReport sanitizes a StepReport in place using this Redactor.
func (r *Redactor) RedactStepReport(st *StepReport) {
	r.redactStepReport(st, false)
}

func (r *Redactor) redactStepReport(st *StepReport, replaceUnsafeTruncated bool) {
	if r.IsOff() || st == nil {
		return
	}
	st.Name = r.redactKeyValLabels(st.Name)
	st.SkipReason = r.scrubDiagnosticText(st.SkipReason)
	st.Error = r.scrubDiagnosticText(st.Error)
	for i := range st.Warnings {
		st.Warnings[i] = r.scrubDiagnosticText(st.Warnings[i])
	}
	for i := range st.Attempts {
		st.Attempts[i].Error = r.scrubDiagnosticText(st.Attempts[i].Error)
	}
	for i := range st.Redirects {
		st.Redirects[i].FromURL = r.RedactURL(st.Redirects[i].FromURL)
		st.Redirects[i].ToURL = r.RedactURL(st.Redirects[i].ToURL)
	}
	if st.Request != nil {
		st.Request.URL = r.RedactURL(st.Request.URL)
		ct := headerValueCI(st.Request.Headers, "Content-Type")
		safeCT := sanitizePlaceholderMediaType(ct)
		st.Request.Headers = r.RedactHeaderMap(st.Request.Headers)
		// Pass 1: harvest all text fields in structured MultipartFields before redacting
		// field names, filenames, or summaries so short tokens (e.g. "123", "abc")
		// protect sibling upload field/file metadata regardless of field order.
		for i := range st.Request.MultipartFields {
			mf := &st.Request.MultipartFields[i]
			if !mf.IsFile {
				r.harvestMultipartTextSecret(mf.Name, mf.Value, mf.ContentType)
			}
		}
		if len(st.Request.MultipartFields) == 0 && st.Request.Body != "" {
			trimmedReq := strings.TrimSpace(st.Request.Body)
			if !isExactFoxRedactedBodyPlaceholder(trimmedReq) && (looksLikeRawMultipartPayload(strings.ToLower(ct), []byte(trimmedReq)) || looksLikeRawMultipartBody(trimmedReq)) {
				if parsed := parseRawMultipartBounded([]byte(st.Request.Body), ct); parsed.harvestIncomplete {
					st.requestHarvestIncomplete = true
					r.markHarvestIncomplete()
				}
			}
		}
		if replaceUnsafeTruncated && st.Request.BodyTruncated && looksLikeUnparseableStructuredBody(st.Request.Body, ct) {
			st.requestHarvestIncomplete = true
			r.markHarvestIncomplete()
			hash := shortSHA256Hex8(st.Request.Body)
			if len(st.Request.BodySHA256) == 64 {
				hash = strings.ToLower(st.Request.BodySHA256)
			}
			st.Request.Body = fmt.Sprintf("[redacted truncated body: content-type=%q total=%d bytes sha256=%s]", safeCT, st.Request.BodyBytes, hash)
		} else {
			st.Request.Body = r.RedactBody(st.Request.Body, ct)
		}
		for i := range st.Request.MultipartFields {
			mf := &st.Request.MultipartFields[i]
			rawName := mf.Name
			mf.Name = r.redactMapKey(rawName)
			if mf.IsFile {
				if mf.FileName != "" {
					mf.FileName = r.redactStructuredFileName(safeReportUploadFileName(mf.FileName, ""))
				}
				if mf.FilePath != "" {
					if isCrossPlatformAbsPath(mf.FilePath) {
						mf.FilePath = safeReportUploadFileName("", mf.FilePath)
					}
					mf.FilePath = r.redactStructuredFileName(mf.FilePath)
				}
				continue
			}
			if isSensitiveOrIdentityFieldName(rawName, r) {
				mf.Value = r.MaskValue(mf.Value)
			} else if t := strings.TrimSpace(mf.Value); (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
				mf.Value = r.RedactBody(mf.Value, nonEmptyOr(mf.ContentType, "application/json"))
			} else if strings.Contains(strings.ToLower(mf.ContentType), "application/x-www-form-urlencoded") {
				mf.Value = r.RedactBody(mf.Value, mf.ContentType)
			} else {
				mf.Value = r.scrubDiagnosticText(mf.Value)
			}
		}
		if len(st.Request.MultipartFields) > 0 && len(st.Request.MultipartCurl) > 0 {
			// Unidirectional derivation from authoritative structured MultipartFields
			// (where IsFile is explicit, never confusing "@password" values with file uploads).
			derived := make([]string, len(st.Request.MultipartFields))
			for i := range st.Request.MultipartFields {
				mf := &st.Request.MultipartFields[i]
				if mf.IsFile {
					target := nonEmptyOr(mf.FilePath, mf.FileName)
					if mf.ContentType != "" {
						derived[i] = fmt.Sprintf("%s=@%s;type=%s", mf.Name, target, r.scrubDiagnosticText(mf.ContentType))
					} else {
						derived[i] = fmt.Sprintf("%s=@%s", mf.Name, target)
					}
				} else {
					derived[i] = fmt.Sprintf("%s=%s", mf.Name, mf.Value)
				}
			}
			st.Request.MultipartCurl = derived
		} else if len(st.Request.MultipartCurl) > 0 {
			r.harvestMultipartCurlSecrets(st.Request.MultipartCurl)
			for i, item := range st.Request.MultipartCurl {
				k, v, ok := strings.Cut(item, "=")
				if !ok {
					st.Request.MultipartCurl[i] = r.scrubDiagnosticText(item)
					continue
				}
				safeK := r.redactMapKey(k)
				if isSensitiveOrIdentityFieldName(k, r) {
					st.Request.MultipartCurl[i] = safeK + "=" + r.MaskValue(v)
					continue
				}
				if strings.HasPrefix(v, "@") {
					targetAndRest := v[1:]
					target, rest, hasSemi := strings.Cut(targetAndRest, ";")
					if isCrossPlatformAbsPath(target) {
						target = safeReportUploadFileName("", target)
					}
					safeTarget := r.redactStructuredFileName(target)
					if hasSemi {
						st.Request.MultipartCurl[i] = safeK + "=@" + safeTarget + ";" + r.scrubDiagnosticText(rest)
					} else {
						st.Request.MultipartCurl[i] = safeK + "=@" + safeTarget
					}
					continue
				}
				if t := strings.TrimSpace(v); (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
					st.Request.MultipartCurl[i] = safeK + "=" + r.RedactBody(v, "application/json")
				} else {
					st.Request.MultipartCurl[i] = safeK + "=" + r.scrubDiagnosticText(v)
				}
			}
		}
	}
	if st.Response != nil {
		ct := st.Response.Headers.Get("Content-Type")
		safeCT := sanitizePlaceholderMediaType(ct)
		st.Response.Headers = r.RedactHTTPHeader(st.Response.Headers)
		if r.Mode() == RedactStrict && (st.requestHarvestIncomplete || r.isHarvestIncomplete()) && strings.TrimSpace(st.Response.Body) != "" {
			if !exactIncompleteHarvestRespPlaceholderRe.MatchString(strings.TrimSpace(st.Response.Body)) {
				// Still harvest any response-level credentials before replacing with fail-closed summary.
				_ = r.RedactBody(st.Response.Body, ct)
				respBytes := st.Response.Size
				if respBytes <= 0 {
					respBytes = len(st.Response.Body)
				}
				respHash := shortSHA256Hex8(st.Response.Body)
				if len(st.Response.SHA256) >= 8 {
					respHash = strings.ToLower(st.Response.SHA256[:8])
				}
				st.Response.Body = fmt.Sprintf("[redacted response body: incomplete request secret harvest bytes=%d sha256=%s]", respBytes, respHash)
			}
		} else if replaceUnsafeTruncated && (st.Response.Truncated || st.Response.DisplayTruncated) && looksLikeUnparseableStructuredBody(st.Response.Body, ct) {
			hash := shortSHA256Hex8(st.Response.Body)
			if len(st.Response.SHA256) == 64 {
				hash = strings.ToLower(st.Response.SHA256)
			}
			st.Response.Body = fmt.Sprintf("[redacted truncated body: content-type=%q total=%d bytes sha256=%s]", safeCT, st.Response.Size, hash)
			st.Response.Encoding = "redacted_truncated"
		} else {
			st.Response.Body = r.RedactBody(st.Response.Body, ct)
		}
	}
	for i := range st.Extractions {
		ex := &st.Extractions[i]
		rawExpr := ex.Expr
		effKey := ex.Name
		if !r.IsSensitiveKey(effKey) && r.isSensitiveExtractionExpr(rawExpr, ex.Type) {
			effKey = "secret"
		}
		ex.Expr = r.RedactSelector(rawExpr)
		ex.Error = r.scrubDiagnosticText(ex.Error)
		ex.Value = r.redactDiagnosticAny(effKey, ex.Value)
	}
	for i := range st.Assertions {
		r.RedactAssertionRecord(&st.Assertions[i])
	}
	if st.AIScorecard != nil {
		for i := range st.AIScorecard.VetoTriggered {
			st.AIScorecard.VetoTriggered[i] = r.ScrubText(st.AIScorecard.VetoTriggered[i])
		}
		st.AIScorecard.Reason = r.redactKeyValLabels(r.scrubURLsInText(st.AIScorecard.Reason))
		for i := range st.AIScorecard.KeyPointsHit {
			st.AIScorecard.KeyPointsHit[i] = r.ScrubText(st.AIScorecard.KeyPointsHit[i])
		}
		for i := range st.AIScorecard.KeyPointsMissed {
			st.AIScorecard.KeyPointsMissed[i] = r.ScrubText(st.AIScorecard.KeyPointsMissed[i])
		}
	}
	for i := range st.LoopExchanges {
		lx := &st.LoopExchanges[i]
		tmp := StepReport{
			Attempts:                 lx.Attempts,
			Redirects:                lx.Redirects,
			Request:                  lx.Request,
			Response:                 lx.Response,
			requestHarvestIncomplete: lx.requestHarvestIncomplete || st.requestHarvestIncomplete,
		}
		r.redactStepReport(&tmp, replaceUnsafeTruncated)
		lx.Attempts = tmp.Attempts
		lx.Redirects = tmp.Redirects
		lx.Request = tmp.Request
		lx.Response = tmp.Response
		lx.requestHarvestIncomplete = tmp.requestHarvestIncomplete
	}
	if st.SubCase != nil {
		subReplace := replaceUnsafeTruncated || st.SubCase.RedactMode == "" || redactModeRank(RedactMode(st.SubCase.RedactMode)) < redactModeRank(r.Mode()) || (r.PII() && !st.SubCase.RedactPII)
		r.redactCaseReport(st.SubCase, subReplace)
	}
}

// assertionFieldKey extracts the trailing leaf field name from an assertion
// target expression such as "$.data.vcode", "$['data']['vcode']",
// "$.items[0].password", "$['accounts']['pin'][0]", "headers.Authorization", or "cookie.sid".
func assertionFieldKey(field string) string {
	f := strings.TrimSpace(field)
	if f == "" {
		return ""
	}
	// Strip any trailing numeric array indices like [0][1] first.
	for strings.HasSuffix(f, "]") {
		open := strings.LastIndexByte(f, '[')
		if open < 0 || !isPureDigits(strings.TrimSpace(f[open+1:len(f)-1])) {
			break
		}
		f = strings.TrimSpace(f[:open])
	}
	// Handle bracketed quoted leaf like $['data']['vcode'] or $["vcode"].
	if strings.HasSuffix(f, "']") || strings.HasSuffix(f, `"]`) {
		quote := f[len(f)-2]
		inner := f[:len(f)-2]
		if idx := strings.LastIndexByte(inner, quote); idx >= 0 {
			return inner[idx+1:]
		}
	}
	if idx := strings.LastIndexAny(f, ".:"); idx >= 0 {
		f = f[idx+1:]
	}
	if bIdx := strings.IndexByte(f, '['); bIdx >= 0 {
		f = f[:bIdx]
	}
	return strings.TrimSpace(f)
}

func (r *Redactor) isSensitiveExtraction(expr string, kind extractionKind) bool {
	if kind == extractCookie {
		return true
	}
	return r.isSensitiveExtractionExpr(expr, "")
}

func (r *Redactor) isSensitiveExtractionExpr(expr, typ string) bool {
	lowType := strings.ToLower(strings.TrimSpace(typ))
	if lowType == "cookie" {
		return true
	}
	if r.isSensitiveFieldPath(expr) {
		return true
	}
	if r == nil || r.IsOff() || strings.TrimSpace(expr) == "" {
		return false
	}
	_, matched := sanitizeSelectorWithMatcher(expr, "[<redacted-key>]", r.matchesSelectorSegmentSecret, r.collectSelectorDelimiterSecrets())
	return matched
}

func (r *Redactor) isSensitiveFieldPath(field string) bool {
	f := strings.TrimSpace(field)
	if f == "" {
		return false
	}
	if strings.Contains(f, "[<redacted-key>]") || strings.Contains(f, "[<redacted-path>]") {
		return true
	}
	low := strings.ToLower(f)
	if strings.HasPrefix(low, "cookie:") || strings.HasPrefix(low, "cookies:") ||
		strings.HasPrefix(low, "cookie.") || strings.HasPrefix(low, "cookies.") ||
		low == "cookie" || low == "cookies" {
		return true
	}
	if leaf := assertionFieldKey(f); leaf != "" && r.IsSensitiveKey(leaf) {
		return true
	}
	// Check intermediate path segments (e.g. "$.data.password.0", "$.tokens.#", "$['auth']['secret'][0]").
	cleaned := strings.NewReplacer("[", ".", "]", ".", "'", "", `"`, "", ":", ".").Replace(f)
	for _, seg := range strings.Split(cleaned, ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "$" || seg == "#" || isPureDigits(seg) {
			continue
		}
		if r.IsSensitiveKey(seg) {
			return true
		}
	}
	return false
}

type selectorTokKind uint8

const (
	selTokDotSeg selectorTokKind = iota
	selTokQuotedBracket
	selTokRawBracket
	selTokUnclosedBracket
)

type selectorToken struct {
	kind     selectorTokKind
	rawText  string
	unquoted string
	start    int
	end      int
}

func tokenizeSelectorRest(rest string) []selectorToken {
	var toks []selectorToken
	n := len(rest)
	i := 0
	for i < n {
		if rest[i] == '[' {
			tokStart := i
			if i+1 < n && (rest[i+1] == '\'' || rest[i+1] == '"') {
				quote := rest[i+1]
				var sb strings.Builder
				j := i + 2
				closed := false
				for j < n {
					c := rest[j]
					if c == '\\' && j+1 < n {
						sb.WriteByte(rest[j+1])
						j += 2
						continue
					}
					if c == quote && j+1 < n && rest[j+1] == ']' {
						j += 2
						closed = true
						break
					}
					sb.WriteByte(c)
					j++
				}
				if !closed {
					toks = append(toks, selectorToken{kind: selTokUnclosedBracket, rawText: rest[tokStart:], start: tokStart, end: n})
					break
				}
				toks = append(toks, selectorToken{
					kind:     selTokQuotedBracket,
					rawText:  rest[tokStart:j],
					unquoted: sb.String(),
					start:    tokStart,
					end:      j,
				})
				i = j
				if i < n && rest[i] == '.' {
					i++
				}
				continue
			}
			endRel := strings.IndexByte(rest[i:], ']')
			if endRel < 0 {
				toks = append(toks, selectorToken{kind: selTokUnclosedBracket, rawText: rest[tokStart:], start: tokStart, end: n})
				break
			}
			j := i + endRel + 1
			inner := rest[i+1 : i+endRel]
			toks = append(toks, selectorToken{
				kind:     selTokRawBracket,
				rawText:  rest[tokStart:j],
				unquoted: strings.Trim(inner, `'"`),
				start:    tokStart,
				end:      j,
			})
			i = j
			if i < n && rest[i] == '.' {
				i++
			}
			continue
		}

		nextSep := strings.IndexAny(rest[i:], ".[")
		var j int
		if nextSep < 0 {
			j = n
		} else {
			j = i + nextSep
		}
		if j > i {
			seg := rest[i:j]
			toks = append(toks, selectorToken{
				kind:     selTokDotSeg,
				rawText:  seg,
				unquoted: seg,
				start:    i,
				end:      j,
			})
		}
		if j < n && rest[j] == '.' {
			i = j + 1
		} else {
			i = j
		}
	}
	return toks
}

func hasSelectorPathDelimiter(s string) bool {
	return strings.ContainsAny(s, ".[]'\":")
}

func sanitizeSelectorWithMatcher(
	raw string,
	placeholder string,
	shouldMaskSeg func(seg string, isNumericBracket bool) bool,
	delimSecrets []string,
) (sanitized string, matchedSecret bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "$" || trimmed == "body" {
		return trimmed, false
	}
	prefix := "$"
	firstSep := byte('.')
	rest := trimmed
	lowRest := strings.ToLower(rest)
	switch {
	case strings.HasPrefix(rest, "$."):
		rest = rest[2:]
	case strings.HasPrefix(rest, "$["):
		rest = rest[1:]
	case strings.HasPrefix(lowRest, "body."):
		prefix = rest[:4]
		rest = rest[5:]
	case strings.HasPrefix(lowRest, "headers."):
		prefix = rest[:7]
		rest = rest[8:]
	case strings.HasPrefix(lowRest, "headers:"):
		prefix = rest[:7]
		firstSep = ':'
		rest = rest[8:]
	case strings.HasPrefix(lowRest, "header."):
		prefix = rest[:6]
		rest = rest[7:]
	case strings.HasPrefix(lowRest, "header:"):
		prefix = rest[:6]
		firstSep = ':'
		rest = rest[7:]
	case strings.HasPrefix(lowRest, "cookies."):
		prefix = rest[:7]
		rest = rest[8:]
	case strings.HasPrefix(lowRest, "cookies:"):
		prefix = rest[:7]
		firstSep = ':'
		rest = rest[8:]
	case strings.HasPrefix(lowRest, "cookie."):
		prefix = rest[:6]
		rest = rest[7:]
	case strings.HasPrefix(lowRest, "cookie:"):
		prefix = rest[:6]
		firstSep = ':'
		rest = rest[7:]
	default:
		prefix = ""
	}

	// Pre-sort delimiter-bearing secrets longest-first so superstrings win over prefixes.
	if len(delimSecrets) > 1 {
		slices.SortFunc(delimSecrets, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a)
			}
			return strings.Compare(a, b)
		})
	}
	if prefix == "" {
		for _, ds := range delimSecrets {
			if ds != "" && strings.Contains(rest, ds) {
				return placeholder, true
			}
		}
		if !strings.ContainsAny(rest, ".[") {
			if shouldMaskSeg(rest, false) {
				return placeholder, true
			}
			return trimmed, false
		}
	}

	toks := tokenizeSelectorRest(rest)
	var out strings.Builder
	out.WriteString(prefix)
	wroteAfterPrefix := false
	nextSep := func() byte {
		if !wroteAfterPrefix {
			wroteAfterPrefix = true
			return firstSep
		}
		return '.'
	}

	emitPlaceholder := func() {
		matchedSecret = true
		if out.Len() > 0 {
			out.WriteByte(nextSep())
			out.WriteString(placeholder)
		} else {
			wroteAfterPrefix = true
			out.WriteString(placeholder)
		}
	}

	i := 0
	for i < len(toks) {
		tk := toks[i]
		if tk.kind == selTokUnclosedBracket {
			emitPlaceholder()
			break
		}
		// 1. Priority multi-token match for known secrets containing path delimiters
		//    (such as "amber.sky", "a[0]", or "k'v") before single-segment checks.
		if tk.kind != selTokQuotedBracket && len(delimSecrets) > 0 {
			spanEndTok := -1
			for _, ds := range delimSecrets {
				if ds == "" {
					continue
				}
				searchFrom := tk.start
				rel := strings.Index(rest[searchFrom:], ds)
				if rel < 0 {
					continue
				}
				mStart := searchFrom + rel
				mEnd := mStart + len(ds)
				if mStart >= tk.start && mStart < tk.end {
					j := i
					for j+1 < len(toks) && toks[j].end < mEnd {
						j++
					}
					if mEnd <= toks[j].end && j > spanEndTok {
						spanEndTok = j
					}
				}
			}
			if spanEndTok >= i {
				emitPlaceholder()
				i = spanEndTok + 1
				continue
			}
		}

		switch tk.kind {
		case selTokQuotedBracket:
			if shouldMaskSeg(tk.unquoted, false) {
				emitPlaceholder()
			} else {
				wroteAfterPrefix = true
				out.WriteString(tk.rawText)
			}
		case selTokRawBracket:
			inner := tk.rawText[1 : len(tk.rawText)-1]
			if inner == "*" || inner == "#" {
				wroteAfterPrefix = true
				out.WriteString(tk.rawText)
			} else if digitsOnlyKeyRe.MatchString(inner) {
				if shouldMaskSeg(inner, true) {
					emitPlaceholder()
				} else {
					wroteAfterPrefix = true
					out.WriteString(tk.rawText)
				}
			} else if shouldMaskSeg(tk.unquoted, false) {
				emitPlaceholder()
			} else {
				wroteAfterPrefix = true
				out.WriteString(tk.rawText)
			}
		case selTokDotSeg:
			if shouldMaskSeg(tk.unquoted, false) {
				emitPlaceholder()
			} else if out.Len() > 0 {
				out.WriteByte(nextSep())
				out.WriteString(tk.rawText)
			} else {
				wroteAfterPrefix = true
				out.WriteString(tk.rawText)
			}
		}
		i++
	}
	return out.String(), matchedSecret
}

func (r *Redactor) collectSelectorDelimiterSecrets() []string {
	if r == nil || r.IsOff() {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := make(map[string]bool)
	var out []string
	for _, m := range []map[string]bool{r.mapKeySecrets, r.credentials, r.secrets} {
		for s := range m {
			trimmed := strings.TrimSpace(s)
			if trimmed != "" && !isAlreadyMaskedLiteral(trimmed) && hasSelectorPathDelimiter(trimmed) && !seen[trimmed] {
				seen[trimmed] = true
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func (r *Redactor) matchesSelectorSegmentSecret(seg string, isNumericBracket bool) bool {
	if r == nil || r.IsOff() || seg == "" || seg == "[<redacted-key>]" {
		return false
	}
	if isNumericBracket {
		// Avoid masking small array indices like [0] or [1] unless >= 4 digits or an explicit credential.
		if r.isExactCredential(seg) {
			return true
		}
		if len(seg) < 4 {
			return false
		}
		r.mu.RLock()
		ok := r.mapKeySecrets[seg]
		r.mu.RUnlock()
		return ok
	}
	return r.isExactCredential(seg) || r.matchesMapKeySecret(seg) || credPrefixKeyRe.MatchString(seg) || jwtPrefixKeyRe.MatchString(seg)
}

// RedactSelector sanitizes JSONPath / GJSON / header / cookie assertion
// selectors, masking segments and multi-segment spans matching tracked secrets
// (including short tokens and delimiter-bearing secrets such as "amber.sky").
func (r *Redactor) RedactSelector(selector string) string {
	if r.IsOff() || selector == "" {
		return selector
	}
	clean, _ := sanitizeSelectorWithMatcher(selector, "[<redacted-key>]", r.matchesSelectorSegmentSecret, r.collectSelectorDelimiterSecrets())
	return r.scrubDiagnosticText(clean)
}

var reservedDiagnosticWords = map[string]bool{
	"true": true, "false": true, "null": true,
	"string": true, "number": true, "boolean": true, "object": true, "array": true,
	"matched": true, "redacted": true, "sha256": true,
}

func findDiagnosticProtectedSpans(s string) []existingRedactSpan {
	spans := findAllExistingRedactionSpans(s)
	for _, sentinel := range []string{"[<redacted-key>]", "[<redacted-path>]", "[<redacted>]", "[<dict-key>]", "[REDACTED]"} {
		from := 0
		for from < len(s) {
			idx := strings.Index(s[from:], sentinel)
			if idx < 0 {
				break
			}
			st := from + idx
			spans = append(spans, existingRedactSpan{start: st, end: st + len(sentinel), isStrict: true})
			from = st + len(sentinel)
		}
	}
	if len(spans) <= 1 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	filtered := spans[:0]
	lastEnd := 0
	for _, sp := range spans {
		if sp.start >= lastEnd {
			filtered = append(filtered, sp)
			lastEnd = sp.end
		}
	}
	return filtered
}

func replaceShortTokenWithBoundaries(seg string, tok, masked string, pureDigits bool) string {
	if seg == "" || tok == "" || !strings.Contains(seg, tok) {
		return seg
	}
	var b strings.Builder
	cur := 0
	changed := false
	for cur < len(seg) {
		idx := strings.Index(seg[cur:], tok)
		if idx < 0 {
			if !changed {
				return seg
			}
			b.WriteString(seg[cur:])
			break
		}
		pos := cur + idx
		end := pos + len(tok)
		leftOK := true
		rightOK := true
		if pos > 0 {
			prev, _ := utf8.DecodeLastRuneInString(seg[:pos])
			if pureDigits {
				leftOK = !unicode.IsDigit(prev)
			} else {
				leftOK = !isUnicodeAlnum(prev)
			}
		}
		if end < len(seg) {
			next, _ := utf8.DecodeRuneInString(seg[end:])
			if pureDigits {
				rightOK = !unicode.IsDigit(next)
			} else {
				rightOK = !isUnicodeAlnum(next)
			}
		}
		if leftOK && rightOK {
			b.WriteString(seg[cur:pos])
			b.WriteString(masked)
			cur = end
			changed = true
		} else {
			b.WriteString(seg[cur : pos+1])
			cur = pos + 1
		}
	}
	if !changed {
		return seg
	}
	return b.String()
}

func (r *Redactor) scrubShortMapKeyTokens(text string) string {
	if r == nil || r.IsOff() || text == "" {
		return text
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || isAlreadyMaskedLiteral(trimmed) {
		return text
	}
	r.mu.RLock()
	if len(r.mapKeySecrets) == 0 {
		r.mu.RUnlock()
		return text
	}
	exactWhole := r.mapKeySecrets[text] || r.mapKeySecrets[trimmed]
	tokens := make([]string, 0, len(r.mapKeySecrets))
	for tok := range r.mapKeySecrets {
		t := strings.TrimSpace(tok)
		if t == "" || isAlreadyMaskedLiteral(t) || reservedDiagnosticWords[strings.ToLower(t)] {
			continue
		}
		if isPureDigits(t) && len(t) < 4 {
			continue
		}
		if !isPureDigits(t) && len(t) < 2 {
			continue
		}
		tokens = append(tokens, t)
	}
	r.mu.RUnlock()

	if exactWhole && !reservedDiagnosticWords[strings.ToLower(trimmed)] {
		return r.MaskValue(trimmed)
	}
	if len(tokens) == 0 {
		return text
	}
	slices.SortFunc(tokens, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})

	curText := text
	for _, tok := range tokens {
		masked := r.MaskValue(tok)
		pureDig := isPureDigits(tok)
		candidates := []struct {
			needle string
			repl   string
		}{{needle: tok, repl: masked}}
		if qInner, ok := goQuotedInnerEscape(tok); ok {
			candidates = append(candidates, struct {
				needle string
				repl   string
			}{needle: qInner, repl: goQuotedInnerValue(masked)})
		}
		for _, cand := range candidates {
			if !strings.Contains(curText, cand.needle) {
				continue
			}
			spans := findDiagnosticProtectedSpans(curText)
			if len(spans) == 0 {
				curText = replaceShortTokenWithBoundaries(curText, cand.needle, cand.repl, pureDig)
				continue
			}
			var sb strings.Builder
			last := 0
			for _, sp := range spans {
				if sp.start > last {
					sb.WriteString(replaceShortTokenWithBoundaries(curText[last:sp.start], cand.needle, cand.repl, pureDig))
				}
				sb.WriteString(curText[sp.start:sp.end])
				last = sp.end
			}
			if last < len(curText) {
				sb.WriteString(replaceShortTokenWithBoundaries(curText[last:], cand.needle, cand.repl, pureDig))
			}
			curText = sb.String()
		}
	}
	return curText
}

// scrubDiagnosticText sanitizes assertion descriptions, messages, warnings,
// skip reasons, and errors against URLs, key=val labels, full secrets, AND
// short tracked map-key/identity secrets (such as "violet" or "amber.sky").
func (r *Redactor) scrubDiagnosticText(text string) string {
	if r.IsOff() || text == "" {
		return text
	}
	out := r.scrubShortMapKeyTokens(r.scrubURLsInText(text))
	out = r.redactKeyValLabels(out)
	out = r.scrubShortMapKeyTokens(out)
	return r.scrubForgedRedactedSpans(out)
}

func (r *Redactor) redactDiagnosticAny(key string, val any) any {
	out := r.redactAny(key, val)
	if s, ok := out.(string); ok {
		return r.scrubDiagnosticText(s)
	}
	return out
}

// RedactAssertionRecord sanitizes Description, Field, Actual, Expected, and Message of an AssertionRecord.
func (r *Redactor) RedactAssertionRecord(as *AssertionRecord) {
	if r.IsOff() || as == nil {
		return
	}
	rawField := as.Field
	fieldKey := assertionFieldKey(rawField)
	cleanField, fieldMatchedSecret := sanitizeSelectorWithMatcher(rawField, "[<redacted-key>]", r.matchesSelectorSegmentSecret, r.collectSelectorDelimiterSecrets())
	as.Field = r.scrubDiagnosticText(cleanField)
	as.Description = r.scrubDiagnosticText(as.Description)

	isSensField := (fieldKey != "" && r.IsSensitiveKey(fieldKey)) || r.isSensitiveFieldPath(rawField) || (fieldMatchedSecret && as.Kind != string(assertSchemaDrift))
	redactKey := fieldKey
	if isSensField && (redactKey == "" || !r.IsSensitiveKey(redactKey)) {
		redactKey = "secret"
	}
	as.Actual = r.redactDiagnosticAny(redactKey, as.Actual)
	as.Expected = r.redactDiagnosticAny(redactKey, as.Expected)
	if isSensField {
		if as.Message != "" {
			as.Message = fmt.Sprintf("sensitive field %q assertion failed (actual=%s, expected=%s)",
				as.Field, formatLogValue(as.Actual), formatLogValue(as.Expected))
		}
		return
	}
	as.Message = r.scrubDiagnosticText(as.Message)
}

type sanitizedWrappedError struct {
	msg   string
	inner error
}

func (e *sanitizedWrappedError) Error() string { return e.msg }
func (e *sanitizedWrappedError) Unwrap() error { return e.inner }
func (e *sanitizedWrappedError) Timeout() bool {
	var te interface{ Timeout() bool }
	return e.inner != nil && errors.As(e.inner, &te) && te.Timeout()
}

// sanitizeTransportError scrubs raw URL query parameters (on *url.Error and
// embedded HTTP URLs in error messages) as well as tracked secrets while
// preserving sentinel errors like context.Canceled/context.DeadlineExceeded and Timeout().
func sanitizeTransportError(r *Redactor, err error) error {
	if err == nil || r.IsOff() {
		return err
	}
	var uErr *url.Error
	if errors.As(err, &uErr) && uErr != nil {
		cleanUErr := &url.Error{
			Op:  uErr.Op,
			URL: r.RedactURL(uErr.URL),
			Err: sanitizeTransportError(r, uErr.Err),
		}
		clean := r.redactKeyValLabels(r.scrubURLsInText(cleanUErr.Error()))
		if clean == cleanUErr.Error() && err == uErr {
			return cleanUErr
		}
		return &sanitizedWrappedError{msg: clean, inner: r.safeCause(cleanUErr)}
	}
	if err == context.Canceled || err == context.DeadlineExceeded {
		return err
	}
	raw := err.Error()
	clean := r.scrubDiagnosticText(raw)
	if clean == raw {
		return err
	}
	return &sanitizedWrappedError{msg: clean, inner: r.safeCause(err)}
}

// scrubError sanitizes an error's text using r while preserving FoxError.Kind,
// Step, and the underlying Unwrap() sentinel chain (e.g. context.DeadlineExceeded).
func scrubError(r *Redactor, err error) error {
	if err == nil || r.IsOff() {
		return err
	}
	raw := err.Error()
	clean := r.scrubDiagnosticText(raw)
	if clean == raw {
		return err
	}
	var fe *FoxError
	if errors.As(err, &fe) {
		return &FoxError{Kind: fe.Kind, Step: r.ScrubText(fe.Step), Err: &sanitizedWrappedError{msg: clean, inner: r.safeCause(fe.Err)}}
	}
	return &sanitizedWrappedError{msg: clean, inner: r.safeCause(err)}
}

// caseNeedsRedaction reports whether c (or any nested SubCase) lacks proven
// in-process redaction matching target's mode and PII requirement.
// Offline/deserialized or hand-constructed CaseReports (redactedInProcessMode == "")
// are always verified through an idempotent redaction pass so forged RedactMode
// labels cannot bypass secret harvesting.
func caseNeedsRedaction(c *CaseReport, target *Redactor) bool {
	if c == nil || target.IsOff() {
		return false
	}
	if c.RedactMode == "" || c.redactedInProcessMode == "" {
		return true
	}
	if redactModeRank(RedactMode(c.RedactMode)) < redactModeRank(target.Mode()) ||
		redactModeRank(c.redactedInProcessMode) < redactModeRank(target.Mode()) {
		return true
	}
	if target.PII() && (!c.RedactPII || !c.redactedInProcessPII) {
		return true
	}
	target.mu.RLock()
	hasExtra := len(target.extraKeys) > 0 || len(target.secrets) > 0 || len(target.credentials) > 0 || len(target.mapKeySecrets) > 0
	target.mu.RUnlock()
	if hasExtra {
		return true
	}
	for i := range c.Steps {
		if c.Steps[i].SubCase != nil && caseNeedsRedaction(c.Steps[i].SubCase, target) {
			return true
		}
	}
	return false
}

// ensureCaseRedacted ensures c and any nested SubCase meet at least target's Mode() and PII().
func ensureCaseRedacted(c *CaseReport, target *Redactor) {
	if c == nil || target.IsOff() {
		return
	}
	caseRed := target.CloneWith(target.Mode(), nil, c.SensitiveVars...)
	caseRed.mu.RLock()
	hasExtra := len(caseRed.extraKeys) > 0 || len(caseRed.secrets) > 0 || len(caseRed.credentials) > 0 || len(caseRed.mapKeySecrets) > 0 || caseRed.harvestIncomplete
	caseRed.mu.RUnlock()
	modeUpgrade := c.RedactMode == "" || redactModeRank(RedactMode(c.RedactMode)) < redactModeRank(caseRed.Mode())
	piiUpgrade := caseRed.PII() && !c.RedactPII
	unprovenInProcess := c.redactedInProcessMode == "" ||
		redactModeRank(c.redactedInProcessMode) < redactModeRank(caseRed.Mode()) ||
		(caseRed.PII() && !c.redactedInProcessPII)
	if hasExtra || modeUpgrade || piiUpgrade || unprovenInProcess {
		caseRed.redactCaseReport(c, modeUpgrade)
		return
	}
	// Parent case meets floor, but check nested sub-cases individually.
	for i := range c.Steps {
		if c.Steps[i].SubCase != nil {
			ensureCaseRedacted(c.Steps[i].SubCase, caseRed)
		}
	}
}

func scrubIncompleteReasonWithCases(base *Redactor, reason string, cases []CaseReport) string {
	if base == nil || base.IsOff() || reason == "" {
		return reason
	}
	reasonRed := base.CloneWith(base.Mode(), nil)
	for i := range cases {
		cRed := base.CloneWith(base.Mode(), nil, cases[i].SensitiveVars...)
		cRed.harvestCaseSecrets(&cases[i])
		reasonRed.mergeTrackedSecretsFrom(cRed)
	}
	return reasonRed.scrubDiagnosticText(reason)
}

// HarvestRawBodySecrets extracts credentials and sensitive/identity values from
// raw XML, raw multipart (including arbitrary RFC 2046 preambles), form-urlencoded,
// or JSON payloads using the exact same bounded parsers as Redactor.
func HarvestRawBodySecrets(raw, contentType string, isKeySensitive func(string) bool, emit func(string)) {
	if emit == nil || strings.TrimSpace(raw) == "" {
		return
	}
	trimmed := strings.TrimSpace(raw)
	ctLower := strings.ToLower(contentType)
	if looksLikeRawMultipartPayload(ctLower, []byte(trimmed)) {
		parsed := parseRawMultipartBounded([]byte(raw), contentType)
		for _, p := range parsed.parts {
			if p.isFile {
				continue
			}
			if isKeySensitive != nil && isKeySensitive(p.name) {
				if v := strings.TrimSpace(p.value); v != "" && !isAlreadyMaskedLiteral(v) {
					emit(v)
				}
			} else {
				pTrim := strings.TrimSpace(p.value)
				if (strings.HasPrefix(pTrim, "{") || strings.HasPrefix(pTrim, "[")) && json.Valid([]byte(pTrim)) {
					HarvestRawBodySecrets(pTrim, "application/json", isKeySensitive, emit)
				}
			}
		}
		return
	}
	if strings.Contains(ctLower, "xml") || strings.HasPrefix(trimmed, "<") {
		tmp := NewRedactor(RedactStrict, false)
		_ = tmp.redactXMLTags(raw)
		tmp.mu.RLock()
		for mk := range tmp.mapKeySecrets {
			if isKeySensitive == nil {
				emit(mk)
			} else {
				// TrackMapKeySecret inside redactXMLTags collects both sensitive element/attr values
				// and identity element/attr values; check if caller wants credentials-only or identities.
				emit(mk)
			}
		}
		tmp.mu.RUnlock()
		return
	}
	if strings.Contains(ctLower, "application/x-www-form-urlencoded") {
		harvestDelimitedKVPairsMode(raw, urlUnescapeQuery, isKeySensitive, emit)
		return
	}
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var parsed any
		if dec.Decode(&parsed) == nil {
			var visits int
			harvestJSONValuesByKey(parsed, false, 0, &visits, isKeySensitive, emit)
		}
		return
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.Contains(ctLower, "json") {
		for _, m := range malformedJSONStringKVRe.FindAllStringSubmatch(raw, -1) {
			if len(m) != 4 {
				continue
			}
			rawKey := m[1]
			if unqK, err := strconv.Unquote(`"` + rawKey + `"`); err == nil {
				rawKey = unqK
			}
			if isKeySensitive != nil && isKeySensitive(rawKey) {
				rawVal := m[3]
				if unqV, err := strconv.Unquote(`"` + rawVal + `"`); err == nil {
					rawVal = unqV
				}
				if vTrim := strings.TrimSpace(rawVal); vTrim != "" && !isAlreadyMaskedLiteral(vTrim) {
					emit(vTrim)
				}
			}
		}
	}
}

func harvestJSONValuesByKey(v any, inheritedSens bool, depth int, visits *int, isKeySensitive func(string) bool, emit func(string)) {
	if v == nil || emit == nil || depth > 68 {
		return
	}
	*visits++
	if *visits > maxSchemaVisitOps {
		return
	}
	switch val := v.(type) {
	case string:
		if inheritedSens {
			if t := strings.TrimSpace(val); t != "" && !isAlreadyMaskedLiteral(t) {
				emit(t)
			}
		} else if strings.Contains(val, "://") && (strings.Contains(val, "?") || strings.Contains(val, "#") || strings.Contains(val, "@")) {
			HarvestURLStringSecrets(val, false, isKeySensitive, emit)
		}
	case json.Number:
		if inheritedSens {
			if t := strings.TrimSpace(val.String()); t != "" && !isAlreadyMaskedLiteral(t) {
				emit(t)
			}
		}
	case map[string]any:
		for k, child := range val {
			childSens := inheritedSens || (isKeySensitive != nil && isKeySensitive(k))
			harvestJSONValuesByKey(child, childSens, depth+1, visits, isKeySensitive, emit)
		}
	case []any:
		for _, elem := range val {
			harvestJSONValuesByKey(elem, inheritedSens, depth+1, visits, isKeySensitive, emit)
		}
	}
}

func headerValueCI(hdrs map[string]string, want string) string {
	for k, v := range hdrs {
		if strings.EqualFold(k, want) {
			return v
		}
	}
	return ""
}

func isMultipartContentType(contentType string) bool {
	trimmed := strings.TrimSpace(contentType)
	if trimmed == "" {
		return false
	}
	if mediaType, _, err := mime.ParseMediaType(trimmed); err == nil {
		return strings.HasPrefix(strings.ToLower(mediaType), "multipart/")
	}
	return strings.Contains(strings.ToLower(trimmed), "multipart/")
}

func extractSafeMultipartMediaType(contentType string) string {
	trimmed := strings.TrimSpace(contentType)
	if trimmed != "" {
		if mediaType, _, err := mime.ParseMediaType(trimmed); err == nil {
			mt := strings.ToLower(strings.TrimSpace(mediaType))
			if strings.HasPrefix(mt, "multipart/") && safeMediaTypeTokenRe.MatchString(mt) {
				return mt
			}
		}
	}
	return "multipart/form-data"
}

func isFoxMultipartSummary(body string) bool {
	return isFoxMultipartSummaryBody(strings.TrimSpace(body))
}

func looksLikeRawMultipartBody(body string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || isFoxMultipartSummaryBody(trimmed) {
		return false
	}
	if isExactFoxRedactedBodyPlaceholder(trimmed) || exactJUnitOmittedMultipartPlaceholderRe.MatchString(trimmed) {
		return false
	}
	cand, _, overflow := findMultipartBoundaryBounded([]byte(trimmed))
	return cand != "" || overflow
}

func sanitizeFoxMultipartSummaryPaths(body string) string {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), `-- file `) {
			continue
		}
		line = multipartSummaryFileName.ReplaceAllStringFunc(line, func(seg string) string {
			m := multipartSummaryFileName.FindStringSubmatch(seg)
			if len(m) != 2 {
				return seg
			}
			rawName := m[1]
			if unq, err := strconv.Unquote(`"` + rawName + `"`); err == nil {
				rawName = unq
			}
			return fmt.Sprintf("filename=%q", safeReportUploadFileName(rawName, ""))
		})
		line = multipartSummarySourceRe.ReplaceAllStringFunc(line, func(seg string) string {
			m := multipartSummarySourceRe.FindStringSubmatch(seg)
			if len(m) != 2 {
				return seg
			}
			src := strings.TrimSpace(m[1])
			if src == "in-memory" || !isCrossPlatformAbsPath(src) {
				return seg
			}
			return "(source=" + safeReportUploadFileName("", src) + ")"
		})
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}

func (r *Redactor) harvestOutgoingRequestSecrets(fullURL string, headers map[string]string, multipartFields []MultipartFieldRecord, bodyBytes []byte) bool {
	if r == nil || r.IsOff() {
		return false
	}
	incomplete := false
	HarvestURLStringSecrets(fullURL, false, func(k string) bool {
		return isSensitiveOrIdentityFieldName(k, r)
	}, func(sec string) {
		r.TrackSecret(sec)
	})
	for k, v := range headers {
		r.trackHeaderSecret(k, v)
	}
	for _, mf := range multipartFields {
		if !mf.IsFile {
			r.harvestMultipartTextSecret(mf.Name, mf.Value, mf.ContentType)
		}
	}
	if len(multipartFields) == 0 && len(bodyBytes) > 0 {
		rawCT := headerValueCI(headers, "Content-Type")
		trimmed := bytes.TrimSpace(bodyBytes)
		ctLower := strings.ToLower(rawCT)
		switch {
		case isMultipartContentType(rawCT) || looksLikeRawMultipartPayload(ctLower, trimmed) || looksLikeRawMultipartBody(string(trimmed)):
			parsed := parseRawMultipartBounded(bodyBytes, rawCT)
			for _, p := range parsed.parts {
				if !p.isFile {
					r.harvestMultipartTextSecret(p.name, p.value, p.contentType)
				}
			}
			if parsed.harvestIncomplete {
				incomplete = true
				r.markHarvestIncomplete()
			}
		case (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) || strings.Contains(ctLower, "json"):
			var decoded any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if dec.Decode(&decoded) == nil {
				var visits int
				r.harvestJSONMapKeySecrets(decoded, false, 0, &visits)
			}
		case strings.Contains(ctLower, "application/x-www-form-urlencoded"):
			harvestDelimitedKVPairs(string(bodyBytes), true, func(k string) bool {
				return isSensitiveOrIdentityFieldName(k, r)
			}, func(sec string) {
				r.TrackSecret(sec)
			})
		case strings.Contains(ctLower, "xml") || (len(trimmed) > 0 && trimmed[0] == '<'):
			_ = r.redactXMLTags(string(bodyBytes))
		}
	}
	return incomplete
}

func (r *Redactor) harvestHTTPResponseHeaderSecrets(resp *http.Response) {
	if r == nil || r.IsOff() || resp == nil {
		return
	}
	for _, c := range resp.Cookies() {
		if c != nil && c.Value != "" {
			r.TrackSecret(c.Value)
		}
	}
	for k, vals := range resp.Header {
		for _, v := range vals {
			r.trackHeaderSecret(k, v)
		}
	}
}
