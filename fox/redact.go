package fox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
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
		"passwd":        true,
		"pwd":           true,
		"secret":        true,
		"token":         true,
		"cookie":        true,
		"cookies":       true,
		"authorization": true,
		"auth":          true,
		"credential":    true,
		"credentials":   true,
		"vcode":         true,
		"otp":           true,
		"pin":           true,
		"jwt":           true,
		"sessionid":     true,
		"signature":     true,
		"sign":          true,
		"apikey":        true,
		"accesskey":     true,
		"secretkey":     true,
		"privatekey":    true,
		"clientsecret":  true,
		"csrf":          true,
		"xsrf":          true,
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
		if i+1 < len(tokens) {
			next := tokens[i+1]
			switch {
			case tok == "set" && next == "cookie":
				return true
			case (tok == "api" || tok == "subscription" || tok == "access" || tok == "private" || tok == "secret" || tok == "session") && next == "key":
				return true
			case tok == "client" && next == "secret":
				return true
			case (tok == "verify" || tok == "sms") && next == "code":
				return true
			}
		}
	}
	return false
}

// Redactor sanitizes sensitive values across HTTP records, variables, logs, and reports.
type Redactor struct {
	mode        RedactMode
	pii         bool
	mu          sync.RWMutex
	extraKeys   map[string]bool
	aliasValues map[string]string
	rowAliases  *strings.Replacer
	secrets     map[string]bool
	credentials map[string]bool
}

// NewRedactor creates a Redactor with the requested mode, PII flag, and optional extra key names.
func NewRedactor(mode RedactMode, pii bool, extraKeys ...string) *Redactor {
	if mode == "" {
		mode = RedactOff
	}
	r := &Redactor{
		mode:        mode,
		pii:         pii,
		extraKeys:   make(map[string]bool, len(extraKeys)),
		secrets:     make(map[string]bool),
		credentials: make(map[string]bool),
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
		r.mu.RUnlock()
	}
	return child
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
	if len(val) < 12 || isPureDigits(val) {
		return
	}
	r.mu.Lock()
	r.secrets[val] = true
	r.mu.Unlock()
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

// ContainsTrackedSecret reports whether s contains any tracked runtime secret or
// explicit credential (raw or URL-query-escaped).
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
	exposed := containsSecretValue(raw, r.credentials)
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
		return r.ScrubText(msg)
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
	if r.IsSensitiveKey(key) {
		r.TrackSecret(val)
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
		if hasPwd && pwd != "" {
			newPwd = r.MaskValue(pwd)
			newUser = r.ScrubText(user)
		} else if user != "" {
			// Single-token userinfo (e.g. https://sk_live_xxx:@host or https://ghp_xxx@host).
			newUser = r.MaskValue(user)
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

	if u.Path != "" {
		newPath := r.redactURLPath(u.Path)
		if newPath != u.Path {
			u.Path = newPath
			u.RawPath = ""
			changed = true
		}
	}

	if u.RawQuery != "" {
		if newQuery, qChanged := r.redactDelimitedQuery(u.RawQuery); qChanged {
			u.RawQuery = newQuery
			changed = true
		}
	}

	if u.Fragment != "" {
		newFrag := r.redactFragmentText(u.Fragment)
		if newFrag != u.Fragment {
			u.Fragment = newFrag
			u.RawFragment = ""
			changed = true
		}
	}

	if changed {
		return u.String()
	}
	return r.ScrubText(rawURL)
}

// redactFragmentText sanitizes an already-unescaped URL fragment (supporting
// OAuth/OIDC `#access_token=...&...` and `#a=1;token=...` as well as free-form
// fragments) while returning unescaped UTF-8 so url.URL.String() fragment-escapes
// it once without double-encoding '%' and stays strictly idempotent on re-runs.
func (r *Redactor) redactFragmentText(frag string) string {
	if strings.Contains(frag, "=") {
		var b strings.Builder
		b.Grow(len(frag))
		changed := false
		start := 0
		for i := 0; i <= len(frag); i++ {
			isEnd := i == len(frag)
			if !isEnd && frag[i] != '&' && frag[i] != ';' {
				continue
			}
			seg := frag[start:i]
			if seg != "" {
				k, v, hasEq := strings.Cut(seg, "=")
				if !hasEq {
					clean := r.ScrubText(k)
					if clean != k {
						changed = true
					}
					b.WriteString(clean)
				} else if r.IsSensitiveKey(k) {
					if v != "" {
						masked := r.MaskValue(v)
						if masked != v {
							changed = true
						}
						b.WriteString(k)
						b.WriteByte('=')
						b.WriteString(masked)
					} else {
						b.WriteString(seg)
					}
				} else {
					clean := r.redactKeyValLabels(r.scrubURLsInText(v))
					if clean != v {
						changed = true
					}
					b.WriteString(k)
					b.WriteByte('=')
					b.WriteString(clean)
				}
			}
			if !isEnd {
				b.WriteByte(frag[i])
			}
			start = i + 1
		}
		if changed {
			return b.String()
		}
	}
	return r.redactKeyValLabels(r.scrubURLsInText(frag))
}

func (r *Redactor) redactURLPath(rawPath string) string {
	parts := strings.Split(rawPath, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		mparts := strings.Split(seg, ";")
		mparts[0] = r.redactKeyValLabels(mparts[0])
		for j := 1; j < len(mparts); j++ {
			mseg := mparts[j]
			if k, v, ok := strings.Cut(mseg, "="); ok && r.IsSensitiveKey(k) {
				if v != "" {
					mparts[j] = k + "=" + r.MaskValue(v)
				}
			} else {
				mparts[j] = r.redactKeyValLabels(mseg)
			}
		}
		parts[i] = strings.Join(mparts, ";")
	}
	return strings.Join(parts, "/")
}

func (r *Redactor) redactDelimitedQuery(rawQuery string) (string, bool) {
	var b strings.Builder
	b.Grow(len(rawQuery))
	changed := false
	start := 0
	for i := 0; i <= len(rawQuery); i++ {
		isEnd := i == len(rawQuery)
		if !isEnd && rawQuery[i] != '&' && rawQuery[i] != ';' {
			continue
		}
		seg := rawQuery[start:i]
		if seg != "" {
			rawK, rawV, hasEq := strings.Cut(seg, "=")
			if !hasEq {
				unesc, err := url.QueryUnescape(rawK)
				if err != nil {
					unesc = rawK
				}
				clean := r.ScrubText(unesc)
				if clean != unesc {
					b.WriteString(url.QueryEscape(clean))
					changed = true
				} else {
					b.WriteString(seg)
				}
			} else {
				key, errK := url.QueryUnescape(rawK)
				if errK != nil {
					key = rawK
				}
				val, errV := url.QueryUnescape(rawV)
				if errV != nil {
					val = rawV
				}
				if r.IsSensitiveKey(key) || r.isExactCredential(val) {
					if val != "" {
						masked := r.MaskValue(val)
						enc := url.QueryEscape(masked)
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
						b.WriteString(url.QueryEscape(clean))
						changed = true
					} else {
						b.WriteString(seg)
					}
				}
			}
		}
		if !isEnd {
			b.WriteByte(rawQuery[i])
		}
		start = i + 1
	}
	if !changed {
		return rawQuery, false
	}
	return b.String(), true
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
		case r.IsSensitiveKey(k) || r.isExactCredential(v):
			out[k] = r.MaskValue(v)
		default:
			out[k] = r.ScrubText(v)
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
			case r.IsSensitiveKey(k) || r.isExactCredential(v):
				cp[i] = r.MaskValue(v)
			default:
				cp[i] = r.ScrubText(v)
			}
		}
		out[k] = cp
	}
	return out
}

// RedactBody sanitizes JSON, form-urlencoded, or free-text HTTP bodies.
func (r *Redactor) RedactBody(body, contentType string) string {
	if r.IsOff() || body == "" {
		return body
	}
	trimmed := strings.TrimSpace(body)
	ctLower := strings.ToLower(contentType)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err == nil {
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
	if strings.Contains(ctLower, "multipart/form-data") || strings.HasPrefix(trimmed, "-- field \"") {
		return r.redactMultipartSummaryBody(body)
	}
	if strings.Contains(ctLower, "application/x-www-form-urlencoded") {
		if vals, err := url.ParseQuery(body); err == nil && len(vals) > 0 && !strings.Contains(body, ";") {
			if out, changed := r.redactDelimitedQuery(body); changed {
				return out
			}
			return r.ScrubText(body)
		}
		if out, changed := r.redactDelimitedQuery(body); changed {
			return out
		}
	}
	if strings.Contains(ctLower, "xml") || (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) {
		return r.redactXMLTags(body)
	}
	return r.ScrubText(body)
}

var (
	multipartSummaryFieldRe = regexp.MustCompile(`(?m)^(-- field ")([^"]+)": "(.*)"$`)
	xmlSimpleLeafRe         = regexp.MustCompile(`<([A-Za-z0-9_.:-]+)>([^<]+)</([A-Za-z0-9_.:-]+)>`)
)

func (r *Redactor) redactMultipartSummaryBody(body string) string {
	out := multipartSummaryFieldRe.ReplaceAllStringFunc(body, func(line string) string {
		m := multipartSummaryFieldRe.FindStringSubmatch(line)
		if len(m) != 4 {
			return line
		}
		fieldName := m[2]
		rawVal := m[3]
		if unq, err := strconv.Unquote(`"` + rawVal + `"`); err == nil {
			rawVal = unq
		}
		if r.IsSensitiveKey(fieldName) {
			return fmt.Sprintf(`-- field %q: %q`, fieldName, r.MaskValue(rawVal))
		}
		return fmt.Sprintf(`-- field %q: %q`, fieldName, r.ScrubText(rawVal))
	})
	return r.ScrubText(out)
}

func (r *Redactor) redactXMLTags(body string) string {
	out := xmlSimpleLeafRe.ReplaceAllStringFunc(body, func(seg string) string {
		m := xmlSimpleLeafRe.FindStringSubmatch(seg)
		if len(m) != 4 || m[1] != m[3] {
			return seg
		}
		tag := m[1]
		if idx := strings.LastIndexByte(tag, ':'); idx >= 0 {
			tag = tag[idx+1:]
		}
		if r.IsSensitiveKey(tag) {
			return "<" + m[1] + ">" + r.MaskValue(strings.TrimSpace(m[2])) + "</" + m[3] + ">"
		}
		return seg
	})
	return r.ScrubText(out)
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
		return r.ScrubText(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			childKey := k
			if sensKey && !r.IsSensitiveKey(k) {
				childKey = key
			}
			out[k] = r.redactAny(childKey, item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, item := range v {
			if sensKey || r.IsSensitiveKey(k) {
				out[k] = r.MaskValue(item)
			} else {
				out[k] = r.ScrubText(item)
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

func (r *Redactor) harvestStepSecrets(st *StepReport) {
	if r.IsOff() || st == nil {
		return
	}
	if st.Request != nil {
		for k, v := range st.Request.Headers {
			r.trackHeaderSecret(k, v)
		}
		for _, mf := range st.Request.MultipartFields {
			if !mf.IsFile && r.IsSensitiveKey(mf.Name) {
				r.TrackSecret(mf.Value)
			}
		}
		ct := headerValueCI(st.Request.Headers, "Content-Type")
		_ = r.RedactBody(st.Request.Body, ct)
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
		r.harvestCaseSecrets(st.SubCase)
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
	c.Error = effRed.redactKeyValLabels(effRed.scrubURLsInText(c.Error))
	c.SkipReason = effRed.redactKeyValLabels(effRed.scrubURLsInText(c.SkipReason))
	if len(c.Exports) > 0 {
		out := make(map[string]any, len(c.Exports))
		for k, v := range c.Exports {
			out[k] = effRed.redactAny(k, v)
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
		if valStart < len(s) && (s[valStart] == '"' || s[valStart] == '\'') {
			quote := s[valStart]
			closeRel := -1
			for p := valStart + 1; p < len(s); p++ {
				if s[p] == '\n' || s[p] == '\r' {
					break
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
					b.WriteString(r.MaskValue(inner))
				} else {
					b.WriteString(inner)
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
			b.WriteString(r.MaskValue(val))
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
	return urlInTextRe.ReplaceAllStringFunc(text, func(rawURL string) string {
		trimmed := trimBalancedURLTrailingPunct(rawURL)
		suffix := rawURL[len(trimmed):]
		return r.RedactURL(trimmed) + suffix
	})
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
	st.SkipReason = r.redactKeyValLabels(r.scrubURLsInText(st.SkipReason))
	st.Error = r.redactKeyValLabels(r.scrubURLsInText(st.Error))
	for i := range st.Warnings {
		st.Warnings[i] = r.redactKeyValLabels(r.scrubURLsInText(st.Warnings[i]))
	}
	for i := range st.Attempts {
		st.Attempts[i].Error = r.redactKeyValLabels(r.scrubURLsInText(st.Attempts[i].Error))
	}
	for i := range st.Redirects {
		st.Redirects[i].FromURL = r.RedactURL(st.Redirects[i].FromURL)
		st.Redirects[i].ToURL = r.RedactURL(st.Redirects[i].ToURL)
	}
	if st.Request != nil {
		st.Request.URL = r.RedactURL(st.Request.URL)
		ct := headerValueCI(st.Request.Headers, "Content-Type")
		st.Request.Headers = r.RedactHeaderMap(st.Request.Headers)
		if replaceUnsafeTruncated && st.Request.BodyTruncated && looksLikeUnparseableStructuredBody(st.Request.Body, ct) {
			st.Request.Body = fmt.Sprintf("[redacted truncated body: content-type=%q total=%d bytes sha256=%s]", ct, st.Request.BodyBytes, st.Request.BodySHA256)
		} else {
			st.Request.Body = r.RedactBody(st.Request.Body, ct)
		}
		for i, item := range st.Request.MultipartCurl {
			k, v, ok := strings.Cut(item, "=")
			if ok && !strings.HasPrefix(v, "@") && r.IsSensitiveKey(k) {
				st.Request.MultipartCurl[i] = k + "=" + r.MaskValue(v)
			} else {
				st.Request.MultipartCurl[i] = r.ScrubText(item)
			}
		}
		for i := range st.Request.MultipartFields {
			mf := &st.Request.MultipartFields[i]
			if !mf.IsFile {
				if r.IsSensitiveKey(mf.Name) {
					mf.Value = r.MaskValue(mf.Value)
				} else {
					mf.Value = r.ScrubText(mf.Value)
				}
			}
		}
	}
	if st.Response != nil {
		ct := st.Response.Headers.Get("Content-Type")
		st.Response.Headers = r.RedactHTTPHeader(st.Response.Headers)
		if replaceUnsafeTruncated && (st.Response.Truncated || st.Response.DisplayTruncated) && looksLikeUnparseableStructuredBody(st.Response.Body, ct) {
			st.Response.Body = fmt.Sprintf("[redacted truncated body: content-type=%q total=%d bytes sha256=%s]", ct, st.Response.Size, st.Response.SHA256)
			st.Response.Encoding = "redacted_truncated"
		} else {
			st.Response.Body = r.RedactBody(st.Response.Body, ct)
		}
	}
	for i := range st.Extractions {
		ex := &st.Extractions[i]
		ex.Error = r.ScrubText(ex.Error)
		effKey := ex.Name
		if !r.IsSensitiveKey(effKey) && r.isSensitiveExtractionExpr(ex.Expr, ex.Type) {
			effKey = "secret"
		}
		ex.Value = r.redactAny(effKey, ex.Value)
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
			Attempts:  lx.Attempts,
			Redirects: lx.Redirects,
			Request:   lx.Request,
			Response:  lx.Response,
		}
		r.redactStepReport(&tmp, replaceUnsafeTruncated)
		lx.Attempts = tmp.Attempts
		lx.Redirects = tmp.Redirects
		lx.Request = tmp.Request
		lx.Response = tmp.Response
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
	return r.isSensitiveFieldPath(expr)
}

func (r *Redactor) isSensitiveFieldPath(field string) bool {
	f := strings.TrimSpace(field)
	if f == "" {
		return false
	}
	low := strings.ToLower(f)
	if strings.HasPrefix(low, "cookie:") || strings.HasPrefix(low, "cookies.") || low == "cookies" {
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

// RedactAssertionRecord sanitizes Actual, Expected, and Message of an AssertionRecord.
func (r *Redactor) RedactAssertionRecord(as *AssertionRecord) {
	if r.IsOff() || as == nil {
		return
	}
	fieldKey := assertionFieldKey(as.Field)
	isSensField := (fieldKey != "" && r.IsSensitiveKey(fieldKey)) || r.isSensitiveFieldPath(as.Field)
	redactKey := fieldKey
	if isSensField && (redactKey == "" || !r.IsSensitiveKey(redactKey)) {
		redactKey = "secret"
	}
	as.Actual = r.redactAny(redactKey, as.Actual)
	as.Expected = r.redactAny(redactKey, as.Expected)
	if isSensField {
		if as.Message != "" {
			as.Message = fmt.Sprintf("sensitive field %q assertion failed (actual=%s, expected=%s)",
				as.Field, formatLogValue(as.Actual), formatLogValue(as.Expected))
		}
		return
	}
	as.Message = r.ScrubText(as.Message)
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
	clean := r.redactKeyValLabels(r.scrubURLsInText(raw))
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
	clean := r.redactKeyValLabels(r.scrubURLsInText(raw))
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
// per-case redaction matching target's mode and PII requirement.
// An empty per-case RedactMode (e.g. legacy reports) is treated as unknown.
func caseNeedsRedaction(c *CaseReport, target *Redactor) bool {
	if c == nil || target.IsOff() {
		return false
	}
	if c.RedactMode == "" {
		return true
	}
	if redactModeRank(RedactMode(c.RedactMode)) < redactModeRank(target.Mode()) {
		return true
	}
	if target.PII() && !c.RedactPII {
		return true
	}
	target.mu.RLock()
	hasExtra := len(target.extraKeys) > 0 || len(target.secrets) > 0 || len(target.credentials) > 0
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
	caseRed := target
	if len(c.SensitiveVars) > 0 {
		caseRed = target.CloneWith(target.Mode(), nil, c.SensitiveVars...)
	}
	caseRed.mu.RLock()
	hasExtra := len(caseRed.extraKeys) > 0 || len(caseRed.secrets) > 0 || len(caseRed.credentials) > 0
	caseRed.mu.RUnlock()
	if hasExtra || c.RedactMode == "" || redactModeRank(RedactMode(c.RedactMode)) < redactModeRank(caseRed.Mode()) || (caseRed.PII() && !c.RedactPII) {
		caseRed.redactCaseReport(c, true)
		return
	}
	// Parent case meets floor, but check nested sub-cases individually.
	for i := range c.Steps {
		if c.Steps[i].SubCase != nil {
			ensureCaseRedacted(c.Steps[i].SubCase, caseRed)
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
