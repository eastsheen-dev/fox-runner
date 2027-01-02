package fox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/eastsheen-dev/fox-runner/fox/internal/rootfile"
	"gopkg.in/yaml.v3"
)

// ResponseSchemaVersion identifies the serialized response schema baseline format.
const ResponseSchemaVersion = "fox.response-schema/v1"

const (
	maxSchemaDepth           = 64
	maxSchemaNodes           = 16384
	maxSchemaVisitOps        = 250000
	maxStaticFieldsPerObject = 256
	maxSchemaBaselineBytes   = 2 << 20 // 2 MiB
	maxReportedBreakage      = 8
	maxSchemaWarnings        = 64
	maxSeenWarnKeys          = 512
)

var (
	simpleFieldIdentRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	emailInKeyRe         = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	digitsOnlyKeyRe      = regexp.MustCompile(`^\d+$`)
	intlPhoneKeyRe       = regexp.MustCompile(`^\+?\d[\d\s()-]{6,}\d$`)
	cnIDCardKeyRe        = regexp.MustCompile(`^\d{15}(?:\d{2}[\dXx])?$`)
	uuidKeyRe            = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexTokenKeyRe        = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	jwtPrefixKeyRe       = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.`)
	credPrefixKeyRe      = regexp.MustCompile(`^(?:sk-[A-Za-z0-9_-]{8,}|pk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|xox[baprs]-[A-Za-z0-9-]{8,}|(?:AKIA|ASIA)[0-9A-Z]{16}|tok_[A-Za-z0-9_-]{6,}|Bearer\s+\S+|Basic\s+\S+)$`)
	trailingDigitsKeyRe  = regexp.MustCompile(`([0-9]{2,})$`)
	decodeLineNumberRe   = regexp.MustCompile(`line (\d+)`)
	allowedNumericSuffix = map[string]bool{
		"16": true, "32": true, "64": true, "128": true, "256": true, "512": true,
		"1024": true, "2048": true, "4096": true, "8601": true,
	}
	identityFieldWords = map[string]bool{
		"username": true, "user_name": true, "userid": true, "user_id": true,
		"uid": true, "account": true, "account_id": true, "login": true,
		"email": true, "mail": true, "phone": true, "mobile": true, "tel": true,
		"id_card": true, "idcard": true, "ssn": true, "openid": true, "unionid": true,
	}

	schemaLocksMu      sync.Mutex
	schemaFileLocks    = make(map[string]*schemaFileLockEntry)
	schemaOpenSessions = make(map[uint64]uint64) // sessionID -> startTick
	schemaSessionClock uint64
)

func checkSchemaUpdateSupported() error {
	if !rootfile.SupportsAtomicWrite {
		return newFoxErrf(ErrConfig, "", "%v", rootfile.ErrAtomicWriteUnsupported)
	}
	return nil
}

type schemaSessionRecord struct {
	sessionID uint64
	startTick uint64
	closeTick uint64 // 0 while session is still open
	observed  *ResponseSchema
	secrets   *schemaSecretSet
}

type schemaFileLockEntry struct {
	mu                sync.Mutex
	refs              int
	records           []*schemaSessionRecord
	lastCommittedInfo os.FileInfo
}

func schemaSessionIntervalsOverlap(a, b *schemaSessionRecord) bool {
	if a == nil || b == nil {
		return false
	}
	aOpenOrAfterBStart := a.closeTick == 0 || b.startTick < a.closeTick
	bOpenOrAfterAStart := b.closeTick == 0 || a.startTick < b.closeTick
	return aOpenOrAfterBStart && bOpenOrAfterAStart
}

func schemaSessionEndTick(r *schemaSessionRecord) uint64 {
	if r == nil || r.closeTick == 0 {
		return math.MaxUint64
	}
	return r.closeTick
}

func pruneClosedSchemaRecordsLocked(entry *schemaFileLockEntry, minOpenStart uint64) {
	if entry == nil || len(entry.records) == 0 {
		return
	}
	// Sort half-open intervals [startTick, endTick) by startTick ascending and
	// sweep connected components in O(n log n); drop any component with zero open
	// records whose max closeTick is strictly < minOpenStart.
	n := len(entry.records)
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(i, j int) int {
		ri, rj := entry.records[i], entry.records[j]
		if ri.startTick != rj.startTick {
			return cmpUint64(ri.startTick, rj.startTick)
		}
		return cmpUint64(schemaSessionEndTick(ri), schemaSessionEndTick(rj))
	})

	keep := make([]bool, n)
	compStart := 0
	compMaxEnd := schemaSessionEndTick(entry.records[order[0]])
	compHasOpen := entry.records[order[0]].closeTick == 0
	flushComp := func(endIdx int) {
		if compHasOpen || compMaxEnd >= minOpenStart {
			for k := compStart; k < endIdx; k++ {
				keep[order[k]] = true
			}
		}
	}
	for pos := 1; pos < n; pos++ {
		rec := entry.records[order[pos]]
		endTick := schemaSessionEndTick(rec)
		if rec.startTick >= compMaxEnd {
			flushComp(pos)
			compStart = pos
			compMaxEnd = endTick
			compHasOpen = rec.closeTick == 0
			continue
		}
		if endTick > compMaxEnd {
			compMaxEnd = endTick
		}
		if rec.closeTick == 0 {
			compHasOpen = true
		}
	}
	flushComp(n)

	filtered := entry.records[:0]
	for i, rec := range entry.records {
		if keep[i] {
			filtered = append(filtered, rec)
		}
	}
	for i := len(filtered); i < n; i++ {
		entry.records[i] = nil
	}
	entry.records = filtered
}

func cmpUint64(a, b uint64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func acquireSchemaFileLock(canonicalPath string) *schemaFileLockEntry {
	schemaLocksMu.Lock()
	entry, ok := schemaFileLocks[canonicalPath]
	if !ok {
		entry = &schemaFileLockEntry{}
		schemaFileLocks[canonicalPath] = entry
	}
	entry.refs++
	schemaLocksMu.Unlock()
	entry.mu.Lock()
	return entry
}

func releaseSchemaFileLock(canonicalPath string, entry *schemaFileLockEntry) {
	entry.mu.Unlock()
	schemaLocksMu.Lock()
	entry.refs--
	pruneClosedSchemaRecordsLocked(entry, minOpenSchemaSessionStartLocked())
	if entry.refs <= 0 && len(entry.records) == 0 {
		delete(schemaFileLocks, canonicalPath)
	}
	schemaLocksMu.Unlock()
}

func minOpenSchemaSessionStartLocked() uint64 {
	minStart := uint64(math.MaxUint64)
	for _, st := range schemaOpenSessions {
		if st < minStart {
			minStart = st
		}
	}
	return minStart
}

type schemaSecretScanFailure uint8

const (
	schemaScanOK schemaSecretScanFailure = iota
	schemaScanErrJSONBudgetExceeded
	schemaScanErrMultipartMissingBoundary
	schemaScanErrMultipartFieldTooLarge
	schemaScanErrMultipartTotalBudgetExceeded
	schemaScanErrMultipartMalformed
)

func (f schemaSecretScanFailure) errorMessage() string {
	switch f {
	case schemaScanErrMultipartMissingBoundary:
		return "request multipart payload has missing or invalid boundary; refusing unsafe schema baseline inference"
	case schemaScanErrMultipartFieldTooLarge:
		return fmt.Sprintf("request multipart text field exceeds maximum secret-scan size (%d bytes)", maxRawMultipartTextFieldBytes)
	case schemaScanErrMultipartTotalBudgetExceeded:
		return fmt.Sprintf("request multipart payload exceeds maximum secret-scan budget (%d bytes)", maxRawMultipartParseBytes)
	case schemaScanErrMultipartMalformed:
		return "request multipart payload is malformed or truncated; refusing unsafe schema baseline inference"
	default:
		return fmt.Sprintf("response JSON exceeds maximum sensitive-value scan budget (%d operations)", maxSchemaVisitOps)
	}
}

type schemaSecretSet struct {
	exact          map[string]bool // exact match for secrets/identities of any length >= 1
	sub            map[string]bool // substring match for secrets of length >= 4
	shortTokens    []string        // identifier-boundary match for secrets of length 1..3
	replacer       *strings.Replacer
	dirty          bool
	budgetExceeded bool
	scanErr        schemaSecretScanFailure
	pred           func(string) bool
}

func (s *schemaSecretSet) setScanErr(reason schemaSecretScanFailure) {
	if s == nil {
		return
	}
	s.budgetExceeded = true
	if reason != schemaScanOK && s.scanErr == schemaScanOK {
		s.scanErr = reason
	} else if s.scanErr == schemaScanOK {
		s.scanErr = schemaScanErrJSONBudgetExceeded
	}
}

func (s *schemaSecretSet) addLiteral(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isAlreadyMaskedLiteral(trimmed) {
		return
	}
	if s.exact == nil {
		s.exact = make(map[string]bool)
	}
	if !s.exact[trimmed] {
		s.dirty = true
	}
	s.exact[raw] = true
	s.exact[trimmed] = true
	if len(trimmed) >= 4 {
		if s.sub == nil {
			s.sub = make(map[string]bool)
		}
		if !s.sub[trimmed] {
			s.sub[trimmed] = true
			s.dirty = true
		}
	}
}

func (s *schemaSecretSet) compile() {
	if s == nil || !s.dirty {
		return
	}
	s.dirty = false
	var shorts []string
	for sec := range s.exact {
		t := strings.TrimSpace(sec)
		if isShortStructuredTokenCandidate(t) && !slices.Contains(shorts, t) {
			shorts = append(shorts, t)
		}
	}
	slices.SortFunc(shorts, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	s.shortTokens = shorts
	if len(s.sub) == 0 {
		s.replacer = nil
		return
	}
	subs := make([]string, 0, len(s.sub))
	for sec := range s.sub {
		subs = append(subs, sec)
	}
	// Longest-first avoids short prefix shadowing in strings.NewReplacer.
	slices.SortFunc(subs, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	pairs := make([]string, 0, len(subs)*2)
	for _, sec := range subs {
		pairs = append(pairs, sec, "")
	}
	s.replacer = strings.NewReplacer(pairs...)
}

func (s *schemaSecretSet) matches(k string) bool {
	if s == nil || k == "" {
		return false
	}
	if s.pred != nil && s.pred(k) {
		return true
	}
	if s.exact[k] || s.exact[strings.TrimSpace(k)] {
		return true
	}
	if s.dirty {
		s.compile()
	}
	if s.replacer != nil && len(s.replacer.Replace(k)) != len(k) {
		return true
	}
	if len(s.shortTokens) > 0 && ContainsStructuredTokenSecret(k, s.shortTokens) {
		return true
	}
	return false
}

func (s *schemaSecretSet) shouldMaskKey(k string) bool {
	if s != nil && s.budgetExceeded {
		return true
	}
	return s.matches(k)
}

func unionSchemaSecretSets(sets ...*schemaSecretSet) *schemaSecretSet {
	out := &schemaSecretSet{}
	for _, s := range sets {
		if s == nil {
			continue
		}
		if s.budgetExceeded {
			out.setScanErr(s.scanErr)
		}
		for lit := range s.exact {
			out.addLiteral(lit)
		}
		for sub := range s.sub {
			out.addLiteral(sub)
		}
	}
	out.compile()
	return out
}

// reclassifySensitiveFieldsInSchema monotonically folds any static Fields entry
// whose property name matches newly discovered secrets across merged samples into
// SchemaNode.Values so no multi-sample merge can re-introduce a recognized secret key.
func reclassifySensitiveFieldsInSchema(rs *ResponseSchema, secrets *schemaSecretSet) *ResponseSchema {
	if rs == nil || rs.Root == nil || secrets == nil {
		return rs
	}
	secrets.compile()
	budget := maxSchemaNodes * 4
	return &ResponseSchema{
		Schema: ResponseSchemaVersion,
		Root:   reclassifySensitiveNode(rs.Root, secrets, 0, &budget),
	}
}

func reclassifySensitiveNode(n *SchemaNode, secrets *schemaSecretSet, depth int, budget *int) *SchemaNode {
	if n == nil {
		return nil
	}
	*budget--
	if *budget < 0 || depth > maxSchemaDepth {
		return &SchemaNode{Types: append([]string(nil), n.Types...), budgetExceeded: true}
	}
	if n.budgetExceeded {
		return &SchemaNode{Types: append([]string(nil), n.Types...), budgetExceeded: true}
	}
	out := &SchemaNode{
		Types:    append([]string(nil), n.Types...),
		Optional: n.Optional,
		Items:    reclassifySensitiveNode(n.Items, secrets, depth+1, budget),
	}
	if out.Items != nil && out.Items.budgetExceeded {
		out.budgetExceeded = true
		return out
	}
	expVals := reclassifySensitiveNode(n.effectiveExplicitValues(), secrets, depth+1, budget)
	if expVals != nil && expVals.budgetExceeded {
		out.budgetExceeded = true
		return out
	}
	cand := n.effectiveCandidateFields()
	var remaining map[string]*SchemaNode
	if len(cand) > 0 {
		keys := make([]string, 0, len(cand))
		for k := range cand {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			cleanedChild := reclassifySensitiveNode(cand[k], secrets, depth+1, budget)
			if cleanedChild != nil && cleanedChild.budgetExceeded {
				out.budgetExceeded = true
				return out
			}
			if isDynamicOrSensitiveSchemaKey(k, secrets) {
				if cleanedChild != nil {
					cleanedChild.Optional = false
					if expVals == nil {
						expVals = cleanedChild
					} else {
						expVals = mergeSchemaNodesBounded(expVals, cleanedChild, depth+1, budget)
						expVals.Optional = false
						if expVals.budgetExceeded {
							out.budgetExceeded = true
							return out
						}
					}
				}
				continue
			}
			if remaining == nil {
				remaining = make(map[string]*SchemaNode, len(cand))
			}
			remaining[k] = cleanedChild
		}
	}
	out.rawFields = remaining
	out.explicitValues = expVals
	finalizeObjectCollapseBounded(out, budget)
	return out
}

// IsIdentityFieldName reports whether key names a user/account/contact identity
// field (such as userid, user_id, uid, login, account_id, username, email, phone,
// openid, unionid, id_card, ssn) whose values must never appear as static schema keys.
func IsIdentityFieldName(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	return k != "" && identityFieldWords[k]
}

// IsDynamicOrSensitiveSchemaKey reports whether key matches fox's built-in
// dynamic entity ID, PII (email, phone, ID card), serial number, or credential
// key heuristics. Shared by response schema inference, drift reporting, and
// foxgen har2ir so dynamic/credential object keys are handled uniformly.
func IsDynamicOrSensitiveSchemaKey(key string) bool {
	return isDynamicOrSensitiveSchemaKey(key, nil)
}

// isDynamicOrSensitiveSchemaKey reports whether an object property name looks
// like dynamic business data, PII (email, phone, ID card), numeric/UUID entity
// ID, or a credential/token rather than a fixed static schema field name.
func isDynamicOrSensitiveSchemaKey(k string, secrets *schemaSecretSet) bool {
	if k == "" || !utf8.ValidString(k) {
		return true
	}
	trimmed := strings.TrimSpace(k)
	if trimmed == "" || trimmed != k || len(k) > 128 {
		return true
	}
	if secrets.matches(k) {
		return true
	}
	for _, r := range k {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	if strings.Contains(k, "://") || strings.ContainsAny(k, "/\\=@+") {
		return true
	}
	if digitsOnlyKeyRe.MatchString(k) ||
		emailInKeyRe.MatchString(k) ||
		cnMobileRe.MatchString(k) ||
		intlPhoneKeyRe.MatchString(k) ||
		cnIDCardKeyRe.MatchString(k) ||
		uuidKeyRe.MatchString(k) ||
		hexTokenKeyRe.MatchString(k) ||
		jwtPrefixKeyRe.MatchString(k) ||
		credPrefixKeyRe.MatchString(k) {
		return true
	}
	digits, upper, lower := 0, 0, 0
	for _, r := range k {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= 'a' && r <= 'z':
			lower++
		}
	}
	if digits >= 5 {
		return true
	}
	// Uppercase+digit serial numbers / device codes (e.g. "DEVICE_SERIAL_001", "DEV01", "SN9").
	if upper >= 2 && lower == 0 && digits >= 1 {
		return true
	}
	// Mixed-case identifiers with arbitrary multi-digit suffixes (e.g. "MyCustomSecret99",
	// "userToken42", "order_9988") are dynamic entity/credential keys rather than DTO fields.
	if m := trailingDigitsKeyRe.FindString(k); m != "" && !allowedNumericSuffix[m] {
		if (upper >= 1 && lower >= 1) || len(m) >= 3 || strings.ContainsAny(k, "_-") {
			return true
		}
	}
	if len(k) >= 16 && digits >= 2 && upper >= 2 && lower >= 2 && shannonEntropy(k) >= 3.7 {
		return true
	}
	if len(k) >= 24 && digits >= 1 && shannonEntropy(k) >= 4.0 {
		return true
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	total := 0
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
		total++
	}
	var ent float64
	inv := 1.0 / float64(total)
	for _, c := range counts {
		if c > 0 {
			p := float64(c) * inv
			ent -= p * math.Log2(p)
		}
	}
	return ent
}

// strictNormalizeSchemaTypeName accepts only the exact lowercase type names
// permitted by docs/fox-case.schema.json (`responseSchemaTypeName`), keeping
// YAML/JSON schema baseline parsing and JSON Schema validation 100% aligned.
func strictNormalizeSchemaTypeName(t string) string {
	switch t {
	case "string", "str":
		return "string"
	case "number", "int", "int64", "float", "float64":
		return "number"
	case "boolean", "bool":
		return "boolean"
	case "object", "map", "dict":
		return "object"
	case "array", "slice", "list":
		return "array"
	case "null", "nil":
		return "null"
	default:
		return ""
	}
}

// ResponseSchema is a value-free structural baseline of a JSON response (or
// JSONPath subtree). It records only static field names, wildcard dictionary
// value schemas, normalized JSON types, and optionality.
type ResponseSchema struct {
	Schema string      `json:"schema" yaml:"schema"`
	Root   *SchemaNode `json:"root" yaml:"root"`
}

// SchemaNode describes the allowed JSON type(s) and nested structure at one node.
// Single-type nodes serialize "type" as a string ("number"); multi-type nodes
// serialize "type" as a sorted array (["null", "string"]).
// Dynamic/PII dictionary keys and high-cardinality (>256 keys) dictionaries are
// represented via Values ("values") rather than Fields.
type SchemaNode struct {
	Types             []string
	Optional          bool
	Fields            map[string]*SchemaNode
	Values            *SchemaNode
	Items             *SchemaNode
	wildcardCollapsed bool
	budgetExceeded    bool
	rawFields         map[string]*SchemaNode // non-nil ONLY when wildcardCollapsed is true (Fields is nil)
	explicitValues    *SchemaNode            // non-nil ONLY when wildcardCollapsed is true
}

func (n *SchemaNode) effectiveCandidateFields() map[string]*SchemaNode {
	if n == nil {
		return nil
	}
	if n.wildcardCollapsed {
		return n.rawFields
	}
	return n.Fields
}

func (n *SchemaNode) effectiveExplicitValues() *SchemaNode {
	if n == nil {
		return nil
	}
	if n.wildcardCollapsed {
		return n.explicitValues
	}
	return n.Values
}

func finalizeObjectCollapse(dst *SchemaNode) {
	budget := maxSchemaNodes * 4
	finalizeObjectCollapseBounded(dst, &budget)
}

func finalizeObjectCollapseBounded(dst *SchemaNode, budget *int) {
	if dst == nil {
		return
	}
	if len(dst.rawFields) > maxStaticFieldsPerObject {
		dst.wildcardCollapsed = true
		dst.Fields = nil
		dst.Values = foldFieldsMapIntoValuesBounded(dst.explicitValues, dst.rawFields, budget)
		if dst.Values != nil && dst.Values.budgetExceeded {
			dst.budgetExceeded = true
		}
		return
	}
	dst.wildcardCollapsed = false
	if len(dst.rawFields) > 0 {
		dst.Fields = dst.rawFields
	} else {
		dst.Fields = nil
	}
	dst.Values = dst.explicitValues
	// Clear shadow pointers when uncollapsed so Clone / CloneNormalized never
	// duplicate child subtrees (guaranteeing strict O(N) linear node visits).
	dst.rawFields = nil
	dst.explicitValues = nil
}

type rawSchemaNodeWire struct {
	Type     any                    `json:"type" yaml:"type"`
	Optional bool                   `json:"optional,omitempty" yaml:"optional,omitempty"`
	Fields   map[string]*SchemaNode `json:"fields,omitempty" yaml:"fields,omitempty"`
	Values   *SchemaNode            `json:"values,omitempty" yaml:"values,omitempty"`
	Items    *SchemaNode            `json:"items,omitempty" yaml:"items,omitempty"`
}

// MarshalJSON encodes SchemaNode deterministically without mutating n.
func (n *SchemaNode) MarshalJSON() ([]byte, error) {
	if n == nil {
		return []byte("null"), nil
	}
	w, err := n.toWire()
	if err != nil {
		return nil, err
	}
	return json.Marshal(w)
}

// MarshalYAML encodes SchemaNode deterministically without mutating n.
func (n *SchemaNode) MarshalYAML() (any, error) {
	if n == nil {
		return nil, nil
	}
	return n.toWire()
}

func (n *SchemaNode) toWire() (rawSchemaNodeWire, error) {
	if err := n.Validate(); err != nil {
		return rawSchemaNodeWire{}, err
	}
	types, err := canonicalizeSchemaTypes(n.Types)
	if err != nil {
		return rawSchemaNodeWire{}, err
	}
	var typeField any = types[0]
	if len(types) > 1 {
		typeField = types
	}
	return rawSchemaNodeWire{
		Type:     typeField,
		Optional: n.Optional,
		Fields:   n.Fields,
		Values:   n.Values,
		Items:    n.Items,
	}, nil
}

// sanitizeSchemaDecodeError strips raw YAML/JSON parser excerpts (such as
// yaml.v3 duplicate mapping key names or unexpected scalar values) while
// preserving safe structural classification and line numbers.
func sanitizeSchemaDecodeError(err error) error {
	if err == nil {
		return nil
	}
	raw := err.Error()
	lineSuffix := ""
	if m := decodeLineNumberRe.FindStringSubmatch(raw); len(m) == 2 {
		lineSuffix = fmt.Sprintf(" (line %s)", m[1])
	}
	var synErr *json.SyntaxError
	if errors.As(err, &synErr) && lineSuffix == "" {
		lineSuffix = fmt.Sprintf(" (offset %d)", synErr.Offset)
	}
	if strings.Contains(raw, "already defined") {
		return fmt.Errorf("duplicate mapping key in schema baseline%s", lineSuffix)
	}
	return fmt.Errorf("malformed JSON or YAML syntax in schema baseline%s", lineSuffix)
}

// UnmarshalJSON decodes SchemaNode from JSON, validating all type names and child invariants.
func (n *SchemaNode) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return sanitizeSchemaDecodeError(err)
	}
	if _, extraErr := dec.Token(); extraErr != io.EOF {
		return fmt.Errorf("unexpected trailing data in schema node")
	}
	parsed, err := parseSchemaNodeFromMap(raw, 0)
	if err != nil {
		return err
	}
	*n = *parsed
	return nil
}

// UnmarshalYAML decodes SchemaNode from YAML, validating all type names and child invariants.
func (n *SchemaNode) UnmarshalYAML(node *yaml.Node) error {
	var raw map[string]any
	if err := node.Decode(&raw); err != nil {
		return sanitizeSchemaDecodeError(err)
	}
	parsed, err := parseSchemaNodeFromMap(raw, 0)
	if err != nil {
		return err
	}
	*n = *parsed
	return nil
}

func hasNonSpaceControlRune(s string) bool {
	for _, r := range s {
		// Reject Unicode NEL (U+0085, C1 control character that Go's unicode.IsSpace
		// classifies as whitespace) alongside all non-whitespace C0/DEL/C1 controls
		// so Go validation matches docs/fox-case.schema.json across all code points.
		if r == '\u0085' || (unicode.IsControl(r) && !unicode.IsSpace(r)) {
			return true
		}
	}
	return false
}

// Validate checks that n and all nested children are structurally valid without mutating n.
func (n *SchemaNode) Validate() error {
	var count int
	return n.validateDepth(0, &count)
}

func (n *SchemaNode) validateDepth(depth int, nodeCount *int) error {
	if n == nil {
		return fmt.Errorf("schema node is nil")
	}
	if n.budgetExceeded {
		return fmt.Errorf("schema exceeds maximum node count %d", maxSchemaNodes)
	}
	if depth > maxSchemaDepth {
		return fmt.Errorf("schema nesting exceeds maximum depth %d", maxSchemaDepth)
	}
	*nodeCount++
	if *nodeCount > maxSchemaNodes {
		return fmt.Errorf("schema exceeds maximum node count %d", maxSchemaNodes)
	}
	types, err := canonicalizeSchemaTypes(n.Types)
	if err != nil {
		return err
	}
	if (len(n.Fields) > 0 || n.Values != nil) && !slices.Contains(types, "object") {
		return fmt.Errorf("schema node with \"fields\" or \"values\" must include type \"object\"")
	}
	if len(n.Fields) > maxStaticFieldsPerObject {
		return fmt.Errorf("schema object exceeds maximum static field count %d (use \"values\" for high-cardinality dictionaries)", maxStaticFieldsPerObject)
	}
	if n.Items != nil && !slices.Contains(types, "array") {
		return fmt.Errorf("schema node with \"items\" must include type \"array\"")
	}
	for k, child := range n.Fields {
		if strings.TrimSpace(k) == "" || hasNonSpaceControlRune(k) {
			return fmt.Errorf("schema field name must not be empty or contain control characters")
		}
		if child == nil {
			return fmt.Errorf("schema field definition is nil")
		}
		if err := child.validateDepth(depth+1, nodeCount); err != nil {
			return fmt.Errorf("nested schema field: %w", err)
		}
	}
	if n.Values != nil {
		if err := n.Values.validateDepth(depth+1, nodeCount); err != nil {
			return fmt.Errorf("values: %w", err)
		}
	}
	if n.wildcardCollapsed && len(n.rawFields) > 0 {
		for _, child := range n.rawFields {
			if child == nil {
				return fmt.Errorf("schema field definition is nil")
			}
			if err := child.validateDepth(depth+1, nodeCount); err != nil {
				return fmt.Errorf("nested schema field: %w", err)
			}
		}
	}
	if n.Items != nil {
		if err := n.Items.validateDepth(depth+1, nodeCount); err != nil {
			return fmt.Errorf("items: %w", err)
		}
	}
	return nil
}

// Clone returns a depth-bounded deep copy of SchemaNode without mutating n
// (safe even if a caller constructs a cyclic Go SchemaNode pointer graph).
func (n *SchemaNode) Clone() *SchemaNode {
	return n.cloneBounded(0)
}

func (n *SchemaNode) cloneBounded(depth int) *SchemaNode {
	if n == nil {
		return nil
	}
	cp := &SchemaNode{
		Types:             append([]string(nil), n.Types...),
		Optional:          n.Optional,
		wildcardCollapsed: n.wildcardCollapsed,
		budgetExceeded:    n.budgetExceeded,
	}
	if depth >= maxSchemaDepth {
		cp.wildcardCollapsed = false
		return cp
	}
	cp.Values = n.Values.cloneBounded(depth + 1)
	cp.Items = n.Items.cloneBounded(depth + 1)
	if n.wildcardCollapsed {
		cp.explicitValues = n.explicitValues.cloneBounded(depth + 1)
		if len(n.rawFields) > 0 {
			cp.rawFields = make(map[string]*SchemaNode, len(n.rawFields))
			for k, v := range n.rawFields {
				cp.rawFields[k] = v.cloneBounded(depth + 1)
			}
		}
	} else if n.Fields != nil {
		cp.Fields = make(map[string]*SchemaNode, len(n.Fields))
		for k, v := range n.Fields {
			cp.Fields[k] = v.cloneBounded(depth + 1)
		}
	}
	return cp
}

// CloneNormalized validates n and returns an independent deep copy with canonicalized sorted Types.
func (n *SchemaNode) CloneNormalized() (*SchemaNode, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return n.cloneNormalizedUnchecked(), nil
}

func (n *SchemaNode) cloneNormalizedUnchecked() *SchemaNode {
	if n == nil {
		return nil
	}
	types, _ := canonicalizeSchemaTypes(n.Types)
	cp := &SchemaNode{
		Types:             types,
		Optional:          n.Optional,
		Values:            n.Values.cloneNormalizedUnchecked(),
		Items:             n.Items.cloneNormalizedUnchecked(),
		wildcardCollapsed: n.wildcardCollapsed,
	}
	if n.wildcardCollapsed {
		cp.explicitValues = n.explicitValues.cloneNormalizedUnchecked()
		if len(n.rawFields) > 0 {
			cp.rawFields = make(map[string]*SchemaNode, len(n.rawFields))
			for k, v := range n.rawFields {
				cp.rawFields[k] = v.cloneNormalizedUnchecked()
			}
		}
	} else if len(n.Fields) > 0 {
		cp.Fields = make(map[string]*SchemaNode, len(n.Fields))
		for k, v := range n.Fields {
			cp.Fields[k] = v.cloneNormalizedUnchecked()
		}
	}
	return cp
}

// Validate checks that s has a valid root SchemaNode and supported schema version without mutating s.
func (s *ResponseSchema) Validate() error {
	if s == nil || s.Root == nil {
		return fmt.Errorf("response schema root is empty")
	}
	if s.Schema != "" && s.Schema != ResponseSchemaVersion {
		return fmt.Errorf("unsupported response schema version (expected %q)", ResponseSchemaVersion)
	}
	return s.Root.Validate()
}

// CloneNormalized validates s and returns an independent deep-copied *ResponseSchema.
func (s *ResponseSchema) CloneNormalized() (*ResponseSchema, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &ResponseSchema{
		Schema: ResponseSchemaVersion,
		Root:   s.Root.cloneNormalizedUnchecked(),
	}, nil
}

// MarshalCanonical serializes s as deterministic 2-space indented JSON with a
// trailing newline without mutating s, enforcing maxSchemaBaselineBytes (2 MiB)
// so every emitted baseline is guaranteed reloadable by ParseResponseSchemaBytes.
func (s *ResponseSchema) MarshalCanonical() ([]byte, error) {
	normalized, err := s.CloneNormalized()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normalized); err != nil {
		return nil, err
	}
	if buf.Len() > maxSchemaBaselineBytes {
		return nil, fmt.Errorf("encoded response schema size %d exceeds maximum %d bytes", buf.Len(), maxSchemaBaselineBytes)
	}
	return buf.Bytes(), nil
}

func parseWireTypeField(raw any) ([]string, error) {
	switch tv := raw.(type) {
	case nil:
		// In YAML 1.2, explicit `type: null` decodes as nil rather than "null".
		return []string{"null"}, nil
	case string:
		return canonicalizeSchemaTypes([]string{tv})
	case []string:
		return canonicalizeSchemaTypes(tv)
	case []any:
		list := make([]string, 0, len(tv))
		for _, item := range tv {
			if item == nil {
				list = append(list, "null")
				continue
			}
			str, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("schema type element must be a string, got %T", item)
			}
			list = append(list, str)
		}
		return canonicalizeSchemaTypes(list)
	default:
		return nil, fmt.Errorf("schema node requires string or string-array \"type\", got %T", raw)
	}
}

func canonicalizeSchemaTypes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("schema node \"type\" must not be empty")
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		norm := strictNormalizeSchemaTypeName(item)
		if norm == "" {
			return nil, fmt.Errorf("unknown schema type (allowed lowercase: object, array, string, number, boolean, null)")
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	slices.Sort(out)
	return out, nil
}

// ParseResponseSchemaBytes parses a single-document JSON or YAML baseline.
// Decoder errors are scrubbed so malformed or duplicate-key baselines never
// echo raw file tokens into assertion records or reports.
func ParseResponseSchemaBytes(raw []byte) (*ResponseSchema, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty schema baseline")
	}
	if len(trimmed) > maxSchemaBaselineBytes {
		return nil, fmt.Errorf("schema baseline exceeds maximum size %d bytes", maxSchemaBaselineBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, sanitizeSchemaDecodeError(err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, sanitizeSchemaDecodeError(err)
		}
		return nil, fmt.Errorf("schema baseline must contain a single document")
	}
	return ParseResponseSchemaValue(generic)
}

// ParseResponseSchemaValue converts an in-memory value (*ResponseSchema,
// *SchemaNode, or decoded JSON/YAML map) into a validated, normalized *ResponseSchema.
func ParseResponseSchemaValue(v any) (*ResponseSchema, error) {
	switch val := v.(type) {
	case *ResponseSchema:
		return val.CloneNormalized()
	case ResponseSchema:
		return val.CloneNormalized()
	case *SchemaNode:
		if val == nil {
			return nil, fmt.Errorf("schema node is nil")
		}
		return (&ResponseSchema{Schema: ResponseSchemaVersion, Root: val}).CloneNormalized()
	case SchemaNode:
		return (&ResponseSchema{Schema: ResponseSchemaVersion, Root: &val}).CloneNormalized()
	case map[string]any:
		if _, hasRoot := val["root"]; hasRoot {
			for k := range val {
				if k != "schema" && k != "root" {
					return nil, fmt.Errorf("unexpected top-level property in response schema")
				}
			}
			ver := ResponseSchemaVersion
			if rawVer, hasSchema := val["schema"]; hasSchema {
				verStr, isStr := rawVer.(string)
				if !isStr || verStr != ResponseSchemaVersion {
					return nil, fmt.Errorf("response schema \"schema\" field must be %q", ResponseSchemaVersion)
				}
				ver = verStr
			}
			rootMap, ok := val["root"].(map[string]any)
			if !ok || rootMap == nil {
				return nil, fmt.Errorf("response schema \"root\" must be an object")
			}
			root, err := parseSchemaNodeFromMap(rootMap, 0)
			if err != nil {
				return nil, err
			}
			return (&ResponseSchema{Schema: ver, Root: root}).CloneNormalized()
		}
		root, err := parseSchemaNodeFromMap(val, 0)
		if err != nil {
			return nil, err
		}
		return (&ResponseSchema{Schema: ResponseSchemaVersion, Root: root}).CloneNormalized()
	default:
		return nil, fmt.Errorf("expected response schema object, got %T", v)
	}
}

func parseSchemaNodeFromMap(m map[string]any, depth int) (*SchemaNode, error) {
	if m == nil {
		return nil, fmt.Errorf("schema node must be an object")
	}
	if depth > maxSchemaDepth {
		return nil, fmt.Errorf("schema nesting exceeds maximum depth %d", maxSchemaDepth)
	}
	for k := range m {
		switch k {
		case "type", "optional", "fields", "values", "items":
		default:
			return nil, fmt.Errorf("unknown schema node property")
		}
	}
	rawType, hasType := m["type"]
	if !hasType {
		return nil, fmt.Errorf("schema node missing required property \"type\"")
	}
	types, err := parseWireTypeField(rawType)
	if err != nil {
		return nil, err
	}
	node := &SchemaNode{Types: types}
	if rawOpt, hasOpt := m["optional"]; hasOpt {
		optBool, isBool := rawOpt.(bool)
		if !isBool {
			return nil, fmt.Errorf("schema \"optional\" must be a boolean, got %T", rawOpt)
		}
		node.Optional = optBool
	}
	if rawFields, hasFields := m["fields"]; hasFields {
		fieldsMap, isMap := rawFields.(map[string]any)
		if !isMap || fieldsMap == nil {
			return nil, fmt.Errorf("schema \"fields\" must be an object, got %T", rawFields)
		}
		if len(fieldsMap) > maxStaticFieldsPerObject {
			return nil, fmt.Errorf("schema object exceeds maximum static field count %d (use \"values\" for high-cardinality dictionaries)", maxStaticFieldsPerObject)
		}
		if len(fieldsMap) > 0 {
			node.Fields = make(map[string]*SchemaNode, len(fieldsMap))
			for k, rawChild := range fieldsMap {
				if strings.TrimSpace(k) == "" || hasNonSpaceControlRune(k) {
					return nil, fmt.Errorf("schema field name must not be empty or contain control characters")
				}
				childMap, ok := rawChild.(map[string]any)
				if !ok || childMap == nil {
					return nil, fmt.Errorf("schema field definition must be an object, got %T", rawChild)
				}
				child, cErr := parseSchemaNodeFromMap(childMap, depth+1)
				if cErr != nil {
					return nil, fmt.Errorf("nested schema field: %w", cErr)
				}
				node.Fields[k] = child
			}
		}
	}
	if rawValues, hasValues := m["values"]; hasValues {
		valuesMap, isMap := rawValues.(map[string]any)
		if !isMap || valuesMap == nil {
			return nil, fmt.Errorf("schema \"values\" must be an object, got %T", rawValues)
		}
		valuesNode, vErr := parseSchemaNodeFromMap(valuesMap, depth+1)
		if vErr != nil {
			return nil, fmt.Errorf("values: %w", vErr)
		}
		node.Values = valuesNode
	}
	if rawItems, hasItems := m["items"]; hasItems {
		itemsMap, isMap := rawItems.(map[string]any)
		if !isMap || itemsMap == nil {
			return nil, fmt.Errorf("schema \"items\" must be an object, got %T", rawItems)
		}
		itemsNode, iErr := parseSchemaNodeFromMap(itemsMap, depth+1)
		if iErr != nil {
			return nil, fmt.Errorf("items: %w", iErr)
		}
		node.Items = itemsNode
	}
	var count int
	if err := node.validateDepth(depth, &count); err != nil {
		return nil, err
	}
	return node, nil
}

// InferResponseSchema infers a value-free ResponseSchema from a decoded JSON value.
func InferResponseSchema(v any) *ResponseSchema {
	rs, err := InferResponseSchemaChecked(v, nil)
	if err != nil {
		return &ResponseSchema{Schema: ResponseSchemaVersion, Root: &SchemaNode{Types: []string{nonEmptyOr(valueTypeName(v), "string")}}}
	}
	return rs
}

// InferResponseSchemaChecked infers a value-free ResponseSchema using bounded
// linear-time incremental merging. It fails closed if nesting exceeds
// maxSchemaDepth (64) or node/operation budgets, and folds dynamic/PII/credential
// object keys into SchemaNode.Values.
func InferResponseSchemaChecked(v any, extraSecrets map[string]bool) (*ResponseSchema, error) {
	return InferResponseSchemaWithKeyGuard(v, extraSecrets, nil)
}

// InferResponseSchemaWithKeyGuard behaves like InferResponseSchemaChecked and
// additionally folds any object key matched by isSensitiveKey into SchemaNode.Values.
func InferResponseSchemaWithKeyGuard(v any, extraSecrets map[string]bool, isSensitiveKey func(string) bool) (*ResponseSchema, error) {
	sec := &schemaSecretSet{pred: isSensitiveKey}
	for s := range extraSecrets {
		sec.addLiteral(s)
	}
	var visits int
	harvestValueSensitiveScalars(v, false, 0, nil, sec, &visits)
	sec.compile()
	return inferResponseSchemaWithSecretSet(v, sec)
}

func inferResponseSchemaWithSecretSet(v any, sec *schemaSecretSet) (*ResponseSchema, error) {
	if sec != nil && sec.budgetExceeded {
		return nil, errors.New(sec.scanErr.errorMessage())
	}
	var visits int
	acc := &jsonInferAcc{}
	if err := acc.observeValue(v, 0, &visits, sec); err != nil {
		return nil, err
	}
	rawBudget := maxSchemaVisitOps
	root, err := acc.buildSchemaNode(0, &rawBudget)
	if err != nil {
		return nil, err
	}
	rs := &ResponseSchema{
		Schema: ResponseSchemaVersion,
		Root:   root,
	}
	var wireNodes int
	if err := root.validateWireDepth(0, &wireNodes); err != nil {
		return nil, err
	}
	return rs, nil
}

// jsonInferAcc aggregates live JSON values (objects with static or dynamic keys,
// high-cardinality >256-key objects, and arrays of heterogeneous objects) in
// strictly linear O(visited input tokens) time, computing field optionality once
// at materialization time from per-field observation counts while preserving
// rawFields on >256-field objects so multi-sample secret reclassification stays
// 100% permutation-invariant.
type jsonInferAcc struct {
	typeSet        map[string]bool
	optional       bool
	objSamples     int
	fieldSeen      map[string]int
	fields         map[string]*jsonInferAcc
	explicitValues *jsonInferAcc
	items          *jsonInferAcc
}

func (a *jsonInferAcc) addType(t string) {
	norm := normalizeTypeName(t)
	if norm == "" {
		return
	}
	if a.typeSet == nil {
		a.typeSet = make(map[string]bool, 2)
	}
	a.typeSet[norm] = true
}

func (a *jsonInferAcc) observeValue(v any, depth int, visits *int, secrets *schemaSecretSet) error {
	if depth > maxSchemaDepth {
		return fmt.Errorf("response JSON nesting exceeds maximum schema depth %d", maxSchemaDepth)
	}
	*visits++
	if *visits > maxSchemaVisitOps {
		return fmt.Errorf("response JSON exceeds maximum schema inference budget (%d operations)", maxSchemaVisitOps)
	}
	tName := valueTypeName(v)
	if tName == "" {
		tName = "string"
	}
	a.addType(tName)

	switch tName {
	case "object":
		a.objSamples++
		m, ok := v.(map[string]any)
		if !ok || len(m) == 0 {
			return nil
		}
		for k, childVal := range m {
			*visits++
			if *visits > maxSchemaVisitOps {
				return fmt.Errorf("response JSON exceeds maximum schema inference budget (%d operations)", maxSchemaVisitOps)
			}
			if isDynamicOrSensitiveSchemaKey(k, secrets) {
				if a.explicitValues == nil {
					a.explicitValues = &jsonInferAcc{}
				}
				if err := a.explicitValues.observeValue(childVal, depth+1, visits, secrets); err != nil {
					return err
				}
				continue
			}
			if a.fields == nil {
				a.fields = make(map[string]*jsonInferAcc)
				a.fieldSeen = make(map[string]int)
			}
			fa, exists := a.fields[k]
			if !exists {
				fa = &jsonInferAcc{}
				a.fields[k] = fa
			}
			a.fieldSeen[k]++
			if err := fa.observeValue(childVal, depth+1, visits, secrets); err != nil {
				return err
			}
		}
	case "array":
		arr, ok := v.([]any)
		if !ok || len(arr) == 0 {
			return nil
		}
		if a.items == nil {
			a.items = &jsonInferAcc{}
		}
		for _, elem := range arr {
			if err := a.items.observeValue(elem, depth+1, visits, secrets); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *jsonInferAcc) buildSchemaNode(depth int, rawBudget *int) (*SchemaNode, error) {
	if a == nil {
		return nil, nil
	}
	if depth > maxSchemaDepth {
		return nil, fmt.Errorf("response JSON nesting exceeds maximum schema depth %d", maxSchemaDepth)
	}
	*rawBudget--
	if *rawBudget < 0 {
		return nil, fmt.Errorf("response JSON exceeds maximum schema inference budget (%d operations)", maxSchemaVisitOps)
	}
	types := make([]string, 0, len(a.typeSet))
	for t := range a.typeSet {
		types = append(types, t)
	}
	if len(types) == 0 {
		types = []string{"string"}
	}
	slices.Sort(types)
	out := &SchemaNode{
		Types:    types,
		Optional: a.optional,
	}
	if a.explicitValues != nil {
		vn, err := a.explicitValues.buildSchemaNode(depth+1, rawBudget)
		if err != nil {
			return nil, err
		}
		if vn != nil {
			vn.Optional = false
		}
		out.explicitValues = vn
	}
	if len(a.fields) > 0 {
		out.rawFields = make(map[string]*SchemaNode, len(a.fields))
		for k, fa := range a.fields {
			cn, err := fa.buildSchemaNode(depth+1, rawBudget)
			if err != nil {
				return nil, err
			}
			if cn != nil && (fa.optional || a.fieldSeen[k] < a.objSamples) {
				cn.Optional = true
			}
			out.rawFields[k] = cn
		}
	}
	if len(out.rawFields) > 0 || out.explicitValues != nil {
		collapseBudget := maxSchemaVisitOps
		finalizeObjectCollapseBounded(out, &collapseBudget)
		if out.budgetExceeded {
			return nil, fmt.Errorf("response JSON exceeds maximum schema node count %d", maxSchemaNodes)
		}
	}
	if a.items != nil {
		in, err := a.items.buildSchemaNode(depth+1, rawBudget)
		if err != nil {
			return nil, err
		}
		out.Items = in
	}
	return out, nil
}

func (n *SchemaNode) validateWireDepth(depth int, wireNodes *int) error {
	if n == nil {
		return fmt.Errorf("schema node is nil")
	}
	if n.budgetExceeded {
		return fmt.Errorf("response JSON exceeds maximum schema node count %d", maxSchemaNodes)
	}
	if depth > maxSchemaDepth {
		return fmt.Errorf("response JSON nesting exceeds maximum schema depth %d", maxSchemaDepth)
	}
	*wireNodes++
	if *wireNodes > maxSchemaNodes {
		return fmt.Errorf("response JSON exceeds maximum schema node count %d", maxSchemaNodes)
	}
	for k, child := range n.Fields {
		if strings.TrimSpace(k) == "" || hasNonSpaceControlRune(k) {
			return fmt.Errorf("schema field name must not be empty or contain control characters")
		}
		if err := child.validateWireDepth(depth+1, wireNodes); err != nil {
			return err
		}
	}
	if n.Values != nil {
		if err := n.Values.validateWireDepth(depth+1, wireNodes); err != nil {
			return err
		}
	}
	if n.Items != nil {
		if err := n.Items.validateWireDepth(depth+1, wireNodes); err != nil {
			return err
		}
	}
	return nil
}

// InferSchemaNode infers a SchemaNode recursively from a decoded JSON value.
func InferSchemaNode(v any) *SchemaNode {
	rs := InferResponseSchema(v)
	return rs.Root
}

// cloneWireSummaryBounded clones ONLY the wire-visible projection of n (dropping
// any internal rawFields / explicitValues shadow trees on already-collapsed
// descendants) so folding nested high-cardinality dictionaries never copies
// inner candidate maps into outer Values summaries (preventing exponential blowup).
func (n *SchemaNode) cloneWireSummaryBounded(depth int, budget *int) *SchemaNode {
	if n == nil {
		return nil
	}
	*budget--
	if *budget < 0 || depth > maxSchemaDepth || n.budgetExceeded {
		return &SchemaNode{Types: typesFrom(n.Types), budgetExceeded: true}
	}
	cp := &SchemaNode{
		Types:    typesFrom(n.Types),
		Optional: n.Optional,
		Values:   n.Values.cloneWireSummaryBounded(depth+1, budget),
		Items:    n.Items.cloneWireSummaryBounded(depth+1, budget),
	}
	if (cp.Values != nil && cp.Values.budgetExceeded) || (cp.Items != nil && cp.Items.budgetExceeded) {
		cp.budgetExceeded = true
		return cp
	}
	if !n.wildcardCollapsed && len(n.Fields) > 0 {
		cp.Fields = make(map[string]*SchemaNode, len(n.Fields))
		for k, v := range n.Fields {
			cv := v.cloneWireSummaryBounded(depth+1, budget)
			if cv != nil && cv.budgetExceeded {
				cp.budgetExceeded = true
				return cp
			}
			cp.Fields[k] = cv
		}
	}
	return cp
}

// mergeWireSummaryNodesBounded merges two pure wire-summary nodes (where
// wildcardCollapsed is always false and rawFields is always nil); if their
// combined static field count exceeds maxStaticFieldsPerObject, the wire
// summary collapses directly into Values without retaining rawFields.
func mergeWireSummaryNodesBounded(a, b *SchemaNode, depth int, budget *int) *SchemaNode {
	if a == nil {
		return b.cloneWireSummaryBounded(depth, budget)
	}
	if b == nil {
		return a.cloneWireSummaryBounded(depth, budget)
	}
	*budget--
	if *budget < 0 || depth > maxSchemaDepth || a.budgetExceeded || b.budgetExceeded {
		return &SchemaNode{Types: typesFrom(append(append([]string(nil), a.Types...), b.Types...)), budgetExceeded: true}
	}
	typeSet := make(map[string]bool, len(a.Types)+len(b.Types))
	for _, t := range a.Types {
		if norm := normalizeTypeName(t); norm != "" {
			typeSet[norm] = true
		}
	}
	for _, t := range b.Types {
		if norm := normalizeTypeName(t); norm != "" {
			typeSet[norm] = true
		}
	}
	types := make([]string, 0, len(typeSet))
	for t := range typeSet {
		types = append(types, t)
	}
	slices.Sort(types)

	out := &SchemaNode{
		Types:    types,
		Optional: a.Optional || b.Optional,
	}
	switch {
	case a.Values != nil && b.Values != nil:
		out.Values = mergeWireSummaryNodesBounded(a.Values, b.Values, depth+1, budget)
		out.Values.Optional = false
	case a.Values != nil:
		out.Values = a.Values.cloneWireSummaryBounded(depth+1, budget)
		out.Values.Optional = false
	case b.Values != nil:
		out.Values = b.Values.cloneWireSummaryBounded(depth+1, budget)
		out.Values.Optional = false
	}
	if out.Values != nil && out.Values.budgetExceeded {
		out.budgetExceeded = true
		return out
	}

	aHasObj := slices.Contains(typesFrom(a.Types), "object")
	bHasObj := slices.Contains(typesFrom(b.Types), "object")
	aPureDict := aHasObj && len(a.Fields) == 0 && a.Values != nil
	bPureDict := bHasObj && len(b.Fields) == 0 && b.Values != nil
	if aPureDict || bPureDict {
		// Once either side of a wire summary is already a pure wildcard dictionary,
		// fold the other side's static fields directly into out.Values.
		for _, side := range []*SchemaNode{a, b} {
			if len(side.Fields) == 0 {
				continue
			}
			fKeys := make([]string, 0, len(side.Fields))
			for k := range side.Fields {
				fKeys = append(fKeys, k)
			}
			slices.Sort(fKeys)
			for _, k := range fKeys {
				cp := side.Fields[k].cloneWireSummaryBounded(depth+1, budget)
				if cp == nil {
					continue
				}
				cp.Optional = false
				if out.Values == nil {
					out.Values = cp
				} else {
					out.Values = mergeWireSummaryNodesBounded(out.Values, cp, depth+1, budget)
					out.Values.Optional = false
				}
				if out.Values.budgetExceeded {
					out.budgetExceeded = true
					return out
				}
			}
		}
	} else if aHasObj || bHasObj {
		keys := make(map[string]bool, len(a.Fields)+len(b.Fields))
		for k := range a.Fields {
			keys[k] = true
		}
		for k := range b.Fields {
			keys[k] = true
		}
		if len(keys) > maxStaticFieldsPerObject {
			sKeys := make([]string, 0, len(keys))
			for k := range keys {
				sKeys = append(sKeys, k)
			}
			slices.Sort(sKeys)
			for _, k := range sKeys {
				af, aOK := a.Fields[k]
				bf, bOK := b.Fields[k]
				var mergedField *SchemaNode
				switch {
				case aOK && bOK:
					mergedField = mergeWireSummaryNodesBounded(af, bf, depth+1, budget)
				case aOK:
					mergedField = af.cloneWireSummaryBounded(depth+1, budget)
				case bOK:
					mergedField = bf.cloneWireSummaryBounded(depth+1, budget)
				}
				if mergedField == nil {
					continue
				}
				mergedField.Optional = false
				if out.Values == nil {
					out.Values = mergedField
				} else {
					out.Values = mergeWireSummaryNodesBounded(out.Values, mergedField, depth+1, budget)
					out.Values.Optional = false
				}
				if out.Values.budgetExceeded {
					out.budgetExceeded = true
					return out
				}
			}
		} else if len(keys) > 0 {
			out.Fields = make(map[string]*SchemaNode, len(keys))
			for k := range keys {
				af, aOK := a.Fields[k]
				bf, bOK := b.Fields[k]
				switch {
				case aOK && bOK:
					out.Fields[k] = mergeWireSummaryNodesBounded(af, bf, depth+1, budget)
				case aOK:
					cp := af.cloneWireSummaryBounded(depth+1, budget)
					if cp != nil && aHasObj && bHasObj {
						cp.Optional = true
					}
					out.Fields[k] = cp
				case bOK:
					cp := bf.cloneWireSummaryBounded(depth+1, budget)
					if cp != nil && aHasObj && bHasObj {
						cp.Optional = true
					}
					out.Fields[k] = cp
				}
				if out.Fields[k] != nil && out.Fields[k].budgetExceeded {
					out.budgetExceeded = true
					return out
				}
			}
		}
	}

	switch {
	case a.Items != nil && b.Items != nil:
		out.Items = mergeWireSummaryNodesBounded(a.Items, b.Items, depth+1, budget)
	case a.Items != nil:
		out.Items = a.Items.cloneWireSummaryBounded(depth+1, budget)
	case b.Items != nil:
		out.Items = b.Items.cloneWireSummaryBounded(depth+1, budget)
	}
	if out.Items != nil && out.Items.budgetExceeded {
		out.budgetExceeded = true
	}
	return out
}

// wireSummaryAcc aggregates arbitrarily many wire-visible SchemaNode projections
// in place (O(total visited nodes) without cloning accumulated field maps on
// each element), tracking per-field observation counts so wide heterogeneous
// high-cardinality dictionaries (e.g. 500 keys x 200 rotating sub-fields) fold
// in linear time and never falsely trip node budgets.
type wireSummaryAcc struct {
	typeSet        map[string]bool
	optional       bool
	budgetExceeded bool
	objSamples     int
	collapsed      bool
	fieldSeen      map[string]int
	fields         map[string]*wireSummaryAcc
	values         *wireSummaryAcc
	items          *wireSummaryAcc
}

func (a *wireSummaryAcc) addType(t string) {
	norm := normalizeTypeName(t)
	if norm == "" {
		return
	}
	if a.typeSet == nil {
		a.typeSet = make(map[string]bool, 2)
	}
	a.typeSet[norm] = true
}

func (a *wireSummaryAcc) absorbSchemaNode(n *SchemaNode, depth int, workBudget *int) {
	if a == nil || n == nil || a.budgetExceeded {
		return
	}
	*workBudget--
	if *workBudget < 0 || depth > maxSchemaDepth || n.budgetExceeded {
		a.budgetExceeded = true
		return
	}
	hasObj := false
	for _, t := range n.Types {
		norm := normalizeTypeName(t)
		if norm != "" {
			a.addType(norm)
			if norm == "object" {
				hasObj = true
			}
		}
	}
	if n.Optional {
		a.optional = true
	}

	if hasObj {
		a.objSamples++
		// Wire-visible projection of n: if n is already wildcardCollapsed, its
		// wire fields are empty and its wire dictionary summary lives in n.Values.
		var wireFields map[string]*SchemaNode
		if !n.wildcardCollapsed {
			wireFields = n.Fields
		}
		wireValues := n.Values
		isPureDict := len(wireFields) == 0 && wireValues != nil

		if wireValues != nil {
			if a.values == nil {
				a.values = &wireSummaryAcc{}
			}
			a.values.absorbSchemaNode(wireValues, depth+1, workBudget)
			a.values.optional = false
			if a.values.budgetExceeded {
				a.budgetExceeded = true
				return
			}
		}
		if isPureDict && !a.collapsed {
			a.collapseFieldsIntoValues(depth+1, workBudget)
			if a.budgetExceeded {
				return
			}
		}
		if len(wireFields) > 0 {
			fKeys := make([]string, 0, len(wireFields))
			for k := range wireFields {
				fKeys = append(fKeys, k)
			}
			slices.Sort(fKeys)
			for _, k := range fKeys {
				child := wireFields[k]
				if child == nil {
					continue
				}
				if a.collapsed {
					if a.values == nil {
						a.values = &wireSummaryAcc{}
					}
					a.values.absorbSchemaNode(child, depth+1, workBudget)
					a.values.optional = false
					if a.values.budgetExceeded {
						a.budgetExceeded = true
						return
					}
					continue
				}
				if a.fields == nil {
					a.fields = make(map[string]*wireSummaryAcc)
					a.fieldSeen = make(map[string]int)
				}
				fa, exists := a.fields[k]
				if !exists {
					fa = &wireSummaryAcc{}
					a.fields[k] = fa
				}
				a.fieldSeen[k]++
				fa.absorbSchemaNode(child, depth+1, workBudget)
				if fa.budgetExceeded {
					a.budgetExceeded = true
					return
				}
				if len(a.fields) > maxStaticFieldsPerObject {
					a.collapseFieldsIntoValues(depth+1, workBudget)
					if a.budgetExceeded {
						return
					}
				}
			}
		}
	}

	if n.Items != nil {
		if a.items == nil {
			a.items = &wireSummaryAcc{}
		}
		a.items.absorbSchemaNode(n.Items, depth+1, workBudget)
		if a.items.budgetExceeded {
			a.budgetExceeded = true
			return
		}
	}
}

func (a *wireSummaryAcc) absorbOtherAcc(other *wireSummaryAcc, depth int, workBudget *int) {
	if a == nil || other == nil || a.budgetExceeded {
		return
	}
	*workBudget--
	if *workBudget < 0 || depth > maxSchemaDepth || other.budgetExceeded {
		a.budgetExceeded = true
		return
	}
	for t := range other.typeSet {
		a.addType(t)
	}
	if other.optional {
		a.optional = true
	}
	if other.typeSet["object"] {
		otherSamples := other.objSamples
		if otherSamples <= 0 {
			otherSamples = 1
		}
		a.objSamples += otherSamples
		if other.values != nil {
			if a.values == nil {
				a.values = &wireSummaryAcc{}
			}
			a.values.absorbOtherAcc(other.values, depth+1, workBudget)
			a.values.optional = false
			if a.values.budgetExceeded {
				a.budgetExceeded = true
				return
			}
		}
		if other.collapsed && !a.collapsed {
			a.collapseFieldsIntoValues(depth+1, workBudget)
			if a.budgetExceeded {
				return
			}
		}
		if len(other.fields) > 0 {
			fKeys := make([]string, 0, len(other.fields))
			for k := range other.fields {
				fKeys = append(fKeys, k)
			}
			slices.Sort(fKeys)
			for _, k := range fKeys {
				childAcc := other.fields[k]
				if childAcc == nil {
					continue
				}
				if a.collapsed {
					if a.values == nil {
						a.values = &wireSummaryAcc{}
					}
					a.values.absorbOtherAcc(childAcc, depth+1, workBudget)
					a.values.optional = false
					if a.values.budgetExceeded {
						a.budgetExceeded = true
						return
					}
					continue
				}
				if a.fields == nil {
					a.fields = make(map[string]*wireSummaryAcc)
					a.fieldSeen = make(map[string]int)
				}
				fa, exists := a.fields[k]
				if !exists {
					fa = &wireSummaryAcc{}
					a.fields[k] = fa
				}
				a.fieldSeen[k] += other.fieldSeen[k]
				fa.absorbOtherAcc(childAcc, depth+1, workBudget)
				if fa.budgetExceeded {
					a.budgetExceeded = true
					return
				}
				if len(a.fields) > maxStaticFieldsPerObject {
					a.collapseFieldsIntoValues(depth+1, workBudget)
					if a.budgetExceeded {
						return
					}
				}
			}
		}
	}
	if other.items != nil {
		if a.items == nil {
			a.items = &wireSummaryAcc{}
		}
		a.items.absorbOtherAcc(other.items, depth+1, workBudget)
		if a.items.budgetExceeded {
			a.budgetExceeded = true
		}
	}
}

func (a *wireSummaryAcc) collapseFieldsIntoValues(depth int, workBudget *int) {
	a.collapsed = true
	if len(a.fields) == 0 {
		a.fields = nil
		a.fieldSeen = nil
		return
	}
	if a.values == nil {
		a.values = &wireSummaryAcc{}
	}
	keys := make([]string, 0, len(a.fields))
	for k := range a.fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fa := a.fields[k]
		if fa == nil {
			continue
		}
		a.values.absorbOtherAcc(fa, depth, workBudget)
		a.values.optional = false
		if a.values.budgetExceeded {
			a.budgetExceeded = true
			break
		}
	}
	a.fields = nil
	a.fieldSeen = nil
}

func (a *wireSummaryAcc) buildSchemaNode(depth int, outNodes *int) *SchemaNode {
	if a == nil {
		return nil
	}
	if a.budgetExceeded || depth > maxSchemaDepth {
		return &SchemaNode{Types: []string{"string"}, budgetExceeded: true}
	}
	*outNodes++
	if *outNodes > maxSchemaNodes {
		return &SchemaNode{Types: []string{"string"}, budgetExceeded: true}
	}
	types := make([]string, 0, len(a.typeSet))
	for t := range a.typeSet {
		types = append(types, t)
	}
	if len(types) == 0 {
		types = []string{"string"}
	}
	slices.Sort(types)
	out := &SchemaNode{
		Types:    types,
		Optional: a.optional,
	}
	if a.values != nil {
		out.Values = a.values.buildSchemaNode(depth+1, outNodes)
		if out.Values != nil {
			out.Values.Optional = false
			if out.Values.budgetExceeded {
				out.budgetExceeded = true
				return out
			}
		}
	}
	if !a.collapsed && len(a.fields) > 0 {
		out.Fields = make(map[string]*SchemaNode, len(a.fields))
		for k, fa := range a.fields {
			cn := fa.buildSchemaNode(depth+1, outNodes)
			if cn != nil {
				if fa.optional || a.fieldSeen[k] < a.objSamples {
					cn.Optional = true
				}
				if cn.budgetExceeded {
					out.budgetExceeded = true
					return out
				}
			}
			out.Fields[k] = cn
		}
	}
	if a.items != nil {
		out.Items = a.items.buildSchemaNode(depth+1, outNodes)
		if out.Items != nil && out.Items.budgetExceeded {
			out.budgetExceeded = true
			return out
		}
	}
	return out
}

func foldFieldsMapIntoValuesBounded(existingValues *SchemaNode, fields map[string]*SchemaNode, budget *int) *SchemaNode {
	if existingValues == nil && len(fields) == 0 {
		return nil
	}
	// Separate linear input-traversal work budget (maxSchemaVisitOps = 262,144)
	// from output node-count validation (maxSchemaNodes = 16,384).
	workBudget := maxSchemaVisitOps
	if budget != nil && *budget < 0 {
		return &SchemaNode{Types: []string{"string"}, budgetExceeded: true}
	}
	acc := &wireSummaryAcc{}
	if existingValues != nil {
		acc.absorbSchemaNode(existingValues, 0, &workBudget)
		acc.optional = false
		if acc.budgetExceeded {
			return &SchemaNode{Types: []string{"string"}, budgetExceeded: true}
		}
	}
	if len(fields) > 0 {
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fn := fields[k]
			if fn == nil {
				continue
			}
			acc.absorbSchemaNode(fn, 0, &workBudget)
			acc.optional = false
			if acc.budgetExceeded {
				return &SchemaNode{Types: []string{"string"}, budgetExceeded: true}
			}
		}
	}
	var outNodes int
	res := acc.buildSchemaNode(0, &outNodes)
	if res != nil {
		res.Optional = false
		if budget != nil {
			*budget -= outNodes
			if *budget < 0 {
				res.budgetExceeded = true
			}
		}
	}
	return res
}

// MergeResponseSchemas merges two ResponseSchema baselines (commutative,
// associative, and idempotent), unioning types, wildcard dictionary values,
// and marking static fields absent from one object observation as Optional.
func MergeResponseSchemas(a, b *ResponseSchema) *ResponseSchema {
	if a == nil || a.Root == nil {
		if b == nil || b.Root == nil {
			return nil
		}
		return &ResponseSchema{Schema: ResponseSchemaVersion, Root: b.Root.cloneNormalizedUnchecked()}
	}
	if b == nil || b.Root == nil {
		return &ResponseSchema{Schema: ResponseSchemaVersion, Root: a.Root.cloneNormalizedUnchecked()}
	}
	return &ResponseSchema{
		Schema: ResponseSchemaVersion,
		Root:   MergeSchemaNodes(a.Root, b.Root),
	}
}

// MergeSchemaNodes returns the structural union of two SchemaNodes without mutating inputs.
func MergeSchemaNodes(a, b *SchemaNode) *SchemaNode {
	budget := maxSchemaNodes * 4
	return mergeSchemaNodesBounded(a, b, 0, &budget)
}

func mergeSchemaNodesBounded(a, b *SchemaNode, depth int, budget *int) *SchemaNode {
	if a == nil {
		return b.cloneNormalizedBounded(depth, budget)
	}
	if b == nil {
		return a.cloneNormalizedBounded(depth, budget)
	}
	*budget--
	if *budget < 0 || depth > maxSchemaDepth || a.budgetExceeded || b.budgetExceeded {
		return &SchemaNode{Types: typesFrom(append(append([]string(nil), a.Types...), b.Types...)), budgetExceeded: true}
	}
	typeSet := make(map[string]bool, len(a.Types)+len(b.Types))
	for _, t := range a.Types {
		if norm := normalizeTypeName(t); norm != "" {
			typeSet[norm] = true
		}
	}
	for _, t := range b.Types {
		if norm := normalizeTypeName(t); norm != "" {
			typeSet[norm] = true
		}
	}
	types := make([]string, 0, len(typeSet))
	for t := range typeSet {
		types = append(types, t)
	}
	slices.Sort(types)

	out := &SchemaNode{
		Types:    types,
		Optional: a.Optional || b.Optional,
	}

	aExp := a.effectiveExplicitValues()
	bExp := b.effectiveExplicitValues()
	switch {
	case aExp != nil && bExp != nil:
		out.explicitValues = mergeSchemaNodesBounded(aExp, bExp, depth+1, budget)
		out.explicitValues.Optional = false
	case aExp != nil:
		out.explicitValues = aExp.cloneNormalizedBounded(depth+1, budget)
		out.explicitValues.Optional = false
	case bExp != nil:
		out.explicitValues = bExp.cloneNormalizedBounded(depth+1, budget)
		out.explicitValues.Optional = false
	}
	if out.explicitValues != nil && out.explicitValues.budgetExceeded {
		out.budgetExceeded = true
		return out
	}

	aHasObj := slices.Contains(typesFrom(a.Types), "object")
	bHasObj := slices.Contains(typesFrom(b.Types), "object")
	if aHasObj || bHasObj {
		aCand := a.effectiveCandidateFields()
		bCand := b.effectiveCandidateFields()
		switch {
		case aHasObj && bHasObj:
			keys := make(map[string]bool, len(aCand)+len(bCand))
			for k := range aCand {
				keys[k] = true
			}
			for k := range bCand {
				keys[k] = true
			}
			if len(keys) > 0 {
				out.rawFields = make(map[string]*SchemaNode, len(keys))
				for k := range keys {
					af, aOK := aCand[k]
					bf, bOK := bCand[k]
					switch {
					case aOK && bOK:
						out.rawFields[k] = mergeSchemaNodesBounded(af, bf, depth+1, budget)
					case aOK:
						cp := af.cloneNormalizedBounded(depth+1, budget)
						cp.Optional = true
						out.rawFields[k] = cp
					case bOK:
						cp := bf.cloneNormalizedBounded(depth+1, budget)
						cp.Optional = true
						out.rawFields[k] = cp
					}
					if out.rawFields[k] != nil && out.rawFields[k].budgetExceeded {
						out.budgetExceeded = true
						return out
					}
				}
			}
		case aHasObj && len(aCand) > 0:
			out.rawFields = make(map[string]*SchemaNode, len(aCand))
			for k, v := range aCand {
				cv := v.cloneNormalizedBounded(depth+1, budget)
				if cv != nil && cv.budgetExceeded {
					out.budgetExceeded = true
					return out
				}
				out.rawFields[k] = cv
			}
		case bHasObj && len(bCand) > 0:
			out.rawFields = make(map[string]*SchemaNode, len(bCand))
			for k, v := range bCand {
				cv := v.cloneNormalizedBounded(depth+1, budget)
				if cv != nil && cv.budgetExceeded {
					out.budgetExceeded = true
					return out
				}
				out.rawFields[k] = cv
			}
		}
		finalizeObjectCollapseBounded(out, budget)
		if out.budgetExceeded {
			return out
		}
	}

	switch {
	case a.Items != nil && b.Items != nil:
		out.Items = mergeSchemaNodesBounded(a.Items, b.Items, depth+1, budget)
	case a.Items != nil:
		out.Items = a.Items.cloneNormalizedBounded(depth+1, budget)
	case b.Items != nil:
		out.Items = b.Items.cloneNormalizedBounded(depth+1, budget)
	}
	if out.Items != nil && out.Items.budgetExceeded {
		out.budgetExceeded = true
	}
	return out
}

func (n *SchemaNode) cloneNormalizedBounded(depth int, budget *int) *SchemaNode {
	if n == nil {
		return nil
	}
	*budget--
	if *budget < 0 || depth > maxSchemaDepth || n.budgetExceeded {
		return &SchemaNode{Types: typesFrom(n.Types), budgetExceeded: true}
	}
	types, _ := canonicalizeSchemaTypes(n.Types)
	if len(types) == 0 {
		types = typesFrom(n.Types)
	}
	cp := &SchemaNode{
		Types:             types,
		Optional:          n.Optional,
		Values:            n.Values.cloneNormalizedBounded(depth+1, budget),
		Items:             n.Items.cloneNormalizedBounded(depth+1, budget),
		wildcardCollapsed: n.wildcardCollapsed,
	}
	if (cp.Values != nil && cp.Values.budgetExceeded) || (cp.Items != nil && cp.Items.budgetExceeded) {
		cp.budgetExceeded = true
		return cp
	}
	if n.wildcardCollapsed {
		cp.explicitValues = n.explicitValues.cloneNormalizedBounded(depth+1, budget)
		if cp.explicitValues != nil && cp.explicitValues.budgetExceeded {
			cp.budgetExceeded = true
			return cp
		}
		if len(n.rawFields) > 0 {
			cp.rawFields = make(map[string]*SchemaNode, len(n.rawFields))
			for k, v := range n.rawFields {
				cv := v.cloneNormalizedBounded(depth+1, budget)
				if cv != nil && cv.budgetExceeded {
					cp.budgetExceeded = true
					return cp
				}
				cp.rawFields[k] = cv
			}
		}
	} else if len(n.Fields) > 0 {
		cp.Fields = make(map[string]*SchemaNode, len(n.Fields))
		for k, v := range n.Fields {
			cv := v.cloneNormalizedBounded(depth+1, budget)
			if cv != nil && cv.budgetExceeded {
				cp.budgetExceeded = true
				return cp
			}
			cp.Fields[k] = cv
		}
	}
	return cp
}

func typesFrom(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if norm := normalizeTypeName(item); norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return raw
	}
	slices.Sort(out)
	return out
}

// CompareSchemaDrift compares actual against baseline at rootPath (e.g. "$" or "$.data").
// Breaking drifts (missing required fields, type mismatches, container changes,
// excessive nesting, budget exhaustion, or added fields when strict is true) are
// returned in breaking. Non-breaking added fields (when strict is false) are returned in warnings.
func CompareSchemaDrift(rootPath string, baseline *SchemaNode, actual any, strict bool) (breaking []string, warnings []string) {
	sec := &schemaSecretSet{}
	var visits int
	harvestValueSensitiveScalars(actual, false, 0, nil, sec, &visits)
	sec.compile()
	return compareSchemaDriftWithSecrets(rootPath, baseline, actual, strict, sec)
}

func compareSchemaDriftWithSecrets(rootPath string, baseline *SchemaNode, actual any, strict bool, secrets *schemaSecretSet) (breaking []string, warnings []string) {
	if strings.TrimSpace(rootPath) == "" || rootPath == "body" {
		rootPath = "$"
	}
	if baseline == nil {
		return []string{fmt.Sprintf("%s: baseline schema is empty", rootPath)}, nil
	}
	if secrets != nil {
		if secrets.budgetExceeded {
			return []string{fmt.Sprintf("%s: request or response exceeds maximum sensitive-value scan budget (%d operations)", rootPath, maxSchemaVisitOps)}, nil
		}
		secrets.compile()
	}
	var (
		totalBreaking int
		overflowWarns int
		seenWarn      = make(map[string]bool)
		visits        int
		budgetHit     bool
	)
	recordBreaking := func(msg string) {
		totalBreaking++
		if len(breaking) < maxReportedBreakage {
			breaking = append(breaking, msg)
		}
	}
	stepCompareVisit := func(pathLabel string) bool {
		if budgetHit {
			return false
		}
		visits++
		if visits > maxSchemaVisitOps {
			budgetHit = true
			recordBreaking(fmt.Sprintf("%s: response exceeds maximum schema comparison budget (%d operations)", pathLabel, maxSchemaVisitOps))
			return false
		}
		return true
	}
	recordWarning := func(dedupKey, msg string) {
		if seenWarn[dedupKey] {
			return
		}
		if len(seenWarn) >= maxSeenWarnKeys {
			overflowWarns++
			return
		}
		seenWarn[dedupKey] = true
		if len(warnings) < maxSchemaWarnings {
			warnings = append(warnings, msg)
		} else {
			overflowWarns++
		}
	}

	var walk func(concretePath, wildcardPath string, base *SchemaNode, val any, depth int)
	walk = func(concretePath, wildcardPath string, base *SchemaNode, val any, depth int) {
		if !stepCompareVisit(concretePath) {
			return
		}
		if depth > maxSchemaDepth {
			recordBreaking(fmt.Sprintf("%s: response nesting exceeds maximum schema depth %d", concretePath, maxSchemaDepth))
			return
		}
		baseTypes := typesFrom(base.Types)
		gotType := valueTypeName(val)
		if gotType == "" {
			gotType = fmt.Sprintf("%T", val)
		}
		if !slices.Contains(baseTypes, gotType) {
			recordBreaking(fmt.Sprintf("%s: type drift, expected %s, got %s", concretePath, formatAllowedTypes(baseTypes), gotType))
			return
		}
		switch gotType {
		case "object":
			actualMap, ok := val.(map[string]any)
			if !ok {
				return
			}
			baseKeys := make([]string, 0, len(base.Fields))
			for k := range base.Fields {
				baseKeys = append(baseKeys, k)
			}
			slices.Sort(baseKeys)
			for _, k := range baseKeys {
				if !stepCompareVisit(concretePath) {
					return
				}
				fieldSchema := base.Fields[k]
				cPath := safeJoinSchemaPath(concretePath, k, secrets, true)
				wPath := safeJoinSchemaPath(wildcardPath, k, secrets, true)
				childVal, exists := actualMap[k]
				if !exists {
					if !fieldSchema.Optional {
						recordBreaking(fmt.Sprintf("%s: missing required field (expected %s)", cPath, formatAllowedTypes(typesFrom(fieldSchema.Types))))
					}
					continue
				}
				walk(cPath, wPath, fieldSchema, childVal, depth+1)
				if budgetHit {
					return
				}
			}

			extraKeys := make([]string, 0, len(actualMap))
			for k := range actualMap {
				if _, known := base.Fields[k]; !known {
					extraKeys = append(extraKeys, k)
				}
			}
			slices.Sort(extraKeys)
			pureWildcardDict := len(base.Fields) == 0 && base.Values != nil
			for _, k := range extraKeys {
				if !stepCompareVisit(concretePath) {
					return
				}
				isSecretKey := secrets.shouldMaskKey(k)
				isDynamicKey := isSecretKey || isDynamicOrSensitiveSchemaKey(k, secrets)
				cPath := safeJoinSchemaPath(concretePath, k, secrets, false)
				var dedupPath string
				if isDynamicKey || pureWildcardDict {
					dedupPath = wildcardPath + ".[<redacted-key>]"
				} else {
					// Non-sensitive static fields keep distinct internal deduplication
					// keys across sibling field names (e.g. "feature-one" vs "feature-two")
					// while still normalizing array indices via wildcardPath and keeping
					// external cPath safely masked.
					dedupPath = wildcardPath + "\x00static:" + k
				}
				// Route to base.Values for pure wildcard dictionaries (`fields` empty)
				// or, on mixed objects (`fields` + `values`), only when `k` matches
				// dynamic/sensitive key rules so newly added static fields are still caught!
				if base.Values != nil && (pureWildcardDict || isDynamicKey) {
					if pureWildcardDict {
						cPath = concretePath + ".[<dict-key>]"
					}
					walk(cPath, wildcardPath+".*", base.Values, actualMap[k], depth+1)
					if budgetHit {
						return
					}
					continue
				}
				newType := valueTypeName(actualMap[k])
				if strict {
					recordBreaking(fmt.Sprintf("%s: unexpected new field not in baseline (type %s)", cPath, newType))
				} else {
					dedupKey := dedupPath + "\x00" + newType
					recordWarning(dedupKey, fmt.Sprintf("[schema-drift] %s: new field not in baseline (type %s)", cPath, newType))
				}
			}
		case "array":
			actualArr, ok := val.([]any)
			if !ok || base.Items == nil {
				return
			}
			for idx, elem := range actualArr {
				walk(fmt.Sprintf("%s[%d]", concretePath, idx), wildcardPath+"[*]", base.Items, elem, depth+1)
				if budgetHit {
					return
				}
			}
		}
	}
	walk(rootPath, rootPath, baseline, actual, 0)
	if totalBreaking > len(breaking) {
		breaking = append(breaking, fmt.Sprintf("... (+%d more breaking schema drift(s))", totalBreaking-len(breaking)))
	}
	if overflowWarns > 0 {
		warnings = append(warnings, fmt.Sprintf("[schema-drift] %s: ... (+%d more new-field warning(s))", rootPath, overflowWarns))
	}
	return breaking, warnings
}

func formatAllowedTypes(types []string) string {
	if len(types) == 1 {
		return types[0]
	}
	return strings.Join(types, "|")
}

func safeJoinSchemaPath(prefix, key string, secrets *schemaSecretSet, trustedStatic bool) string {
	if secrets.shouldMaskKey(key) || isDynamicOrSensitiveSchemaKey(key, secrets) {
		return prefix + ".[<redacted-key>]"
	}
	if simpleFieldIdentRe.MatchString(key) {
		return prefix + "." + key
	}
	if !trustedStatic {
		return prefix + ".[<redacted-key>]"
	}
	escaped := strings.ReplaceAll(key, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `\'`)
	return fmt.Sprintf("%s['%s']", prefix, escaped)
}

type schemaDriftSpec struct {
	filePath string
	inline   *ResponseSchema
	strict   bool
	initErr  error
}

func (s schemaDriftSpec) label() string {
	base := "inline schema"
	if s.filePath != "" {
		base = s.filePath
	}
	if s.strict {
		return base + " (strict)"
	}
	return base
}

type stagedSchemaUpdate struct {
	assertIdx   int
	writeRoot   string
	relPath     string
	absPath     string
	displayPath string
	observed    *ResponseSchema
	secrets     *schemaSecretSet
}

type schemaUpdateTracker struct {
	mu             sync.Mutex
	sessionActive  bool
	sessionID      uint64
	startTick      uint64
	updated        map[string]*ResponseSchema
	updatedSecrets map[string]*schemaSecretSet
	committedFiles map[string]os.FileInfo
}

func newSchemaUpdateTracker() *schemaUpdateTracker {
	return &schemaUpdateTracker{
		updated:        make(map[string]*ResponseSchema),
		updatedSecrets: make(map[string]*schemaSecretSet),
		committedFiles: make(map[string]os.FileInfo),
	}
}

func (t *schemaUpdateTracker) ensureSession() (uint64, uint64) {
	if t == nil {
		return 0, 0
	}
	t.mu.Lock()
	if !t.sessionActive {
		t.sessionActive = true
		schemaLocksMu.Lock()
		schemaSessionClock++
		t.sessionID = schemaSessionClock
		schemaSessionClock++
		t.startTick = schemaSessionClock
		schemaOpenSessions[t.sessionID] = t.startTick
		schemaLocksMu.Unlock()
	}
	id, st := t.sessionID, t.startTick
	t.mu.Unlock()
	return id, st
}

func (t *schemaUpdateTracker) closeSession() {
	if t == nil {
		return
	}
	t.mu.Lock()
	wasActive := t.sessionActive
	sessID := t.sessionID
	t.sessionActive = false
	t.mu.Unlock()
	if !wasActive {
		return
	}
	schemaLocksMu.Lock()
	delete(schemaOpenSessions, sessID)
	schemaSessionClock++
	closeTick := schemaSessionClock
	minOpenStart := minOpenSchemaSessionStartLocked()
	for k, entry := range schemaFileLocks {
		for _, rec := range entry.records {
			if rec.sessionID == sessID && rec.closeTick == 0 {
				rec.closeTick = closeTick
			}
		}
		pruneClosedSchemaRecordsLocked(entry, minOpenStart)
		if entry.refs <= 0 && len(entry.records) == 0 {
			delete(schemaFileLocks, k)
		}
	}
	schemaLocksMu.Unlock()
}

func verifyExistingBaselineFile(raw []byte) error {
	_, err := ParseResponseSchemaBytes(raw)
	return err
}

func canonicalBaselineLockKey(writeRoot, relPath, absPath string) string {
	target := absPath
	if target == "" && writeRoot != "" {
		target = filepath.Join(writeRoot, filepath.Clean(relPath))
	}
	return canonicalOutputRolePath(target)
}

type schemaTargetPlan struct {
	canonicalKey  string
	writeRoot     string
	relPath       string
	displayPath   string
	assertIdxs    []int
	observed      *ResponseSchema
	secrets       *schemaSecretSet
	merged        *ResponseSchema
	mergedSecrets *schemaSecretSet
	ownObserved   *ResponseSchema
	ownSecrets    *schemaSecretSet
	lockEntry     *schemaFileLockEntry
	pw            *rootfile.PreparedWrite
	committedInfo os.FileInfo
}

type schemaStepCommitTx struct {
	tracker   *schemaUpdateTracker
	sessID    uint64
	startTick uint64
	rep       *StepReport
	targets   []*schemaTargetPlan
	done      bool
}

func (tx *schemaStepCommitTx) releaseLocks() {
	for i := len(tx.targets) - 1; i >= 0; i-- {
		tp := tx.targets[i]
		if tp.pw != nil {
			tp.pw.Finish()
			tp.pw = nil
		}
		if tp.lockEntry != nil {
			releaseSchemaFileLock(tp.canonicalKey, tp.lockEntry)
			tp.lockEntry = nil
		}
	}
}

// Abort discards all uncommitted temporary files without ever having touched or
// renamed any target baseline file on disk.
func (tx *schemaStepCommitTx) Abort() {
	if tx == nil || tx.done {
		return
	}
	tx.done = true
	tx.releaseLocks()
}

// CommitAndFinalize executes the atomic Rename publication phase AFTER all step
// assertions, teardowns, and FileSinks have succeeded, rolling back any earlier
// target renames (and surfacing any rollback errors via errors.Join) on failure.
func (tx *schemaStepCommitTx) CommitAndFinalize(ctx context.Context, stepName string, staged []*stagedSchemaUpdate, r *Runner, red *Redactor) error {
	if tx == nil || tx.done {
		return nil
	}
	tx.done = true
	defer tx.releaseLocks()

	if ctxErr := classifyContextErr(ctx); ctxErr != nil {
		markStagedSchemaUpdatesSkippedWithReason(tx.rep, staged, "skipped update (cancelled)")
		return ctxErr
	}

	for i, tp := range tx.targets {
		tp.committedInfo = tp.pw.CommittedFileInfo()
		if cErr := tp.pw.Commit(); cErr != nil {
			for j := i; j < len(tx.targets); j++ {
				if tx.targets[j].pw != nil {
					tx.targets[j].pw.Finish()
					tx.targets[j].pw = nil
				}
			}
			var rbErrs []error
			for j := i - 1; j >= 0; j-- {
				if tx.targets[j].pw != nil {
					if rErr := tx.targets[j].pw.Rollback(); rErr != nil {
						rbErrs = append(rbErrs, fmt.Errorf("rollback %q: %w", tx.targets[j].displayPath, rErr))
					}
					tx.targets[j].pw = nil
				}
			}
			combined := cErr
			if len(rbErrs) > 0 {
				combined = errors.Join(append([]error{cErr}, rbErrs...)...)
			}
			safeMsg := sanitizeSchemaErrorForDisplay(combined, tp.mergedSecrets, tp.relPath, tp.writeRoot)
			wErr := newFoxErrf(ErrConfig, "", "schema baseline %q: %s", tp.displayPath, safeMsg)
			failPlanAssertion(tx.rep, tx.targets, tp, wErr)
			return newFoxErrf(ErrAssertion, stepName, "step %q write schema baseline %q: %w", stepName, tp.displayPath, wErr)
		}
	}

	schemaLocksMu.Lock()
	_, sessStillOpen := schemaOpenSessions[tx.sessID]
	var fallbackCloseTick uint64
	if !sessStillOpen {
		schemaSessionClock++
		fallbackCloseTick = schemaSessionClock
	}
	minOpenStart := minOpenSchemaSessionStartLocked()
	for _, tp := range tx.targets {
		var rec *schemaSessionRecord
		for _, existing := range tp.lockEntry.records {
			if existing.sessionID == tx.sessID {
				rec = existing
				break
			}
		}
		if rec == nil {
			rec = &schemaSessionRecord{
				sessionID: tx.sessID,
				startTick: tx.startTick,
			}
			tp.lockEntry.records = append(tp.lockEntry.records, rec)
		}
		rec.observed = tp.ownObserved
		rec.secrets = tp.ownSecrets
		if tp.committedInfo != nil {
			tp.lockEntry.lastCommittedInfo = tp.committedInfo
		}
		if !sessStillOpen && rec.closeTick == 0 {
			rec.closeTick = fallbackCloseTick
		}
		pruneClosedSchemaRecordsLocked(tp.lockEntry, minOpenStart)
	}
	schemaLocksMu.Unlock()

	tx.tracker.mu.Lock()
	for _, tp := range tx.targets {
		tx.tracker.updated[tp.canonicalKey] = tp.merged
		tx.tracker.updatedSecrets[tp.canonicalKey] = tp.mergedSecrets
		if tp.committedInfo != nil {
			tx.tracker.committedFiles[tp.canonicalKey] = tp.committedInfo
		}
	}
	tx.tracker.mu.Unlock()

	for _, tp := range tx.targets {
		for _, idx := range tp.assertIdxs {
			if idx >= 0 && idx < len(tx.rep.Assertions) {
				tx.rep.Assertions[idx].Actual = "updated baseline"
			}
		}
		r.logRedactedf(red, "    [SCHEMA] updated baseline %s\n", tp.displayPath)
	}
	return nil
}

// expandStaticSchemaBaselinePath allows only static paths and the trusted {env}
// environment placeholder, rejecting runtime variable expressions ($var / ${...})
// so response-extracted business data can never steer baseline file reads or writes.
func expandStaticSchemaBaselinePath(rawPath string, scope *varScope, forWrite bool) (string, error) {
	if hasNonSpaceControlRune(rawPath) {
		return "", newFoxErrf(ErrConfig, "", "schema_drift baseline file path must not contain control characters")
	}
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", newFoxErrf(ErrConfig, "", "schema_drift baseline file path must not be empty")
	}
	if strings.Contains(trimmed, "$") {
		return "", newFoxErrf(ErrConfig, "", "schema_drift baseline file path %q must not contain runtime variable expressions ($); only static paths and {env} are allowed", rawPath)
	}
	resolved := trimmed
	if strings.Contains(resolved, "{env}") {
		envName := ""
		if scope != nil {
			envName = strings.TrimSpace(scope.envName)
		}
		if envName == "" || !envIDPattern.MatchString(strings.ToLower(envName)) {
			return "", newFoxErrf(ErrConfig, "", "schema_drift baseline path %q uses {env} without a valid active environment", rawPath)
		}
		resolved = strings.ReplaceAll(resolved, "{env}", strings.ToLower(envName))
	}
	lowerBase := strings.ToLower(filepath.Base(resolved))
	if forWrite {
		if !strings.HasSuffix(lowerBase, ".schema.json") && !strings.HasSuffix(lowerBase, ".schema.yaml") && !strings.HasSuffix(lowerBase, ".schema.yml") {
			return "", newFoxErrf(ErrConfig, "", "schema_drift write target %q must use .schema.json, .schema.yaml, or .schema.yml extension", rawPath)
		}
		if lowerBase == ".schema.json" || lowerBase == ".schema.yaml" || lowerBase == ".schema.yml" {
			return "", newFoxErrf(ErrConfig, "", "schema_drift write target %q must include a filename before extension", rawPath)
		}
	} else {
		if !strings.HasSuffix(lowerBase, ".json") && !strings.HasSuffix(lowerBase, ".yaml") && !strings.HasSuffix(lowerBase, ".yml") {
			return "", newFoxErrf(ErrConfig, "", "schema_drift baseline file %q must use .json, .yaml, or .yml extension", rawPath)
		}
		if lowerBase == ".json" || lowerBase == ".yaml" || lowerBase == ".yml" {
			return "", newFoxErrf(ErrConfig, "", "schema_drift baseline file %q must include a filename before extension", rawPath)
		}
	}
	return resolved, nil
}

// resolveSchemaBaselineTarget resolves rawPath to (trustedRoot, relPath, absPath)
// enforcing the same workspace containment rules for both reading and writing.
func resolveSchemaBaselineTarget(rawPath string, scope *varScope, forWrite bool) (trustedRoot, relPath, absPath string, err error) {
	resolved, err := expandStaticSchemaBaselinePath(rawPath, scope, forWrite)
	if err != nil {
		return "", "", "", err
	}
	startDir := "."
	var allowedRoot string
	if scope != nil {
		startDir = scope.effectiveBaseDir()
		allowedRoot = scope.allowedRoot
	}
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return "", "", "", newFoxErrf(ErrConfig, "", "resolve baseline directory failed")
	}

	trustedRoot = allowedRoot
	if strings.TrimSpace(trustedRoot) == "" {
		trustedRoot = findModuleRootBounded(absStart, "")
	}
	if strings.TrimSpace(trustedRoot) == "" {
		trustedRoot = absStart
	}
	trustedRoot, err = filepath.Abs(trustedRoot)
	if err != nil {
		return "", "", "", newFoxErrf(ErrConfig, "", "resolve workspace root failed")
	}

	checkWithinRoot := func(candidate string) (string, string, string, error) {
		rootDir, rel, relErr := workspaceRel(trustedRoot, candidate)
		if relErr != nil || rel == "." || rel == "" {
			return "", "", "", newFoxErrf(ErrConfig, "", "schema_drift baseline path %q must stay inside workspace", rawPath)
		}
		if allowedRoot != "" {
			if bErr := enforceWorkspaceBoundary(allowedRoot, candidate); bErr != nil {
				return "", "", "", newFoxErrf(ErrConfig, "", "schema_drift baseline path %q blocked by workspace boundary", rawPath)
			}
		}
		return rootDir, rel, filepath.Join(rootDir, rel), nil
	}

	if filepath.IsAbs(resolved) {
		return checkWithinRoot(filepath.Clean(resolved))
	}

	cleaned := filepath.Clean(resolved)
	direct := filepath.Join(absStart, cleaned)
	wRoot, directRel, directAbs, dErr := checkWithinRoot(direct)
	if dErr != nil {
		return "", "", "", dErr
	}
	if forWrite {
		// Deterministic write target resolution: always anchor relative baseline
		// updates at the case's effective base directory so concurrent parent/child
		// WorkDirs never depend on worker completion order.
		return wRoot, directRel, directAbs, nil
	}
	if fileExistsBounded(directAbs, trustedRoot) {
		return wRoot, directRel, directAbs, nil
	}
	for _, anc := range findAncestorRootsBounded(absStart, trustedRoot, "schemas", "data", "config") {
		cand := filepath.Join(anc, cleaned)
		cRoot, cRel, cAbs, cErr := checkWithinRoot(cand)
		if cErr == nil && fileExistsBounded(cAbs, trustedRoot) {
			return cRoot, cRel, cAbs, nil
		}
	}
	return wRoot, directRel, directAbs, nil
}

func isSensitiveOrIdentityFieldName(key string, red *Redactor) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	if identityFieldWords[k] || sensitiveExactWords[k] || isBuiltInSensitiveKey(key) {
		return true
	}
	if red != nil && red.IsSensitiveKey(key) {
		return true
	}
	return false
}

// harvestValueSensitiveScalars recursively collects sensitive/identity scalar
// values across full arrays and arbitrarily nested maps (propagating parent
// sensitivity to nested fields such as credentials.value and accounts.password),
// independent of RedactMode or Redactor.TrackSecret length thresholds.
// If maxSchemaVisitOps is exceeded, dst.budgetExceeded is set so inference
// fails closed and drift comparison masks all non-baseline dynamic keys.
func harvestValueSensitiveScalars(v any, inheritedSens bool, depth int, red *Redactor, dst *schemaSecretSet, visits *int) {
	if dst == nil || dst.budgetExceeded || v == nil {
		return
	}
	*visits++
	if *visits > maxSchemaVisitOps {
		dst.budgetExceeded = true
		return
	}
	if depth > maxSchemaDepth+4 {
		dst.budgetExceeded = true
		return
	}
	switch val := v.(type) {
	case string:
		if inheritedSens && strings.TrimSpace(val) != "" {
			dst.addLiteral(val)
		}
	case json.Number:
		if inheritedSens {
			dst.addLiteral(val.String())
		}
	case int, int64, int32, uint, uint64, uint32, float64, float32:
		if inheritedSens {
			dst.addLiteral(formatScalar(val))
		}
	case map[string]any:
		for k, child := range val {
			childSens := inheritedSens || isSensitiveOrIdentityFieldName(k, red)
			harvestValueSensitiveScalars(child, childSens, depth+1, red, dst, visits)
			if dst.budgetExceeded {
				return
			}
		}
	case map[string]string:
		for k, child := range val {
			*visits++
			if *visits > maxSchemaVisitOps {
				dst.budgetExceeded = true
				return
			}
			if (inheritedSens || isSensitiveOrIdentityFieldName(k, red)) && strings.TrimSpace(child) != "" {
				dst.addLiteral(child)
			}
		}
	case []any:
		for _, elem := range val {
			harvestValueSensitiveScalars(elem, inheritedSens, depth+1, red, dst, visits)
			if dst.budgetExceeded {
				return
			}
		}
	case []string:
		for _, elem := range val {
			*visits++
			if *visits > maxSchemaVisitOps {
				dst.budgetExceeded = true
				return
			}
			if inheritedSens && strings.TrimSpace(elem) != "" {
				dst.addLiteral(elem)
			}
		}
	case []map[string]any:
		for _, elem := range val {
			harvestValueSensitiveScalars(elem, inheritedSens, depth+1, red, dst, visits)
			if dst.budgetExceeded {
				return
			}
		}
	}
}

func isASCIIAuthSchemeHeaderToken(s string) bool {
	if len(s) < 3 || len(s) > 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '-') {
			return false
		}
	}
	return true
}

func harvestMultipartFieldToSchemaSet(name, value, contentType string, red *Redactor, sec *schemaSecretSet, visits *int) {
	if isSensitiveOrIdentityFieldName(name, red) {
		sec.addLiteral(value)
		return
	}
	pTrim := strings.TrimSpace(value)
	if len(pTrim) > 0 && (pTrim[0] == '{' || pTrim[0] == '[') && json.Valid([]byte(pTrim)) {
		var decoded any
		dec := json.NewDecoder(strings.NewReader(pTrim))
		dec.UseNumber()
		if dec.Decode(&decoded) == nil {
			harvestValueSensitiveScalars(decoded, false, 0, red, sec, visits)
		}
	} else if strings.Contains(strings.ToLower(contentType), "application/x-www-form-urlencoded") {
		harvestDelimitedKVPairs(value, true, func(k string) bool {
			return isSensitiveOrIdentityFieldName(k, red)
		}, sec.addLiteral)
	}
}

func addHeaderSecretValue(sec *schemaSecretSet, raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	sec.addLiteral(trimmed)
	if scheme, rest, ok := strings.Cut(trimmed, " "); ok && isASCIIAuthSchemeHeaderToken(scheme) {
		if tok := strings.TrimSpace(rest); tok != "" {
			sec.addLiteral(tok)
		}
	}
}

// recordRequestSchemaSecrets harvests credentials and sensitive/identity values
// from the actual outgoing HTTP request (headers, Cookie header + CookieJar +
// step/case cookies, sensitive query parameters, JSON body, URL-encoded form,
// and multipart text fields) into scope.schemaSecrets BEFORE body truncation or
// RedactMode/TrackSecret length filtering.
func recordRequestSchemaSecrets(
	red *Redactor,
	scope *varScope,
	reqURL *url.URL,
	headers map[string]string,
	caseCookies map[string]string,
	stepCookies map[string]string,
	bodyBytes []byte,
	multipartFields []MultipartFieldRecord,
) bool {
	if scope == nil && (red == nil || red.IsOff()) {
		return false
	}
	sec := &schemaSecretSet{}
	var visits int
	harvestIncomplete := false

	for hk, hv := range headers {
		if strings.EqualFold(hk, "Cookie") {
			for _, c := range (&http.Request{Header: http.Header{"Cookie": {hv}}}).Cookies() {
				sec.addLiteral(c.Value)
			}
			continue
		}
		if IsURLHeaderName(hk) {
			HarvestURLStringSecrets(hv, strings.EqualFold(strings.TrimSpace(hk), "Refresh"), func(k string) bool {
				return isSensitiveOrIdentityFieldName(k, red)
			}, sec.addLiteral)
			continue
		}
		if isSensitiveOrIdentityFieldName(hk, red) {
			addHeaderSecretValue(sec, hv)
		}
	}
	for _, cv := range caseCookies {
		sec.addLiteral(cv)
	}
	for _, cv := range stepCookies {
		sec.addLiteral(cv)
	}
	if reqURL != nil {
		if scope != nil && scope.cookieJar != nil {
			for _, c := range scope.cookieJar.Cookies(reqURL) {
				if c != nil {
					sec.addLiteral(c.Value)
				}
			}
		}
		HarvestURLStringSecrets(reqURL.String(), false, func(k string) bool {
			return isSensitiveOrIdentityFieldName(k, red)
		}, sec.addLiteral)
	}
	for _, mf := range multipartFields {
		if mf.IsFile {
			continue
		}
		harvestMultipartFieldToSchemaSet(mf.Name, mf.Value, mf.ContentType, red, sec, &visits)
	}
	if len(bodyBytes) > 0 {
		rawCT := headerValueCI(headers, "Content-Type")
		trimmed := bytes.TrimSpace(bodyBytes)
		ct := strings.ToLower(rawCT)
		switch {
		case looksLikeRawMultipartPayload(ct, trimmed):
			if len(multipartFields) == 0 {
				parsed := parseRawMultipartBounded(bodyBytes, rawCT)
				for _, p := range parsed.parts {
					if p.isFile {
						continue
					}
					harvestMultipartFieldToSchemaSet(p.name, p.value, p.contentType, red, sec, &visits)
				}
				if !parsed.ok {
					sec.setScanErr(parsed.failReason)
				}
				if parsed.harvestIncomplete {
					harvestIncomplete = true
					red.markHarvestIncomplete()
				}
			}
		case len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') || strings.Contains(ct, "json"):
			var decoded any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&decoded); err == nil {
				harvestValueSensitiveScalars(decoded, false, 0, red, sec, &visits)
			}
		case strings.Contains(ct, "application/x-www-form-urlencoded"):
			harvestDelimitedKVPairs(string(bodyBytes), true, func(k string) bool {
				return isSensitiveOrIdentityFieldName(k, red)
			}, sec.addLiteral)
		case strings.Contains(ct, "xml") || (len(trimmed) > 0 && trimmed[0] == '<'):
			HarvestRawBodySecrets(string(bodyBytes), rawCT, func(k string) bool {
				return isSensitiveOrIdentityFieldName(k, red)
			}, sec.addLiteral)
		}
	}
	if scope != nil && sec.budgetExceeded {
		scope.schemaSecretBudgetExceeded = true
		if scope.schemaSecretScanErr == schemaScanOK {
			scope.schemaSecretScanErr = sec.scanErr
		}
	}
	for lit := range sec.exact {
		if scope != nil {
			scope.noteSchemaSecret(lit)
		}
		red.TrackSecret(lit)
	}
	return harvestIncomplete
}

// propagateChildSchemaSecrets merges sensitive/identity literals harvested by a
// sub-case or isolated DynamicSteps child scope back into the parent scope AND
// the parent Redactor's map-key matcher so parent reports (RedactMask /
// RedactStrict / SafeReport v1) and parent schema_drift assertions stay protected.
func propagateChildSchemaSecrets(dst, src *varScope, dstRed *Redactor) {
	if src == nil {
		return
	}
	for secret := range src.aiSecrets {
		if dst != nil {
			dst.noteAISecret(secret)
		}
		if dstRed != nil {
			dstRed.TrackCredential(secret)
			dstRed.TrackMapKeySecret(secret)
		}
	}
	for secret := range src.schemaSecrets {
		if dst != nil {
			dst.noteSchemaSecret(secret)
		}
		if dstRed != nil {
			dstRed.TrackSecret(secret)
		}
	}
	if dst != nil && src.schemaSecretBudgetExceeded {
		dst.schemaSecretBudgetExceeded = true
		if dst.schemaSecretScanErr == schemaScanOK {
			dst.schemaSecretScanErr = src.schemaSecretScanErr
		}
	}
}

// recordRedirectHopSchemaSecrets harvests intermediate Set-Cookie values,
// sensitive response/request headers, and redirect target query parameters on
// every 3xx hop so rotated or deleted cookies never leak into baselines,
// diagnostics, or RedactStrict reports.
func recordRedirectHopSchemaSecrets(red *Redactor, scope *varScope, prevResp *http.Response, nextReq *http.Request) {
	sec := &schemaSecretSet{}
	isSensKey := func(k string) bool {
		return isSensitiveOrIdentityFieldName(k, red)
	}
	if prevResp != nil {
		addResponseHeaderSecretValues(sec, red, prevResp.Header)
		for _, c := range prevResp.Cookies() {
			if c != nil {
				sec.addLiteral(c.Value)
			}
		}
		if loc, err := prevResp.Location(); err == nil && loc != nil {
			HarvestURLStringSecrets(loc.String(), false, isSensKey, sec.addLiteral)
		}
	}
	if nextReq != nil {
		addResponseHeaderSecretValues(sec, red, nextReq.Header)
		if nextReq.URL != nil {
			if scope != nil && scope.cookieJar != nil {
				for _, c := range scope.cookieJar.Cookies(nextReq.URL) {
					if c != nil {
						sec.addLiteral(c.Value)
					}
				}
			}
			HarvestURLStringSecrets(nextReq.URL.String(), false, isSensKey, sec.addLiteral)
		}
	}
	for lit := range sec.exact {
		if scope != nil {
			scope.noteSchemaSecret(lit)
		}
		if red != nil {
			red.TrackSecret(lit)
		}
	}
}

func addResponseHeaderSecretValues(sec *schemaSecretSet, red *Redactor, headers http.Header) {
	isSensKey := func(k string) bool {
		return isSensitiveOrIdentityFieldName(k, red)
	}
	for hk, hvals := range headers {
		if strings.EqualFold(hk, "Set-Cookie") {
			for _, hv := range hvals {
				if c, err := http.ParseSetCookie(hv); err == nil {
					sec.addLiteral(c.Value)
				} else {
					for _, fb := range (&http.Response{Header: http.Header{"Set-Cookie": {hv}}}).Cookies() {
						sec.addLiteral(fb.Value)
					}
				}
			}
			continue
		}
		if strings.EqualFold(hk, "Cookie") {
			for _, hv := range hvals {
				for _, c := range (&http.Request{Header: http.Header{"Cookie": {hv}}}).Cookies() {
					sec.addLiteral(c.Value)
				}
			}
			continue
		}
		if IsURLHeaderName(hk) {
			isRefresh := strings.EqualFold(strings.TrimSpace(hk), "Refresh")
			for _, hv := range hvals {
				HarvestURLStringSecrets(hv, isRefresh, isSensKey, sec.addLiteral)
			}
			continue
		}
		if isSensitiveOrIdentityFieldName(hk, red) {
			for _, hv := range hvals {
				addHeaderSecretValue(sec, hv)
			}
		}
	}
}

// recordResponseSchemaSecrets harvests credentials and sensitive/identity values
// from every incoming HTTP response (headers, all Set-Cookie values prior to
// name deduplication, cookies, and JSON payload) into scope.schemaSecrets so
// short tokens issued by an earlier step without a schema_drift assertion still
// protect subsequent steps' dynamic map keys.
func recordResponseSchemaSecrets(red *Redactor, scope *varScope, resp *HTTPResponse) {
	if scope == nil || resp == nil {
		return
	}
	sec := &schemaSecretSet{}
	var visits int
	addResponseHeaderSecretValues(sec, red, resp.Headers)
	for _, cv := range resp.Cookies {
		sec.addLiteral(cv)
	}
	if root, ok := resp.parsedJSON(); ok {
		if decoded, err := decodeGJSONResult(root); err == nil {
			harvestValueSensitiveScalars(decoded, false, 0, red, sec, &visits)
		}
	} else if len(resp.Body) > 0 && utf8.Valid(resp.Body) {
		HarvestRawBodySecrets(string(resp.Body), resp.Headers.Get("Content-Type"), func(k string) bool {
			return isSensitiveOrIdentityFieldName(k, red)
		}, sec.addLiteral)
	}
	if sec.budgetExceeded {
		scope.schemaSecretBudgetExceeded = true
	}
	for lit := range sec.exact {
		scope.noteSchemaSecret(lit)
		red.TrackSecret(lit)
	}
}

func harvestSchemaSecretSet(red *Redactor, scope *varScope, resp *HTTPResponse, actual any) *schemaSecretSet {
	sec := &schemaSecretSet{}
	var visits int
	if red != nil {
		red.mu.RLock()
		for s := range red.secrets {
			sec.addLiteral(s)
		}
		for c := range red.credentials {
			sec.addLiteral(c)
		}
		for mk := range red.mapKeySecrets {
			sec.addLiteral(mk)
		}
		red.mu.RUnlock()
	}
	if scope != nil {
		if scope.schemaSecretBudgetExceeded {
			sec.setScanErr(scope.schemaSecretScanErr)
		}
		for s := range scope.aiSecrets {
			sec.addLiteral(s)
		}
		for s := range scope.schemaSecrets {
			sec.addLiteral(s)
		}
		for _, m := range []map[string]any{scope.config, scope.platform, scope.session, scope.stagedSession, scope.step} {
			if len(m) > 0 {
				harvestValueSensitiveScalars(m, false, 0, red, sec, &visits)
			}
		}
	}
	if resp != nil {
		addResponseHeaderSecretValues(sec, red, resp.Headers)
		for _, cv := range resp.Cookies {
			sec.addLiteral(cv)
		}
		if root, ok := resp.parsedJSON(); ok {
			if decoded, err := decodeGJSONResult(root); err == nil {
				harvestValueSensitiveScalars(decoded, false, 0, red, sec, &visits)
			}
		}
	}
	harvestValueSensitiveScalars(actual, false, 0, red, sec, &visits)
	sec.compile()
	return sec
}

func (s *schemaSecretSet) collectDelimiterSecrets() []string {
	if s == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for lit := range s.exact {
		trimmed := strings.TrimSpace(lit)
		if trimmed != "" && hasSelectorPathDelimiter(trimmed) && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	for sub := range s.sub {
		trimmed := strings.TrimSpace(sub)
		if trimmed != "" && hasSelectorPathDelimiter(trimmed) && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	return out
}

func sanitizeSchemaSelectorForDisplay(raw string, secrets *schemaSecretSet) string {
	clean, _ := sanitizeSelectorWithMatcher(raw, "[<redacted-key>]", func(seg string, isNumericBracket bool) bool {
		if isNumericBracket {
			return secrets.shouldMaskKey(seg)
		}
		return secrets.shouldMaskKey(seg) || isDynamicOrSensitiveSchemaKey(seg, secrets)
	}, secrets.collectDelimiterSecrets())
	return clean
}

func sanitizeSchemaDescriptionForDisplay(desc string, secrets *schemaSecretSet, red *Redactor) string {
	if desc == "" {
		return ""
	}
	out := desc
	if red != nil && !red.IsOff() {
		out = red.scrubDiagnosticText(out)
	}
	if secrets == nil {
		return out
	}
	if secrets.budgetExceeded {
		return "[<redacted>]"
	}
	trimmed := strings.TrimSpace(out)
	if secrets.exact[out] || (trimmed != "" && secrets.exact[trimmed]) {
		return "[<redacted>]"
	}
	tokens := make([]string, 0, len(secrets.exact)+len(secrets.sub))
	seen := make(map[string]bool)
	for lit := range secrets.exact {
		t := strings.TrimSpace(lit)
		if t == "" || isAlreadyMaskedLiteral(t) || reservedDiagnosticWords[strings.ToLower(t)] {
			continue
		}
		if isPureDigits(t) && len(t) < 4 {
			continue
		}
		if !isPureDigits(t) && len(t) < 2 {
			continue
		}
		if !seen[t] {
			seen[t] = true
			tokens = append(tokens, t)
		}
	}
	if len(tokens) == 0 {
		return out
	}
	slices.SortFunc(tokens, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, tok := range tokens {
		repl := "[<redacted>]"
		if red != nil && !red.IsOff() {
			repl = red.MaskValue(tok)
		}
		pureDig := isPureDigits(tok)
		candidates := []struct {
			needle string
			repl   string
		}{{needle: tok, repl: repl}}
		if qInner, ok := goQuotedInnerEscape(tok); ok {
			candidates = append(candidates, struct {
				needle string
				repl   string
			}{needle: qInner, repl: goQuotedInnerValue(repl)})
		}
		for _, cand := range candidates {
			if !strings.Contains(out, cand.needle) {
				continue
			}
			spans := findDiagnosticProtectedSpans(out)
			if len(spans) == 0 {
				out = replaceShortTokenWithBoundaries(out, cand.needle, cand.repl, pureDig)
				continue
			}
			var sb strings.Builder
			last := 0
			for _, sp := range spans {
				if sp.start > last {
					sb.WriteString(replaceShortTokenWithBoundaries(out[last:sp.start], cand.needle, cand.repl, pureDig))
				}
				sb.WriteString(out[sp.start:sp.end])
				last = sp.end
			}
			if last < len(out) {
				sb.WriteString(replaceShortTokenWithBoundaries(out[last:], cand.needle, cand.repl, pureDig))
			}
			out = sb.String()
		}
	}
	return out
}

func stepsUseSchemaDrift(steps []IStep) bool {
	// Shallow scan of current case steps only: never hash arbitrary ITestCase
	// values (which may be slice/func-backed) and never call sp.refCase.GetSteps()
	// ahead of step When-condition gating. If any step invokes a sub-case or
	// dynamic steps, conservatively enable per-case secret harvesting.
	for _, st := range steps {
		if st == nil {
			continue
		}
		sp := st.spec()
		if sp == nil {
			continue
		}
		if sp.stepType == StepTypeDynamic || sp.stepType == StepTypeTestCase || sp.refCase != nil {
			return true
		}
		for _, v := range sp.validators {
			if v.kind == assertSchemaDrift {
				return true
			}
		}
	}
	return false
}

func isSensitiveBaselinePath(rawPath string, secrets *schemaSecretSet) bool {
	if rawPath == "" || secrets == nil {
		return false
	}
	if secrets.shouldMaskKey(rawPath) {
		return true
	}
	for _, seg := range strings.Split(filepath.ToSlash(rawPath), "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if secrets.shouldMaskKey(seg) {
			return true
		}
		stem := seg
		for _, suffix := range []string{".schema.json", ".schema.yaml", ".schema.yml", ".json", ".yaml", ".yml"} {
			if len(stem) > len(suffix) && strings.EqualFold(stem[len(stem)-len(suffix):], suffix) {
				stem = stem[:len(stem)-len(suffix)]
				break
			}
		}
		if stem != "" && secrets.shouldMaskKey(stem) {
			return true
		}
	}
	return false
}

func safeBaselineDisplayPath(rawPath string, secrets *schemaSecretSet) string {
	if rawPath == "" {
		return ""
	}
	if isSensitiveBaselinePath(rawPath, secrets) {
		return "[<redacted-path>]"
	}
	return rawPath
}

func safeBaselineExpectedLabel(spec schemaDriftSpec, secrets *schemaSecretSet) string {
	base := "inline schema"
	if spec.filePath != "" {
		base = safeBaselineDisplayPath(spec.filePath, secrets)
	}
	if spec.strict {
		return base + " (strict)"
	}
	return base
}

func sanitizeSchemaErrorForDisplay(err error, secrets *schemaSecretSet, rawPaths ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, rp := range rawPaths {
		if rp == "" {
			continue
		}
		if isSensitiveBaselinePath(rp, secrets) {
			msg = strings.ReplaceAll(msg, rp, "[<redacted-path>]")
			if clean := filepath.Clean(rp); clean != "" && clean != "." {
				msg = strings.ReplaceAll(msg, clean, "[<redacted-path>]")
			}
			if base := filepath.Base(rp); base != "" && base != "." && base != "/" {
				msg = strings.ReplaceAll(msg, base, "[<redacted-path>]")
			}
		}
	}
	if secrets != nil {
		secrets.compile()
		if len(secrets.sub) > 0 {
			subs := make([]string, 0, len(secrets.sub))
			for s := range secrets.sub {
				subs = append(subs, s)
			}
			slices.SortFunc(subs, func(a, b string) int {
				if len(a) != len(b) {
					return len(b) - len(a)
				}
				return strings.Compare(a, b)
			})
			pairs := make([]string, 0, len(subs)*2)
			for _, s := range subs {
				pairs = append(pairs, s, "[<redacted>]")
			}
			msg = strings.NewReplacer(pairs...).Replace(msg)
		}
		if secrets.exact[strings.TrimSpace(msg)] {
			return "[<redacted>]"
		}
	}
	return msg
}

func (r *Runner) evaluateSchemaDriftAssertion(rule validatorRule, resp *HTTPResponse, scope *varScope, red *Redactor) (AssertionRecord, []string, *stagedSchemaUpdate) {
	secrets := harvestSchemaSecretSet(red, scope, resp, nil)
	safeField := sanitizeSchemaSelectorForDisplay(rule.check, secrets)
	safeDesc := sanitizeSchemaDescriptionForDisplay(rule.description, secrets, red)
	spec, ok := rule.expected.(schemaDriftSpec)
	if !ok {
		return AssertionRecord{
			Description: safeDesc,
			Field:       safeField,
			Kind:        string(assertSchemaDrift),
			Passed:      false,
			Message:     fmt.Sprintf("invalid schema_drift rule payload %T", rule.expected),
		}, nil, nil
	}
	safePath := safeBaselineDisplayPath(spec.filePath, secrets)
	safeLabel := safeBaselineExpectedLabel(spec, secrets)
	rec := AssertionRecord{
		Description: safeDesc,
		Field:       safeField,
		Kind:        string(assertSchemaDrift),
		Expected:    safeLabel,
	}
	if spec.initErr != nil {
		rec.Passed = false
		rec.Actual = "invalid_baseline"
		rec.Message = sanitizeSchemaErrorForDisplay(spec.initErr, secrets, spec.filePath)
		return rec, nil, nil
	}

	if strings.TrimSpace(rule.check) == "" || hasNonSpaceControlRune(rule.check) {
		rec.Passed = false
		rec.Actual = "invalid_selector"
		rec.Message = "schema_drift check selector must be a non-empty string without control characters"
		return rec, nil, nil
	}

	checkSel := strings.TrimSpace(rule.check)
	if checkSel == "" || checkSel == "body" {
		checkSel = "$"
	}
	actual, found, selErr := selectResponseCheck(checkSel, resp)
	if selErr != nil {
		rec.Passed = false
		rec.Actual = "invalid_json"
		rec.Message = "response body is not valid JSON"
		return rec, nil, nil
	}
	if !found {
		rec.Passed = false
		rec.Actual = "not_found"
		rec.Message = fmt.Sprintf("selector %q not found", safeField)
		return rec, nil, nil
	}

	var extraVisits int
	harvestValueSensitiveScalars(actual, false, 0, red, secrets, &extraVisits)
	secrets.compile()
	for lit := range secrets.exact {
		if scope != nil {
			scope.noteSchemaSecret(lit)
		}
		if red != nil {
			red.TrackSecret(lit)
		}
	}
	safeField = sanitizeSchemaSelectorForDisplay(rule.check, secrets)
	safeDesc = sanitizeSchemaDescriptionForDisplay(rule.description, secrets, red)
	safePath = safeBaselineDisplayPath(spec.filePath, secrets)
	safeLabel = safeBaselineExpectedLabel(spec, secrets)
	rec.Description = safeDesc
	rec.Field = safeField
	rec.Expected = safeLabel
	safeCheckRoot := sanitizeSchemaSelectorForDisplay(checkSel, secrets)
	if safeCheckRoot == "" || safeCheckRoot == "body" {
		safeCheckRoot = "$"
	}

	var baseline *ResponseSchema
	if spec.inline != nil {
		baseline = spec.inline
	} else {
		if r.updateSchemas {
			if r.platformMode {
				rec.Passed = false
				rec.Actual = "blocked"
				rec.Message = "platform mode does not allow --update-schemas"
				return rec, nil, nil
			}
			if supErr := checkSchemaUpdateSupported(); supErr != nil {
				rec.Passed = false
				rec.Actual = "unsupported_go_version"
				rec.Message = supErr.Error()
				return rec, nil, nil
			}
			wRoot, relPath, absPath, pathErr := resolveSchemaBaselineTarget(spec.filePath, scope, true)
			if pathErr != nil {
				rec.Passed = false
				rec.Actual = "path_error"
				rec.Message = sanitizeSchemaErrorForDisplay(pathErr, secrets, spec.filePath)
				return rec, nil, nil
			}
			inferred, infErr := inferResponseSchemaWithSecretSet(actual, secrets)
			if infErr != nil {
				rec.Passed = false
				rec.Actual = "invalid_schema"
				rec.Message = sanitizeSchemaErrorForDisplay(infErr, secrets, spec.filePath)
				return rec, nil, nil
			}
			rec.Passed = true
			rec.Actual = "staged baseline update"
			return rec, nil, &stagedSchemaUpdate{
				writeRoot:   wRoot,
				relPath:     relPath,
				absPath:     absPath,
				displayPath: safePath,
				observed:    inferred,
				secrets:     secrets,
			}
		}

		rRoot, relPath, absPath, pathErr := resolveSchemaBaselineTarget(spec.filePath, scope, false)
		if pathErr != nil {
			rec.Passed = false
			rec.Actual = "path_error"
			rec.Message = sanitizeSchemaErrorForDisplay(pathErr, secrets, spec.filePath)
			return rec, nil, nil
		}
		if r.sinks == nil {
			r.sinks = newSinkManager()
		}
		cKey := canonicalBaselineLockKey(rRoot, relPath, absPath)
		if roleErr := r.sinks.claimOutputPathRole("", cKey, "schema_baseline", safePath); roleErr != nil {
			rec.Passed = false
			rec.Actual = "path_error"
			rec.Message = sanitizeSchemaErrorForDisplay(roleErr, secrets, spec.filePath)
			return rec, nil, nil
		}
		rawBytes, rErr := rootfile.ReadRegularBounded(rRoot, relPath, maxSchemaBaselineBytes)
		if rErr != nil {
			rec.Passed = false
			rec.Actual = "missing_baseline"
			if errors.Is(rErr, os.ErrNotExist) {
				rec.Message = fmt.Sprintf("schema baseline %q not found (run with --update-schemas to generate baseline)", safePath)
			} else {
				rec.Actual = "read_error"
				rec.Message = fmt.Sprintf("cannot read schema baseline %q", safePath)
			}
			return rec, nil, nil
		}
		var pErr error
		baseline, pErr = ParseResponseSchemaBytes(rawBytes)
		if pErr != nil {
			rec.Passed = false
			rec.Actual = "invalid_baseline"
			rec.Message = fmt.Sprintf("invalid schema baseline %q: %s", safePath, sanitizeSchemaErrorForDisplay(pErr, secrets, spec.filePath, relPath))
			return rec, nil, nil
		}
	}

	breaking, warnings := compareSchemaDriftWithSecrets(safeCheckRoot, baseline.Root, actual, spec.strict, secrets)
	if len(breaking) > 0 {
		rec.Passed = false
		msg := strings.Join(breaking, "; ")
		rec.Actual = breaking[0]
		if len(breaking) > 1 {
			rec.Actual = fmt.Sprintf("%s (+%d more)", breaking[0], len(breaking)-1)
		}
		rec.Message = msg
		return rec, warnings, nil
	}
	rec.Passed = true
	if len(warnings) > 0 {
		rec.Actual = fmt.Sprintf("matched (%d new-field warning(s))", len(warnings))
	} else {
		rec.Actual = "matched"
	}
	return rec, warnings, nil
}

// prepareStagedSchemaCommit executes the Prepare phase of a three-phase
// transactional baseline update across all staged targets of a single step:
//  1. Re-checks ctx cancellation and Go 1.25+ atomic write capability.
//  2. Deduplicates same-target assertions, rejects parent/child path prefix
//     conflicts, and rejects any collision with a FileSink output path.
//  3. Acquires per-file locks in deterministic canonical path order.
//  4. Merges observations across connected overlapping Runner sessions while
//     monotonically reclassifying any fields matching newly observed secrets,
//     enforces the 2 MiB canonical size limit, and writes+fsyncs sibling
//     temporary files WITHOUT renaming or mutating any target baseline yet.
func resolveExistingPhysicalBaselineKey(cKey, absPath string, tracker *schemaUpdateTracker) string {
	if absPath == "" {
		return cKey
	}
	info, err := os.Lstat(absPath)
	if err != nil || !info.Mode().IsRegular() {
		return cKey
	}
	if tracker != nil {
		tracker.mu.Lock()
		for otherKey, otherInfo := range tracker.committedFiles {
			if otherInfo != nil && os.SameFile(otherInfo, info) {
				tracker.mu.Unlock()
				return otherKey
			}
		}
		tracker.mu.Unlock()
	}
	schemaLocksMu.Lock()
	for otherKey, otherEntry := range schemaFileLocks {
		if otherEntry != nil && otherEntry.lastCommittedInfo != nil && os.SameFile(otherEntry.lastCommittedInfo, info) {
			schemaLocksMu.Unlock()
			return otherKey
		}
	}
	schemaLocksMu.Unlock()
	return cKey
}

func (r *Runner) prepareStagedSchemaCommit(ctx context.Context, stepName string, rep *StepReport, staged []*stagedSchemaUpdate) (*schemaStepCommitTx, error) {
	if len(staged) == 0 {
		return nil, nil
	}
	if ctxErr := classifyContextErr(ctx); ctxErr != nil {
		markStagedSchemaUpdatesSkippedWithReason(rep, staged, "skipped update (cancelled)")
		return nil, ctxErr
	}
	if supErr := checkSchemaUpdateSupported(); supErr != nil {
		markStagedSchemaUpdatesFailed(rep, staged, 0, supErr)
		return nil, supErr
	}

	byKey := make(map[string]*schemaTargetPlan, len(staged))
	orderedPlans := make([]*schemaTargetPlan, 0, len(staged))
	for _, upd := range staged {
		cKey := resolveExistingPhysicalBaselineKey(canonicalBaselineLockKey(upd.writeRoot, upd.relPath, upd.absPath), upd.absPath, r.schemaTracker)
		if existing, ok := byKey[cKey]; ok {
			existing.assertIdxs = append(existing.assertIdxs, upd.assertIdx)
			existing.secrets = unionSchemaSecretSets(existing.secrets, upd.secrets)
			existing.observed = reclassifySensitiveFieldsInSchema(MergeResponseSchemas(existing.observed, upd.observed), existing.secrets)
			continue
		}
		tp := &schemaTargetPlan{
			canonicalKey: cKey,
			writeRoot:    upd.writeRoot,
			relPath:      upd.relPath,
			displayPath:  upd.displayPath,
			assertIdxs:   []int{upd.assertIdx},
			observed:     upd.observed,
			secrets:      upd.secrets,
		}
		byKey[cKey] = tp
		orderedPlans = append(orderedPlans, tp)
	}

	sep := string(filepath.Separator)
	for i := 0; i < len(orderedPlans); i++ {
		for j := i + 1; j < len(orderedPlans); j++ {
			ki := orderedPlans[i].canonicalKey
			kj := orderedPlans[j].canonicalKey
			if strings.HasPrefix(kj, ki+sep) || strings.HasPrefix(ki, kj+sep) {
				conflictPlan := orderedPlans[j]
				cErr := fmt.Errorf("conflicting parent/child baseline paths %q and %q in same step", orderedPlans[i].displayPath, orderedPlans[j].displayPath)
				failPlanAssertion(rep, orderedPlans, conflictPlan, cErr)
				return nil, newFoxErrf(ErrAssertion, stepName, "step %q write schema baseline %q: %w", stepName, conflictPlan.displayPath, cErr)
			}
		}
	}

	if r.sinks == nil {
		r.sinks = newSinkManager()
	}
	for _, tp := range orderedPlans {
		if roleErr := r.sinks.claimOutputPathRole(stepName, tp.canonicalKey, "schema_baseline", tp.displayPath); roleErr != nil {
			failPlanAssertion(rep, orderedPlans, tp, roleErr)
			return nil, newFoxErrf(ErrAssertion, stepName, "step %q write schema baseline %q: %w", stepName, tp.displayPath, roleErr)
		}
	}

	slices.SortFunc(orderedPlans, func(a, b *schemaTargetPlan) int {
		return strings.Compare(a.canonicalKey, b.canonicalKey)
	})

	tracker := r.schemaTracker
	if tracker == nil {
		tracker = newSchemaUpdateTracker()
		r.schemaTracker = tracker
	}
	sessID, startTick := tracker.ensureSession()
	tx := &schemaStepCommitTx{
		tracker:   tracker,
		sessID:    sessID,
		startTick: startTick,
		rep:       rep,
		targets:   orderedPlans,
	}

	for _, tp := range orderedPlans {
		tp.lockEntry = acquireSchemaFileLock(tp.canonicalKey)
	}

	for _, tp := range orderedPlans {
		tracker.mu.Lock()
		ownSecrets := tp.secrets
		if prevSec, ok := tracker.updatedSecrets[tp.canonicalKey]; ok {
			ownSecrets = unionSchemaSecretSets(prevSec, ownSecrets)
		}
		ownObserved := tp.observed
		if prevObs, seen := tracker.updated[tp.canonicalKey]; seen {
			ownObserved = MergeResponseSchemas(prevObs, ownObserved)
		}
		tracker.mu.Unlock()
		ownObserved = reclassifySensitiveFieldsInSchema(ownObserved, ownSecrets)
		tp.ownObserved = ownObserved
		tp.ownSecrets = ownSecrets

		// Copy record headers under schemaLocksMu in O(n), then compute the
		// connected interval component in O(n log n) and merge schemas outside
		// schemaLocksMu (under per-file tp.lockEntry.mu only).
		type recHeader struct {
			sessionID uint64
			startTick uint64
			endTick   uint64
			observed  *ResponseSchema
			secrets   *schemaSecretSet
		}
		schemaLocksMu.Lock()
		headers := make([]recHeader, 0, len(tp.lockEntry.records)+1)
		headers = append(headers, recHeader{
			sessionID: sessID,
			startTick: startTick,
			endTick:   math.MaxUint64,
		})
		for _, cand := range tp.lockEntry.records {
			if cand == nil || cand.sessionID == sessID {
				continue
			}
			headers = append(headers, recHeader{
				sessionID: cand.sessionID,
				startTick: cand.startTick,
				endTick:   schemaSessionEndTick(cand),
				observed:  cand.observed,
				secrets:   cand.secrets,
			})
		}
		schemaLocksMu.Unlock()

		slices.SortFunc(headers, func(a, b recHeader) int {
			if a.startTick != b.startTick {
				return cmpUint64(a.startTick, b.startTick)
			}
			return cmpUint64(a.endTick, b.endTick)
		})
		var snaps []recHeader
		compStart := 0
		compMaxEnd := headers[0].endTick
		compHasCur := headers[0].sessionID == sessID
		flushSnapComp := func(endIdx int) bool {
			if compHasCur {
				for k := compStart; k < endIdx; k++ {
					if headers[k].sessionID != sessID {
						snaps = append(snaps, headers[k])
					}
				}
				return true
			}
			return false
		}
		doneComp := false
		for pos := 1; pos < len(headers); pos++ {
			h := headers[pos]
			if h.startTick >= compMaxEnd {
				if flushSnapComp(pos) {
					doneComp = true
					break
				}
				compStart = pos
				compMaxEnd = h.endTick
				compHasCur = h.sessionID == sessID
				continue
			}
			if h.endTick > compMaxEnd {
				compMaxEnd = h.endTick
			}
			if h.sessionID == sessID {
				compHasCur = true
			}
		}
		if !doneComp {
			_ = flushSnapComp(len(headers))
		}

		merged := ownObserved
		mergedSecrets := ownSecrets
		for _, sn := range snaps {
			mergedSecrets = unionSchemaSecretSets(mergedSecrets, sn.secrets)
			merged = MergeResponseSchemas(sn.observed, merged)
		}
		merged = reclassifySensitiveFieldsInSchema(merged, mergedSecrets)
		tp.merged = merged
		tp.mergedSecrets = mergedSecrets

		raw, mErr := merged.MarshalCanonical()
		if mErr != nil {
			tx.releaseLocks()
			safeMsg := sanitizeSchemaErrorForDisplay(mErr, mergedSecrets, tp.relPath, tp.writeRoot)
			sErr := errors.New(safeMsg)
			failPlanAssertion(rep, orderedPlans, tp, sErr)
			return nil, newFoxErrf(ErrAssertion, stepName, "step %q write schema baseline %q: %w", stepName, tp.displayPath, sErr)
		}
		pw, pErr := rootfile.PrepareAtomic(tp.writeRoot, tp.relPath, raw, 0o600, maxSchemaBaselineBytes, verifyExistingBaselineFile)
		if pErr != nil {
			tx.releaseLocks()
			safeMsg := sanitizeSchemaErrorForDisplay(pErr, mergedSecrets, tp.relPath, tp.writeRoot)
			wErr := newFoxErrf(ErrConfig, "", "schema baseline %q: %s", tp.displayPath, safeMsg)
			failPlanAssertion(rep, orderedPlans, tp, wErr)
			return nil, newFoxErrf(ErrAssertion, stepName, "step %q write schema baseline %q: %w", stepName, tp.displayPath, wErr)
		}
		if prevInfo := pw.PrevFileInfo(); prevInfo != nil {
			aliasConflict := false
			tracker.mu.Lock()
			for otherKey, otherInfo := range tracker.committedFiles {
				if otherKey != tp.canonicalKey && otherInfo != nil && os.SameFile(otherInfo, prevInfo) {
					aliasConflict = true
					break
				}
			}
			tracker.mu.Unlock()
			if !aliasConflict {
				schemaLocksMu.Lock()
				for otherKey, otherEntry := range schemaFileLocks {
					if otherKey != tp.canonicalKey && otherEntry != nil && otherEntry.lastCommittedInfo != nil && os.SameFile(otherEntry.lastCommittedInfo, prevInfo) {
						aliasConflict = true
						break
					}
				}
				schemaLocksMu.Unlock()
			}
			if aliasConflict {
				pw.Finish()
				tx.releaseLocks()
				aErr := newFoxErrf(ErrConfig, "", "schema baseline %q aliases an already-tracked physical file under a distinct path identity; refusing unmerged overwrite", tp.displayPath)
				failPlanAssertion(rep, orderedPlans, tp, aErr)
				return nil, newFoxErrf(ErrAssertion, stepName, "step %q write schema baseline %q: %w", stepName, tp.displayPath, aErr)
			}
		}
		tp.pw = pw
	}

	return tx, nil
}

func failPlanAssertion(rep *StepReport, all []*schemaTargetPlan, failed *schemaTargetPlan, err error) {
	for _, tp := range all {
		if tp == failed {
			for _, idx := range tp.assertIdxs {
				if idx >= 0 && idx < len(rep.Assertions) {
					rep.Assertions[idx].Passed = false
					rep.Assertions[idx].Actual = "write_error"
					rep.Assertions[idx].Message = fmt.Sprintf("write schema baseline %q: %v", tp.displayPath, err)
				}
			}
		} else {
			for _, idx := range tp.assertIdxs {
				if idx >= 0 && idx < len(rep.Assertions) {
					rep.Assertions[idx].Actual = "skipped update (rolled back)"
				}
			}
		}
	}
}

func markStagedSchemaUpdatesFailed(rep *StepReport, staged []*stagedSchemaUpdate, failedIdx int, err error) {
	for i, upd := range staged {
		if upd.assertIdx < 0 || upd.assertIdx >= len(rep.Assertions) {
			continue
		}
		if i == failedIdx {
			rep.Assertions[upd.assertIdx].Passed = false
			rep.Assertions[upd.assertIdx].Actual = "write_error"
			rep.Assertions[upd.assertIdx].Message = fmt.Sprintf("write schema baseline %q: %v", upd.displayPath, err)
		} else {
			rep.Assertions[upd.assertIdx].Actual = "skipped update (rolled back)"
		}
	}
}

func markStagedSchemaUpdatesSkipped(rep *StepReport, staged []*stagedSchemaUpdate) {
	markStagedSchemaUpdatesSkippedWithReason(rep, staged, "skipped update (step failed)")
}

func markStagedSchemaUpdatesSkippedWithReason(rep *StepReport, staged []*stagedSchemaUpdate, reason string) {
	for _, upd := range staged {
		if upd.assertIdx >= 0 && upd.assertIdx < len(rep.Assertions) {
			rep.Assertions[upd.assertIdx].Actual = reason
		}
	}
}

func parseBoolEnvFlag(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "off", "no":
		return false, nil
	case "1", "true", "on", "yes":
		return true, nil
	default:
		return false, fmt.Errorf("expected boolean (0/1/true/false), got %q", raw)
	}
}
