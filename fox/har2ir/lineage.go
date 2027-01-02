package har2ir

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/eastsheen-dev/fox-runner/fox"
)

var (
	businessSegment = regexp.MustCompile(`^[a-z]{1,16}([_-][a-z]{1,16}){1,10}$`)
	digits          = regexp.MustCompile(`^[0-9]+$`)
	uuid            = regexp.MustCompile(`(?i)^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$`)
	unsafeText      = regexp.MustCompile(`(?i)[0-9]{6,}|[^\s/@]+@[^\s/@]+|[a-z0-9_+=/-]{28,}|bearer\s+\S+`)
	unsafeName      = regexp.MustCompile(`[^A-Za-z0-9_]+`)
	envKey          = regexp.MustCompile(`(?i)(password|passwd|pwd|phone|mobile|tel$|e_?mail|user_?name|account|openid|unionid|id_?card|ssn|v_?code|verify_?code|verification|captcha|sms|otp|pin$|手机号|验证码|密码)`)
	opaqueKey       = regexp.MustCompile(`(?i)token|secret|sign(ature)?|authorization|digest|hash|cipher|api[-_]?key|session|cookie|credential`)
	simple          = regexp.MustCompile(`^[A-Za-z0-9_./:+-]{1,32}$`)
	primaryKey      = regexp.MustCompile(`(?i)(id|key|no|number|code|serial|name|sn|uuid)$`)
)

func safeLabel(s string) string {
	if unsafeText.MatchString(s) || len(s) > 128 || strings.ContainsAny(s, "\r\n$") {
		return "redacted"
	}
	return s
}
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var h float64
	for _, n := range counts {
		if n != 0 {
			p := float64(n) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}
func opaque(s string) bool { return len(s) >= 24 || (len(s) >= 16 && entropy(s) > 3.4) }
func idSegment(s string) bool {
	if businessSegment.MatchString(s) {
		return false
	}
	return digits.MatchString(s) || uuid.MatchString(s) || unsafeText.MatchString(s) || opaque(s)
}
func keys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	}
	return ""
}
func linkable(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "false", "null", "none":
		return false
	}
	return utf8.RuneCountInString(strings.TrimSpace(s)) >= 4
}

// walkWithKeyPolicy preserves array indices and numeric precision while
// transforming or skipping map keys according to mapKey.
func walkWithKeyPolicy(v any, loc, key string, depth int, mapKey func(string) (string, bool), leaf func(string, string, any) any) any {
	if depth > 64 {
		return nil
	}
	switch a := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for _, k := range keys(a) {
			name, ok := mapKey(k)
			if !ok {
				continue
			}
			out[name] = walkWithKeyPolicy(a[k], loc+"."+name, name, depth+1, mapKey, leaf)
		}
		return out
	case []any:
		out := make([]any, len(a))
		for i, x := range a {
			out[i] = walkWithKeyPolicy(x, fmt.Sprintf("%s[%d]", loc, i), key, depth+1, mapKey, leaf)
		}
		return out
	default:
		return leaf(loc, key, a)
	}
}

type source struct {
	step                int
	key, expr, variable string
	cookie              bool
}
type lineage map[string][]source

func affinity(a, b string) int {
	a = strings.ToLower(a)
	b = strings.ToLower(b)
	if a == "" || b == "" {
		return 0
	}
	if a == b {
		return 2
	}
	if strings.HasSuffix(a, b) || strings.HasSuffix(b, a) {
		return 1
	}
	return 0
}

func (idx lineage) match(key, val string, cookie bool) (FieldHint, bool) {
	h := FieldHint{Origin: "upstream_response"}
	best, latest, info := -1, -1, -1.0
	consider := func(raw, encoding string) {
		if !linkable(raw) {
			return
		}
		for _, s := range idx[raw] {
			if cookie != s.cookie {
				continue
			}
			a := affinity(key, s.key)
			if a < best || a == best && s.step < latest {
				continue
			}
			e := entropy(raw)
			if a == best && s.step == latest && e <= info {
				continue
			}
			best, latest, info = a, s.step, e
			step := s.step
			h.FromStep = &step
			h.FromExpr = s.expr
			h.VarName = s.variable
			h.Encoding = encoding
			h.Confidence = "medium"
			if (a > 0 || len(raw) >= 8 || encoding != "plain" || cookie) && (s.variable != "" || cookie) {
				h.Confidence = "high"
			}
			if cookie {
				h.ManagedBy = "cookie_jar"
			}
		}
	}
	consider(val, "plain")
	if len(val) > 7 && strings.EqualFold(val[:7], "Bearer ") {
		consider(val[7:], "bearer")
	}
	if len(val) >= 6 {
		for _, codec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if raw, err := codec.DecodeString(val); err == nil {
				consider(string(raw), "base64")
				break
			}
		}
	}
	return h, h.FromStep != nil
}

func template(h FieldHint) string {
	ref := "$" + h.VarName
	switch h.Encoding {
	case "base64":
		return "${base64_encode(" + ref + ")}"
	case "bearer":
		return "Bearer " + ref
	}
	return ref
}

func dynamic(s string, t time.Time) string {
	if uuid.MatchString(s) {
		return "${uuid()}"
	}
	if t.IsZero() || (len(s) != 10 && len(s) != 13) {
		return ""
	}
	n, e := strconv.ParseInt(s, 10, 64)
	if e != nil {
		return ""
	}
	at, expr := time.Unix(n, 0), "${timestamp()}"
	if len(s) == 13 {
		at, expr = time.UnixMilli(n), "${timestamp_ms()}"
	}
	if d := at.Sub(t); d >= -24*time.Hour && d <= 24*time.Hour {
		return expr
	}
	return ""
}

func origin(key string, v any, t time.Time, r *fox.Redactor) (string, string) {
	s := scalar(v)
	if key == "redacted" {
		return "signature_or_opaque", ""
	}
	switch {
	case strings.EqualFold(key, "country_code") && len(s) <= 3 && digits.MatchString(s):
		return "constant", ""
	case envKey.MatchString(key) || strings.Contains(s, "@") || (len(s) == 11 && strings.HasPrefix(s, "1") && digits.MatchString(s)):
		return "env_data", "config/{env}/data.json → $.accounts.<module>." + key
	case opaqueKey.MatchString(key) || r.IsSensitiveKey(key):
		return "signature_or_opaque", ""
	}
	if expr := dynamic(s, t); expr != "" {
		return "client_dynamic", expr
	}
	if key == "Content-Type" && simple.MatchString(s) {
		return "constant", ""
	}
	if opaque(s) {
		return "signature_or_opaque", ""
	}
	if primaryKey.MatchString(key) || (digits.MatchString(s) && len(s) >= 4) {
		return "unknown", ""
	}
	if s == "" || (simple.MatchString(s) && len(s) < 16) || key == "Content-Type" {
		return "constant", ""
	}
	return "unknown", ""
}

func masked(r *fox.Redactor, s string) string {
	if s == "" {
		return ""
	}
	// Avoid preserving secret fragments or correlatable hashes in portable files.
	if !r.IsOff() && r.Mode() == fox.RedactMask {
		return "***"
	}
	return "[REDACTED]"
}

// Track credentials before emitting any labels or values. Even a short
// password can recur in a seemingly ordinary field or a path segment.
func observeCredentials(xs []*exchange) func(string) bool {
	values := map[string]bool{}
	add := func(s string) {
		if s != "" {
			values[s] = true
			if strings.Contains(s, "%") {
				if u, err := url.PathUnescape(s); err == nil && u != "" && u != s {
					values[u] = true
				}
			}
		}
	}
	r := fox.NewRedactor(fox.RedactStrict, true)
	sensitive := map[string]bool{}
	isPrivate := func(key string) bool {
		v, ok := sensitive[key]
		if !ok {
			v = r.IsSensitiveKey(key) || envKey.MatchString(key) || opaqueKey.MatchString(key)
			sensitive[key] = v
		}
		return v
	}
	var visit func(any, bool, int)
	visit = func(data any, private bool, depth int) {
		if depth > 64 {
			return
		}
		switch v := data.(type) {
		case map[string]any:
			for k, value := range v {
				visit(value, private || isPrivate(k), depth+1)
			}
		case []any:
			for _, value := range v {
				visit(value, private, depth+1)
			}
		case string:
			trimmed := strings.TrimSpace(v)
			if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') {
				if parsed, ok := decodeJSONString(trimmed); ok {
					visit(parsed, private, depth+1)
				}
			}
			if private {
				s := trimmed
				if scheme, rest, ok := strings.Cut(s, " "); ok && isASCIIAuthSchemeWord(scheme) {
					add(s)
					s = strings.TrimSpace(rest)
				}
				add(s)
			}
		default:
			if private {
				s := strings.TrimSpace(scalar(v))
				if scheme, rest, ok := strings.Cut(s, " "); ok && isASCIIAuthSchemeWord(scheme) {
					add(s)
					s = strings.TrimSpace(rest)
				}
				add(s)
			}
		}
	}
	for _, x := range xs {
		fox.HarvestURLStringSecrets(x.rawURL, false, isPrivate, add)
		fox.HarvestURLStringSecrets(x.redirectURL, false, isPrivate, add)
		for _, hdrMap := range []map[string][]string{x.allReqHeaders, x.rawHeaderValues, x.allRespHeaders, x.respHeaders} {
			for k, vals := range hdrMap {
				if fox.IsURLHeaderName(k) {
					isRefresh := strings.EqualFold(strings.TrimSpace(k), "Refresh")
					for _, hv := range vals {
						fox.HarvestURLStringSecrets(hv, isRefresh, isPrivate, add)
					}
				}
				priv := isPrivate(k)
				for _, hv := range vals {
					visit(hv, priv, 0)
				}
			}
		}
		for k, v := range x.headers {
			if fox.IsURLHeaderName(k) {
				fox.HarvestURLStringSecrets(v, strings.EqualFold(strings.TrimSpace(k), "Refresh"), isPrivate, add)
			}
			visit(v, isPrivate(k), 0)
		}
		for k, vals := range x.rawParamValues {
			priv := isPrivate(k)
			for _, pv := range vals {
				visit(pv, priv, 0)
			}
		}
		// Multipart response fields (pre-parsed, so absent from rawRespBody).
		for k, vals := range x.rawRespParamValues {
			priv := isPrivate(k)
			for _, pv := range vals {
				visit(pv, priv, 0)
				if !priv && strings.HasPrefix(strings.TrimSpace(pv), "<") {
					fox.HarvestRawBodySecrets(pv, "application/xml", isPrivate, add)
				}
			}
		}
		for _, cv := range x.rawCookieValues {
			add(cv)
		}
		for _, m := range []map[string]string{x.cookies, x.setCookies} {
			for _, v := range m {
				add(v)
			}
		}
		for _, v := range []any{x.query, x.form, x.body, x.response} {
			visit(v, false, 0)
		}
		fox.HarvestRawBodySecrets(x.rawReqBody, x.rawReqMime, isPrivate, add)
		fox.HarvestRawBodySecrets(x.rawRespBody, x.rawRespMime, isPrivate, add)
	}
	// Compile once. Re-escaping every known credential for every leaf
	// would make a long capture quadratic in the number of sessions.
	var pairs []string
	var shortTokens []string
	for _, v := range keys(values) {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		switch strings.ToLower(trimmed) {
		case "true", "false", "null":
			continue
		}
		if len(trimmed) < 4 {
			shortTokens = append(shortTokens, trimmed)
			continue
		}
		pairs = append(pairs, trimmed, "")
		if e := url.QueryEscape(trimmed); e != trimmed {
			pairs = append(pairs, e, "")
		}
	}
	var replacer *strings.Replacer
	if len(pairs) > 0 {
		replacer = strings.NewReplacer(pairs...)
	}
	return func(s string) bool {
		if values[s] || values[strings.TrimSpace(s)] {
			return true
		}
		if s != "" && replacer != nil && len(replacer.Replace(s)) != len(s) {
			return true
		}
		return fox.ContainsStructuredTokenSecret(s, shortTokens)
	}
}

func decodeJSONString(text string) (any, bool) {
	if !json.Valid([]byte(text)) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil, false
	}
	return v, true
}

func isASCIIAuthSchemeWord(s string) bool {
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

// observeIdentityKeys collects user/account/identity field values across ALL
// exchanges in the HAR capture using fox.IsIdentityFieldName (userid, user_id,
// uid, login, account_id, username, email, phone, openid, unionid, etc.) so
// cross-record identity values used as JSON dictionary keys are uniformly
// folded/excluded across Schema, IR response_summary.fields, and Draft extracts.
func observeIdentityKeys(xs []*exchange) func(string) bool {
	values := map[string]bool{}
	add := func(s string) {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			values[s] = true
			values[trimmed] = true
		}
	}
	var visit func(any, bool, int)
	visit = func(data any, ident bool, depth int) {
		if depth > 64 {
			return
		}
		switch v := data.(type) {
		case map[string]any:
			for k, child := range v {
				visit(child, ident || fox.IsIdentityFieldName(k), depth+1)
			}
		case []any:
			for _, child := range v {
				visit(child, ident, depth+1)
			}
		case string:
			trimmed := strings.TrimSpace(v)
			if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') {
				if parsed, ok := decodeJSONString(trimmed); ok {
					visit(parsed, ident, depth+1)
				}
			}
			if ident {
				add(trimmed)
			}
		default:
			if ident {
				add(scalar(v))
			}
		}
	}
	for _, x := range xs {
		fox.HarvestURLStringSecrets(x.rawURL, false, fox.IsIdentityFieldName, add)
		fox.HarvestURLStringSecrets(x.redirectURL, false, fox.IsIdentityFieldName, add)
		for _, hdrMap := range []map[string][]string{x.allReqHeaders, x.rawHeaderValues, x.allRespHeaders, x.respHeaders} {
			for k, vals := range hdrMap {
				if fox.IsURLHeaderName(k) {
					isRefresh := strings.EqualFold(strings.TrimSpace(k), "Refresh")
					for _, hv := range vals {
						fox.HarvestURLStringSecrets(hv, isRefresh, fox.IsIdentityFieldName, add)
					}
				}
				idKey := fox.IsIdentityFieldName(k)
				for _, hv := range vals {
					visit(hv, idKey, 0)
				}
			}
		}
		for k, v := range x.headers {
			if fox.IsURLHeaderName(k) {
				fox.HarvestURLStringSecrets(v, strings.EqualFold(strings.TrimSpace(k), "Refresh"), fox.IsIdentityFieldName, add)
			}
			visit(v, fox.IsIdentityFieldName(k), 0)
		}
		for k, vals := range x.rawParamValues {
			idKey := fox.IsIdentityFieldName(k)
			for _, pv := range vals {
				visit(pv, idKey, 0)
			}
		}
		for k, vals := range x.rawRespParamValues {
			idKey := fox.IsIdentityFieldName(k)
			for _, pv := range vals {
				visit(pv, idKey, 0)
				if !idKey && strings.HasPrefix(strings.TrimSpace(pv), "<") {
					fox.HarvestRawBodySecrets(pv, "application/xml", fox.IsIdentityFieldName, add)
				}
			}
		}
		for _, v := range []any{x.query, x.form, x.body, x.response} {
			visit(v, false, 0)
		}
		fox.HarvestRawBodySecrets(x.rawReqBody, x.rawReqMime, fox.IsIdentityFieldName, add)
		fox.HarvestRawBodySecrets(x.rawRespBody, x.rawRespMime, fox.IsIdentityFieldName, add)
	}
	var pairs []string
	var shortTokens []string
	for _, v := range keys(values) {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		switch strings.ToLower(trimmed) {
		case "true", "false", "null":
			continue
		}
		if len(trimmed) < 4 {
			shortTokens = append(shortTokens, trimmed)
			continue
		}
		pairs = append(pairs, trimmed, "")
		if e := url.QueryEscape(trimmed); e != trimmed {
			pairs = append(pairs, e, "")
		}
	}
	var replacer *strings.Replacer
	if len(pairs) > 0 {
		replacer = strings.NewReplacer(pairs...)
	}
	return func(s string) bool {
		if values[s] || values[strings.TrimSpace(s)] {
			return true
		}
		if s != "" && replacer != nil && len(replacer.Replace(s)) != len(s) {
			return true
		}
		return fox.ContainsStructuredTokenSecret(s, shortTokens)
	}
}

func buildFlow(xs []*exchange, cat *coverage, opts Options, containsCredential, containsIdentity func(string) bool) Flow {
	red := fox.NewRedactor(opts.Redact, true)
	idx := lineage{}
	flow := Flow{}
	containsSensitive := func(s string) bool {
		return containsCredential(s) || (containsIdentity != nil && containsIdentity(s))
	}
	cleanLabel := func(s string) string {
		if containsSensitive(s) {
			return "redacted"
		}
		return safeLabel(s)
	}
	isUnsafeObjectKey := func(k string) bool {
		return containsSensitive(k) || fox.IsDynamicOrSensitiveSchemaKey(k)
	}
	requestKeyPolicy := func(k string) (string, bool) {
		if isUnsafeObjectKey(k) {
			return "redacted", true
		}
		return cleanLabel(k), true
	}
	responseKeyPolicy := func(k string) (string, bool) {
		if isUnsafeObjectKey(k) || safeLabel(k) == "redacted" {
			return "", false
		}
		return safeLabel(k), true
	}
	for i, x := range xs {
		step := Step{Index: i, Method: x.method, Host: cleanLabel(x.host), DurationMS: x.duration, Repeated: x.repeated, Response: ResponseSummary{Status: x.status}, Headers: map[string]string{}}
		if opts.InferSchemas {
			for _, sample := range x.priorJSONResponses {
				rs, sErr := fox.InferResponseSchemaWithKeyGuard(sample, nil, isUnsafeObjectKey)
				if sErr != nil {
					if step.responseSchemaErr == nil {
						step.responseSchemaErr = sErr
					}
				} else {
					step.responseSchema = fox.MergeResponseSchemas(step.responseSchema, rs)
				}
			}
			if x.responseIsJSON {
				rs, sErr := fox.InferResponseSchemaWithKeyGuard(x.response, nil, isUnsafeObjectKey)
				if sErr != nil {
					if step.responseSchemaErr == nil {
						step.responseSchemaErr = sErr
					}
				} else {
					step.responseSchema = fox.MergeResponseSchemas(step.responseSchema, rs)
				}
			}
		}
		if step.Repeated > 1 {
			step.Suggestion = "Use fox loop for polling"
		}
		ep := endpoint(x.method, x.path)
		step.MatchedSubcase = cat.sub[ep]
		step.CoveredBy = cat.cases[ep]
		// Stage the current response separately. A write echo must never
		// become a source for that same request.
		next := lineage{}
		vars := map[string]int{}
		walkWithKeyPolicy(x.response, "$", "", 0, responseKeyPolicy, func(loc, k string, v any) any {
			if loc == "$" {
				loc = "body"
				k = "body"
			}
			// Never expose response field paths or derive variable names when any
			// property name along the path contains an observed credential or identity.
			if containsSensitive(loc) || containsSensitive(k) {
				return nil
			}
			if len(step.Response.Fields) < 3 {
				step.Response.Fields = append(step.Response.Fields, loc)
			}
			raw := scalar(v)
			if !linkable(raw) {
				return nil
			}
			name := fmt.Sprintf("s%d_%s", i, unsafeName.ReplaceAllString(k, "_"))
			vars[name]++
			if vars[name] > 1 {
				name += fmt.Sprint("_", vars[name])
			}
			if sub := step.MatchedSubcase; sub != nil {
				sel := cat.selectors[sub.ID]
				name = sel[loc]
				if name == "" {
					name = sel[strings.TrimPrefix(loc, "$.")]
				}
			}
			next[raw] = append(next[raw], source{i, k, loc, name, false})
			return nil
		})
		for _, k := range keys(x.setCookies) {
			val := x.setCookies[k]
			if linkable(val) {
				next[val] = append(next[val], source{i, k, "Set-Cookie." + cleanLabel(k), "", true})
			}
		}
		classify := func(loc, key string, v any) any {
			raw := scalar(v)
			cookie := strings.HasPrefix(loc, "cookies.")
			if h, ok := idx.match(key, raw, cookie); ok {
				h.Field = loc
				step.FieldHints = append(step.FieldHints, h)
				if h.Confidence == "high" && !cookie {
					return template(h)
				}
				return masked(red, raw)
			}
			kind, advice := origin(key, v, x.when, red)
			if cookie || (kind != "env_data" && kind != "client_dynamic" && containsCredential(raw)) {
				kind = "signature_or_opaque"
			}
			h := FieldHint{Field: loc, Origin: kind, Suggestion: advice}
			if (x.method == "POST" || x.method == "PUT") && kind == "unknown" {
				for _, s := range next[raw] {
					if primaryKey.MatchString(s.key) {
						h.UniquenessRisk = true
						break
					}
				}
			}
			step.FieldHints = append(step.FieldHints, h)
			switch kind {
			case "client_dynamic":
				return advice
			case "constant":
				if raw == "" || (!containsSensitive(raw) && safeLabel(raw) == raw && red.ScrubText(raw) == raw && !strings.Contains(raw, "$")) {
					if number, ok := v.(json.Number); ok {
						if n, e := number.Int64(); e == nil {
							return n
						}
						if f, e := number.Float64(); e == nil {
							return f
						}
					}
					return v
				}
			case "unknown":
				if opts.AllowUnredacted && red.IsOff() && !containsSensitive(raw) && safeLabel(raw) == raw && !cookie {
					return v
				}
			}
			return masked(red, raw)
		}
		segments := strings.Split(x.path, "/")
		for j, seg := range segments {
			baseSeg, matrixPart, hasMatrix := strings.Cut(seg, ";")
			if hasMatrix {
				cleanMatrixURL := red.RedactURL("/" + seg)
				if strings.HasPrefix(cleanMatrixURL, "/") {
					seg = cleanMatrixURL[1:]
				}
				baseSeg, matrixPart, _ = strings.Cut(seg, ";")
				_ = matrixPart
			}
			value, _ := url.PathUnescape(baseSeg)
			fullUnesc, _ := url.PathUnescape(seg)
			_, linked := idx.match("id", value, false)
			if linked || idSegment(value) || containsSensitive(value) || containsSensitive(fullUnesc) || strings.ContainsAny(value, "$/@") {
				replacement := classify(fmt.Sprintf("path[%d]", j), "id", value)
				segments[j] = ":id"
				if s, ok := replacement.(string); ok && strings.HasPrefix(s, "$") {
					segments[j] = s
				}
			} else {
				segments[j] = seg
			}
		}
		step.Path = strings.Join(segments, "/")
		for _, k := range keys(x.headers) {
			name := cleanLabel(k)
			step.Headers[name] = fmt.Sprint(classify("headers."+name, name, x.headers[k]))
		}
		for _, k := range keys(x.cookies) {
			name := cleanLabel(k)
			classify("cookies."+name, name, x.cookies[k])
		}
		step.Query = walkWithKeyPolicy(x.query, "query", "", 0, requestKeyPolicy, classify).(map[string]any)
		step.Form = walkWithKeyPolicy(x.form, "form", "", 0, requestKeyPolicy, classify).(map[string]any)
		if x.body != nil {
			step.JSON = walkWithKeyPolicy(x.body, "json", "", 0, requestKeyPolicy, classify)
		}
		for _, file := range x.uploads {
			file.Field = cleanLabel(file.Field)
			file.Filename = safeLabel(path.Base(strings.ReplaceAll(file.Filename, "\\", "/")))
			if opaque(file.Filename) || !simple.MatchString(file.Filename) || containsSensitive(file.Filename) {
				file.Filename = "upload.bin"
			}
			file.ContentType = safeLabel(strings.Split(file.ContentType, ";")[0])
			step.Uploads = append(step.Uploads, file)
		}
		for val, list := range next {
			idx[val] = append(idx[val], list...)
		}
		flow.Steps = append(flow.Steps, step)
	}
	return flow
}
