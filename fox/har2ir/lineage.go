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
	envKey          = regexp.MustCompile(`(?i)(password|passwd|pwd|phone|mobile|tel$|e_?mail|user_?name|account|v_?code|verify_?code|verification|captcha|sms|otp|pin$|手机号|验证码|密码)`)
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

// walk preserves array indices and numeric precision. Only sanitized keys
// enter the resulting tree. Leaves from responses are visited, never emitted.
func walk(v any, loc, key string, depth int, leaf func(string, string, any) any) any {
	if depth > 48 {
		return nil
	}
	switch a := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for _, k := range keys(a) {
			name := safeLabel(k)
			out[name] = walk(a[k], loc+"."+name, name, depth+1, leaf)
		}
		return out
	case []any:
		out := make([]any, len(a))
		for i, x := range a {
			out[i] = walk(x, fmt.Sprintf("%s[%d]", loc, i), key, depth+1, leaf)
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
		if depth > 48 {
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
		default:
			if private {
				s := scalar(v)
				if len(s) > 7 && strings.EqualFold(s[:7], "Bearer ") {
					s = s[7:]
				}
				add(s)
			}
		}
	}
	for _, x := range xs {
		for k, v := range x.headers {
			visit(v, isPrivate(k), 0)
		}
		for _, m := range []map[string]string{x.cookies, x.setCookies} {
			for _, v := range m {
				add(v)
			}
		}
		for _, v := range []any{x.query, x.form, x.body, x.response} {
			visit(v, false, 0)
		}
	}
	// Compile once. Re-escaping every known credential for every leaf
	// would make a long capture quadratic in the number of sessions.
	var pairs []string
	for _, v := range keys(values) {
		if len(v) >= 4 {
			pairs = append(pairs, v, "")
			if e := url.QueryEscape(v); e != v {
				pairs = append(pairs, e, "")
			}
		}
	}
	replacer := strings.NewReplacer(pairs...)
	return func(s string) bool { return values[s] || (s != "" && len(replacer.Replace(s)) != len(s)) }
}

func buildFlow(xs []*exchange, cat *coverage, opts Options, containsCredential func(string) bool) Flow {
	red := fox.NewRedactor(opts.Redact, true)
	idx := lineage{}
	flow := Flow{}
	for i, x := range xs {
		step := Step{Index: i, Method: x.method, Host: safeLabel(x.host), DurationMS: x.duration, Repeated: x.repeated, Response: ResponseSummary{Status: x.status}, Headers: map[string]string{}}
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
		walk(x.response, "$", "", 0, func(loc, k string, v any) any {
			if loc == "$" {
				loc = "body"
				k = "body"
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
				next[val] = append(next[val], source{i, k, "Set-Cookie." + safeLabel(k), "", true})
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
				if raw == "" || (safeLabel(raw) == raw && red.ScrubText(raw) == raw && !strings.Contains(raw, "$")) {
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
				if opts.AllowUnredacted && red.IsOff() && safeLabel(raw) == raw && !cookie {
					return v
				}
			}
			return masked(red, raw)
		}
		segments := strings.Split(x.path, "/")
		for j, seg := range segments {
			value, _ := url.PathUnescape(seg)
			_, linked := idx.match("id", value, false)
			if linked || idSegment(value) || containsCredential(value) || strings.ContainsAny(value, "$/@") {
				replacement := classify(fmt.Sprintf("path[%d]", j), "id", value)
				segments[j] = ":id"
				if s, ok := replacement.(string); ok && strings.HasPrefix(s, "$") {
					segments[j] = s
				}
			}
		}
		step.Path = strings.Join(segments, "/")
		for _, k := range keys(x.headers) {
			name := safeLabel(k)
			step.Headers[name] = fmt.Sprint(classify("headers."+name, name, x.headers[k]))
		}
		for _, k := range keys(x.cookies) {
			classify("cookies."+safeLabel(k), safeLabel(k), x.cookies[k])
		}
		step.Query = walk(x.query, "query", "", 0, classify).(map[string]any)
		step.Form = walk(x.form, "form", "", 0, classify).(map[string]any)
		if x.body != nil {
			step.JSON = walk(x.body, "json", "", 0, classify)
		}
		for _, file := range x.uploads {
			file.Field = safeLabel(file.Field)
			file.Filename = safeLabel(path.Base(strings.ReplaceAll(file.Filename, "\\", "/")))
			if opaque(file.Filename) || !simple.MatchString(file.Filename) || containsCredential(file.Filename) {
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
