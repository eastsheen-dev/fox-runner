package har2ir

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/eastsheen-dev/fox-runner/fox"
)

// Options describes the offline filters and optional catalog inputs.
type Options struct {
	IncludeHost, ExcludeHost string
	SplitGap                 time.Duration
	Entrypoints, TestcaseDir string
	Redact                   fox.RedactMode
	AllowUnredacted          bool
}

type IR struct {
	IRVersion          string            `json:"ir_version" yaml:"ir_version"`
	TotalRequests      int               `json:"total_requests" yaml:"total_requests"`
	CommonHeaders      map[string]string `json:"common_headers,omitempty" yaml:"common_headers,omitempty"`
	Flows              []Flow            `json:"flows" yaml:"flows"`
	CoverageSummary    CoverageSummary   `json:"coverage_summary" yaml:"coverage_summary"`
	UncoveredEndpoints []string          `json:"uncovered_endpoints" yaml:"uncovered_endpoints"`
}
type Flow struct {
	Steps []Step `json:"steps" yaml:"steps"`
}
type Step struct {
	Index          int               `json:"index" yaml:"index"`
	Method         string            `json:"method" yaml:"method"`
	Host           string            `json:"host" yaml:"host"`
	Path           string            `json:"path" yaml:"path"`
	DurationMS     float64           `json:"duration_ms" yaml:"duration_ms"`
	Repeated       int               `json:"repeated,omitempty" yaml:"repeated,omitempty"`
	Suggestion     string            `json:"suggestion,omitempty" yaml:"suggestion,omitempty"`
	Headers        map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	Query          map[string]any    `json:"query,omitempty" yaml:"query,omitempty"`
	JSON           any               `json:"json,omitempty" yaml:"json,omitempty"`
	Form           map[string]any    `json:"form,omitempty" yaml:"form,omitempty"`
	Uploads        []Upload          `json:"uploads,omitempty" yaml:"uploads,omitempty"`
	Response       ResponseSummary   `json:"response_summary" yaml:"response_summary"`
	FieldHints     []FieldHint       `json:"field_hints,omitempty" yaml:"field_hints,omitempty"`
	MatchedSubcase *Subcase          `json:"matched_subcase,omitempty" yaml:"matched_subcase,omitempty"`
	CoveredBy      []string          `json:"covered_by,omitempty" yaml:"covered_by,omitempty"`
}
type ResponseSummary struct {
	Status int      `json:"status" yaml:"status"`
	Fields []string `json:"fields,omitempty" yaml:"fields,omitempty"`
}
type FieldHint struct {
	Field          string `json:"field" yaml:"field"`
	Origin         string `json:"origin" yaml:"origin"`
	FromStep       *int   `json:"from_step,omitempty" yaml:"from_step,omitempty"`
	FromExpr       string `json:"from_expr,omitempty" yaml:"from_expr,omitempty"`
	VarName        string `json:"var_name,omitempty" yaml:"var_name,omitempty"`
	Encoding       string `json:"encoding,omitempty" yaml:"encoding,omitempty"`
	Confidence     string `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	ManagedBy      string `json:"managed_by,omitempty" yaml:"managed_by,omitempty"`
	Suggestion     string `json:"suggestion,omitempty" yaml:"suggestion,omitempty"`
	UniquenessRisk bool   `json:"uniqueness_risk,omitempty" yaml:"uniqueness_risk,omitempty"`
}
type Upload struct {
	Field       string `json:"field" yaml:"field"`
	Filename    string `json:"filename" yaml:"filename"`
	ContentType string `json:"content_type" yaml:"content_type"`
	ByteSize    int64  `json:"byte_size" yaml:"byte_size"`
}
type CoverageSummary struct {
	TotalUniqueEndpoints int `json:"total_unique_endpoints" yaml:"total_unique_endpoints"`
	SubcaseMatched       int `json:"subcase_matched" yaml:"subcase_matched"`
	AlreadyCovered       int `json:"already_covered" yaml:"already_covered"`
	Uncovered            int `json:"uncovered" yaml:"uncovered"`
}
type Subcase struct {
	ID          string   `json:"id" yaml:"id"`
	Name        string   `json:"name" yaml:"name"`
	RequireVars []string `json:"require_vars" yaml:"require_vars"`
	Exports     []string `json:"exports" yaml:"exports"`
}

// exchange is transient. In particular neither response values nor raw
// request strings are members of IR.
type exchange struct {
	when                         time.Time
	id                           int64
	started                      bool
	method, host, path           string
	headers, cookies, setCookies map[string]string
	query, form                  map[string]any
	body, response               any
	uploads                      []Upload
	status, repeated             int
	duration                     float64
	key                          [32]byte
}

func hostMatch(csv string, u *url.URL) bool {
	for _, v := range strings.Split(csv, ",") {
		v = strings.TrimSpace(v)
		if strings.EqualFold(v, u.Hostname()) || strings.EqualFold(v, u.Host) {
			return true
		}
	}
	return false
}
func noise(key string) bool {
	switch strings.ToLower(key) {
	case "accept-encoding", "content-length", "connection", "host", "proxy-connection", "transfer-encoding", "user-agent", "referer", "origin", "accept-language", "cache-control", "pragma", "upgrade-insecure-requests", "priority", "te", "dnt":
		return true
	}
	return strings.HasPrefix(key, ":") || strings.HasPrefix(strings.ToLower(key), "sec-")
}

func parseTime(s string) time.Time {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, e := time.Parse(f, s); e == nil {
			return t
		}
	}
	return time.Time{}
}

func parseContent(b body, response bool) any {
	kind := strings.ToLower(b.MimeType)
	if kind != "" && !strings.Contains(kind, "json") && !strings.HasPrefix(kind, "text/") {
		return nil
	}
	text := b.Text.raw
	if strings.EqualFold(b.Encoding, "base64") {
		data, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			data, err = base64.RawStdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil
		}
		text = string(data)
	}
	if !json.Valid([]byte(text)) {
		if response && strings.HasPrefix(kind, "text/") && len(text) <= 4096 {
			return strings.TrimSpace(text)
		}
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

func values(v url.Values, pairs []pair) map[string]any {
	overrides := url.Values{}
	for _, p := range pairs {
		overrides.Add(p.Name, p.Value)
	}
	maps.Copy(v, overrides)
	out := map[string]any{}
	for k, vs := range v {
		if len(vs) == 1 {
			out[k] = vs[0]
		} else {
			a := make([]any, len(vs))
			for i, s := range vs {
				a[i] = s
			}
			out[k] = a
		}
	}
	return out
}

func parseEntry(e *entry, opts Options) *exchange {
	req := e.Request
	u, err := url.Parse(req.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || (opts.IncludeHost != "" && !hostMatch(opts.IncludeHost, u)) || hostMatch(opts.ExcludeHost, u) {
		return nil
	}
	method := strings.ToUpper(req.Method)
	switch method {
	case "GET":
		switch strings.ToLower(path.Ext(u.Path)) {
		case ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ttf", ".ico", ".map", ".webp", ".avif", ".eot", ".otf", ".mjs":
			return nil
		}
	case "POST", "PUT", "PATCH", "DELETE", "HEAD":
	default:
		return nil
	}
	x := &exchange{when: parseTime(e.StartedDateTime), id: e.MetaData.ID, method: method, host: strings.ToLower(u.Host), path: u.EscapedPath(),
		headers: map[string]string{}, cookies: map[string]string{}, setCookies: map[string]string{}, status: e.Response.Status, query: values(u.Query(), req.QueryString)}
	if x.path == "" {
		x.path = "/"
	}
	x.started = !x.when.IsZero()
	if !x.started {
		x.when = parseTime(e.MetaData.Updated)
	}
	if e.Time != nil && *e.Time >= 0 && (*e.Time > 0 || e.MetaData.Duration <= 0) {
		x.duration = *e.Time
	} else {
		x.duration = float64(e.MetaData.Duration) / 1e6
	}
	for _, h := range req.Headers {
		k := http.CanonicalHeaderKey(strings.TrimSpace(h.Name))
		if k == "Cookie" {
			for _, c := range (&http.Request{Header: http.Header{"Cookie": {h.Value}}}).Cookies() {
				x.cookies[c.Name] = c.Value
			}
		} else if !noise(k) {
			x.headers[k] = h.Value
		}
	}
	for _, c := range req.Cookies {
		x.cookies[c.Name] = c.Value
	}
	for _, h := range e.Response.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") {
			if c, err := http.ParseSetCookie(h.Value); err == nil {
				x.setCookies[c.Name] = c.Value
			}
		}
	}
	for _, c := range e.Response.Cookies {
		x.setCookies[c.Name] = c.Value
	}
	b := req.PostData
	if b.MimeType == "" {
		b.MimeType = x.headers["Content-Type"]
	}
	kind, _, _ := mime.ParseMediaType(b.MimeType)
	switch kind {
	case "application/x-www-form-urlencoded":
		vals, _ := url.ParseQuery(b.Text.raw)
		x.form = values(vals, b.Params)
	case "multipart/form-data":
		delete(x.headers, "Content-Type")
		parts := b.Text.parts
		if b.Text.raw != "" {
			parts = splitMultipart(strings.NewReader(b.Text.raw))
		}
		x.uploads = parts.Files
		x.form = map[string]any{}
		for k, v := range parts.Fields {
			x.form[k] = v
		}
		if len(parts.Files) == 0 && len(parts.Fields) == 0 {
			for _, p := range b.Params {
				if p.FileName != "" {
					x.uploads = append(x.uploads, Upload{p.Name, p.FileName, p.ContentType, int64(len(p.Value))})
				} else {
					x.form[p.Name] = p.Value
				}
			}
		}
	default:
		x.body = parseContent(b, false)
		if kind != "" && x.headers["Content-Type"] != "" {
			x.headers["Content-Type"] = kind
		}
	}
	x.response = parseContent(e.Response.Content, true)
	// Compare actual request semantics before replacing IDs with templates.
	// Never collapse uploads or distinct opaque writes.
	if len(x.uploads) == 0 && (x.body != nil || x.form != nil || (b.Text.raw == "" && req.BodySize <= 0 && kind == "")) {
		stableHeaders := maps.Clone(x.headers)
		for _, k := range []string{"X-Request-Id", "X-Correlation-Id", "Traceparent", "Tracestate"} {
			delete(stableHeaders, k)
		}
		data, _ := json.Marshal([]any{x.method, x.host, x.path, x.query, x.body, x.form, stableHeaders, x.cookies})
		x.key = sha256.Sum256(data)
	}
	return x
}

func chronological(xs []*exchange) {
	// Sort only slots with comparable keys. Missing metadata stays in
	// place. Apply ID order first, then give standard times priority.
	order := func(eligible func(*exchange) bool, less func(*exchange, *exchange) int) {
		var slots []int
		var subset []*exchange
		for i, x := range xs {
			if eligible(x) {
				slots = append(slots, i)
				subset = append(subset, x)
			}
		}
		slices.SortStableFunc(subset, less)
		for j, i := range slots {
			xs[i] = subset[j]
		}
	}
	byTime := func(a, b *exchange) int { return a.when.Compare(b.when) }
	order(func(x *exchange) bool { return !x.when.IsZero() }, byTime)
	order(func(x *exchange) bool { return x.id > 0 }, func(a, b *exchange) int { return cmp.Compare(a.id, b.id) })
	order(func(x *exchange) bool { return x.started }, byTime)
}

// Convert reads one HAR and returns only sanitized fields and structural
// hints. An endpoint is counted once across all flows and repetitions.
func Convert(src io.Reader, opts Options) (*IR, error) {
	if opts.Redact == "" {
		opts.Redact = fox.RedactMask
	}
	if opts.Redact != fox.RedactMask && opts.Redact != fox.RedactStrict && !(opts.Redact == fox.RedactOff && opts.AllowUnredacted) {
		return nil, errors.New("invalid or unauthorized redaction mode")
	}
	if opts.SplitGap < 0 {
		return nil, errors.New("split gap cannot be negative")
	}
	catalog, err := loadCoverage(opts)
	if err != nil {
		return nil, err
	}
	ir := &IR{IRVersion: "fox.ir/v1", Flows: []Flow{}, UncoveredEndpoints: []string{}}
	var xs []*exchange
	err = readEntries(src, func(e *entry) {
		ir.TotalRequests++
		if x := parseEntry(e, opts); x != nil {
			xs = append(xs, x)
		}
	})
	if err != nil {
		return nil, err
	}
	chronological(xs)
	credentials := observeCredentials(xs)
	var group []*exchange
	flush := func() {
		if len(group) > 0 {
			ir.Flows = append(ir.Flows, buildFlow(group, catalog, opts, credentials))
			group = nil
		}
	}
	for _, x := range xs {
		if n := len(group); n > 0 {
			last := group[n-1]
			if opts.SplitGap > 0 && !x.when.IsZero() && !last.when.IsZero() && x.when.Sub(last.when) > opts.SplitGap {
				flush()
			} else if x.key != [32]byte{} && last.key == x.key {
				x.repeated = max(1, last.repeated) + 1
				group[n-1] = x
				continue
			}
		}
		group = append(group, x)
	}
	flush()
	ir.liftHeaders()
	ir.summarize()
	return ir, nil
}

// Promote only fixed, non-sensitive header values. A derived header stays
// on its request even when its variable name happens to be the same.
func (ir *IR) liftHeaders() {
	n := 0
	common := map[string]string{}
	for _, f := range ir.Flows {
		for _, s := range f.Steps {
			n++
			if n == 1 {
				maps.Copy(common, s.Headers)
			}
			for k, v := range common {
				if got, ok := s.Headers[k]; !ok || got != v || strings.Contains(v, "$") || strings.Contains(v, "***") || strings.Contains(v, "[REDACTED") {
					delete(common, k)
				}
			}
		}
	}
	if n < 2 || len(common) == 0 {
		return
	}
	ir.CommonHeaders = common
	for _, f := range ir.Flows {
		for j := range f.Steps {
			s := &f.Steps[j]
			for k := range common {
				delete(s.Headers, k)
			}
			s.FieldHints = slices.DeleteFunc(s.FieldHints, func(h FieldHint) bool {
				k, ok := strings.CutPrefix(h.Field, "headers.")
				_, found := common[k]
				return ok && found
			})
		}
	}
}
