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
	InferSchemas             bool
}

type IR struct {
	IRVersion          string            `json:"ir_version" yaml:"ir_version"`
	TotalRequests      int               `json:"total_requests" yaml:"total_requests"`
	CommonHeaders      map[string]string `json:"common_headers,omitempty" yaml:"common_headers,omitempty"`
	Flows              []Flow            `json:"flows" yaml:"flows"`
	CoverageSummary    CoverageSummary   `json:"coverage_summary" yaml:"coverage_summary"`
	UncoveredEndpoints []string          `json:"uncovered_endpoints" yaml:"uncovered_endpoints"`
	schemasInferred    bool              `json:"-" yaml:"-"`
}
type Flow struct {
	Steps []Step `json:"steps" yaml:"steps"`
}
type Step struct {
	Index             int                 `json:"index" yaml:"index"`
	Method            string              `json:"method" yaml:"method"`
	Host              string              `json:"host" yaml:"host"`
	Path              string              `json:"path" yaml:"path"`
	DurationMS        float64             `json:"duration_ms" yaml:"duration_ms"`
	Repeated          int                 `json:"repeated,omitempty" yaml:"repeated,omitempty"`
	Suggestion        string              `json:"suggestion,omitempty" yaml:"suggestion,omitempty"`
	Headers           map[string]string   `json:"headers,omitempty" yaml:"headers,omitempty"`
	Query             map[string]any      `json:"query,omitempty" yaml:"query,omitempty"`
	JSON              any                 `json:"json,omitempty" yaml:"json,omitempty"`
	Form              map[string]any      `json:"form,omitempty" yaml:"form,omitempty"`
	Uploads           []Upload            `json:"uploads,omitempty" yaml:"uploads,omitempty"`
	Response          ResponseSummary     `json:"response_summary" yaml:"response_summary"`
	FieldHints        []FieldHint         `json:"field_hints,omitempty" yaml:"field_hints,omitempty"`
	MatchedSubcase    *Subcase            `json:"matched_subcase,omitempty" yaml:"matched_subcase,omitempty"`
	CoveredBy         []string            `json:"covered_by,omitempty" yaml:"covered_by,omitempty"`
	responseSchema    *fox.ResponseSchema `json:"-" yaml:"-"`
	responseSchemaErr error               `json:"-" yaml:"-"`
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
	rawURL, redirectURL          string
	headers, cookies, setCookies map[string]string
	rawHeaderValues              map[string][]string
	allReqHeaders                map[string][]string
	allRespHeaders               map[string][]string
	rawParamValues               map[string][]string
	rawRespParamValues           map[string][]string
	rawCookieValues              []string
	respHeaders                  map[string][]string
	query, form                  map[string]any
	body, response               any
	rawReqBody, rawReqMime       string
	rawRespBody, rawRespMime     string
	responseIsJSON               bool
	priorJSONResponses           []any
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

func decodeHarBodyText(b body) (string, error) {
	text := b.Text.raw
	if text == "" {
		return "", nil
	}
	if strings.EqualFold(b.Encoding, "base64") {
		trimmed := strings.TrimSpace(text)
		if trimmed == "" {
			return "", nil
		}
		data, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			data, err = base64.RawStdEncoding.DecodeString(trimmed)
		}
		if err != nil {
			compact := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
					return -1
				}
				return r
			}, trimmed)
			data, err = base64.StdEncoding.DecodeString(compact)
			if err != nil {
				data, err = base64.RawStdEncoding.DecodeString(compact)
			}
		}
		if err != nil {
			return "", errors.New("invalid HAR base64 encoding")
		}
		return string(data), nil
	}
	return text, nil
}

func parseContent(b body, response bool) any {
	v, _ := parseContentWithKind(b, response)
	return v
}

func parseContentWithKind(b body, response bool) (any, bool) {
	kind := strings.ToLower(b.MimeType)
	if kind != "" && !strings.Contains(kind, "json") && !strings.HasPrefix(kind, "text/") {
		return nil, false
	}
	text, err := decodeHarBodyText(b)
	if err != nil {
		return nil, false
	}
	if strings.TrimSpace(text) == "" || !json.Valid([]byte(text)) {
		if response && strings.HasPrefix(kind, "text/") && len(text) <= 4096 {
			return strings.TrimSpace(text), false
		}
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

func parseRawDelimitedQuery(rawQuery string) url.Values {
	out := url.Values{}
	if rawQuery == "" {
		return out
	}
	start := 0
	for i := 0; i <= len(rawQuery); i++ {
		isEnd := i == len(rawQuery)
		if !isEnd && rawQuery[i] != '&' && rawQuery[i] != ';' {
			continue
		}
		seg := rawQuery[start:i]
		if seg != "" {
			rawK, rawV, _ := strings.Cut(seg, "=")
			k, errK := url.QueryUnescape(rawK)
			if errK != nil {
				k = rawK
			}
			v, errV := url.QueryUnescape(rawV)
			if errV != nil {
				v = rawV
			}
			out.Add(k, v)
		}
		start = i + 1
	}
	return out
}

func recordRawParams(dst map[string][]string, v url.Values, pairs []pair) {
	for k, vs := range v {
		dst[k] = append(dst[k], vs...)
	}
	for _, p := range pairs {
		if p.FileName == "" {
			dst[p.Name] = append(dst[p.Name], p.Value)
		}
	}
}

func values(v url.Values, pairs []pair) map[string]any {
	merged := url.Values{}
	for k, vs := range v {
		merged[k] = slices.Clone(vs)
	}
	overrides := url.Values{}
	for _, p := range pairs {
		overrides.Add(p.Name, p.Value)
	}
	for k, ovs := range overrides {
		existing := merged[k]
		if len(existing) == 0 {
			merged[k] = slices.Clone(ovs)
			continue
		}
		counts := make(map[string]int, len(existing))
		for _, ev := range existing {
			counts[ev]++
		}
		seen := make(map[string]int, len(ovs))
		for _, ov := range ovs {
			seen[ov]++
			if seen[ov] > counts[ov] {
				existing = append(existing, ov)
			}
		}
		merged[k] = existing
	}
	out := map[string]any{}
	for k, vs := range merged {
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

func hasClosingBoundaryLine(s, boundary string) bool {
	target := "--" + boundary + "--"
	for line := range strings.Lines(s) {
		if strings.TrimRight(line, "\r\n \t") == target {
			return true
		}
	}
	return false
}

// A damaged Content-Disposition can still leave a recognizable form or
// matching delimiter lines. A misleading media type must not skip validation,
// while valid JSON, Markdown dividers, and SQL comments must never be misclassified.
func looksLikeHARMultipart(raw string) bool {
	if !strings.Contains(raw, "--") {
		return false
	}
	trimmed := strings.TrimSpace(raw)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		return false
	}
	offset := 0
	for line := range strings.Lines(raw) {
		offset += len(line)
		delim := strings.TrimRight(line, "\r\n \t")
		if len(delim) <= 2 || len(delim) > 258 || !strings.HasPrefix(delim, "--") || strings.HasSuffix(delim, "--") {
			continue
		}
		b := delim[2:]
		if b[0] == ' ' || b[0] == '\t' || strings.Trim(b, "-") == "" {
			continue
		}
		rest := raw[offset:]
		hdrBlock := rest
		hasBodySep := false
		if sep := strings.Index(rest, "\r\n\r\n"); sep >= 0 {
			hdrBlock = rest[:sep]
			hasBodySep = true
		} else if sep := strings.Index(rest, "\n\n"); sep >= 0 {
			hdrBlock = rest[:sep]
			hasBodySep = true
		}
		lowerHdr := strings.ToLower(hdrBlock)
		if strings.Contains(lowerHdr, "content-disposition:") || strings.Contains(lowerHdr, "content-type:") || strings.Contains(lowerHdr, "form-data;") {
			return true
		}
		if hasBodySep && hasClosingBoundaryLine(rest, b) {
			return true
		}
	}
	return false
}

func isOpaqueBinaryMediaType(kind string) bool {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || strings.Contains(kind, "svg") || strings.Contains(kind, "xml") || strings.Contains(kind, "json") || strings.Contains(kind, "html") || strings.Contains(kind, "text") {
		return false
	}
	return strings.HasPrefix(kind, "image/") || strings.HasPrefix(kind, "audio/") || strings.HasPrefix(kind, "video/") || kind == "application/octet-stream"
}

func canSkipOversizedBinaryResponse(e *entry) bool {
	t := e.Response.Content.Text
	if t.TextPrefix || (strings.EqualFold(e.Response.Content.Encoding, "base64") && t.Base64TextPrefix) {
		return false
	}
	checked := 0
	checkMT := func(mt string) bool {
		if strings.TrimSpace(mt) == "" {
			return true
		}
		checked++
		kind, _, err := mime.ParseMediaType(mt)
		return err == nil && isOpaqueBinaryMediaType(kind)
	}
	if !checkMT(e.Response.Content.MimeType) {
		return false
	}
	for _, h := range e.Response.Headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Type") && !checkMT(h.Value) {
			return false
		}
	}
	return checked > 0
}

func matchEntryTarget(rawMethod, rawURL string, opts Options) (*url.URL, string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || (opts.IncludeHost != "" && !hostMatch(opts.IncludeHost, u)) || hostMatch(opts.ExcludeHost, u) {
		return nil, "", false
	}
	method := strings.ToUpper(rawMethod)
	switch method {
	case "GET":
		switch strings.ToLower(path.Ext(u.Path)) {
		case ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ttf", ".ico", ".map", ".webp", ".avif", ".eot", ".otf", ".mjs":
			return nil, "", false
		}
	case "POST", "PUT", "PATCH", "DELETE", "HEAD":
	default:
		return nil, "", false
	}
	return u, method, true
}

// Validate target request and response bodies before producing any files.
// Streaming compaction can already have consumed the original MIME text,
// even if the capture labelled the request as text/plain.
func prepareHARBody(e *entry) error {
	b := &e.Request.PostData
	if b.Text.Oversized {
		return errors.New("HAR request exceeds secret scan limit")
	}
	if b.Text.Malformed || e.Response.Content.Text.Malformed {
		return errIncompleteMultipart
	}
	if err := prepareHARResponseBody(e); err != nil {
		return err
	}
	if b.MimeType == "" {
		for _, h := range e.Request.Headers {
			if strings.EqualFold(h.Name, "Content-Type") {
				b.MimeType = h.Value
			}
		}
	}
	kind, params, err := mime.ParseMediaType(b.MimeType)
	if b.Text.Boundary != "" {
		if expected := params["boundary"]; expected != "" && expected != b.Text.Boundary {
			return errIncompleteMultipart
		}
		return nil
	}
	raw, decErr := decodeHarBodyText(*b)
	if decErr != nil {
		return decErr
	}
	if strings.HasPrefix(kind, "multipart/") && (err != nil || (b.Text.raw != "" && raw == "")) {
		return errIncompleteMultipart
	}
	if raw == "" {
		// Standard HAR can represent a form solely as postData.params.
		return nil
	}
	if !strings.HasPrefix(kind, "multipart/") && !looksLikeHARMultipart(raw) {
		return nil
	}
	b.Text.parts, err = splitMultipartWithBoundary(strings.NewReader(raw), params["boundary"])
	return err
}

// prepareHARResponseBody applies the request-side multipart validation to the
// response body symmetrically, so multipart response fields can be harvested
// for secrets and identities before any record is emitted.
func prepareHARResponseBody(e *entry) error {
	rc := &e.Response.Content
	if rc.Text.Oversized {
		if !canSkipOversizedBinaryResponse(e) {
			return errors.New("HAR response exceeds secret scan limit")
		}
		// Opaque binary: no text to scan.
		return nil
	}
	if rc.MimeType == "" {
		for _, h := range e.Response.Headers {
			if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Type") {
				rc.MimeType = h.Value
			}
		}
	}
	rKind, rParams, rErr := mime.ParseMediaType(rc.MimeType)
	if rc.Text.Boundary != "" {
		if expected := rParams["boundary"]; expected != "" && expected != rc.Text.Boundary {
			return errIncompleteMultipart
		}
		return nil
	}
	respRaw, rDecErr := decodeHarBodyText(*rc)
	if rDecErr != nil {
		return rDecErr
	}
	isMultipart := strings.HasPrefix(rKind, "multipart/")
	if isMultipart && (rErr != nil || (rc.Text.raw != "" && respRaw == "")) {
		return errIncompleteMultipart
	}
	if respRaw == "" {
		return nil
	}
	// HTML/XML documents may quote multipart examples (e.g. inside <pre>).
	if !isMultipart && (strings.HasPrefix(strings.TrimSpace(respRaw), "<") || !looksLikeHARMultipart(respRaw)) {
		return nil
	}
	var err error
	rc.Text.parts, err = splitMultipartWithBoundary(strings.NewReader(respRaw), rParams["boundary"])
	return err
}

func parseEntry(e *entry, opts Options) *exchange {
	req := e.Request
	u, method, ok := matchEntryTarget(req.Method, req.URL, opts)
	if !ok {
		return nil
	}
	rawURLQuery := parseRawDelimitedQuery(u.RawQuery)
	rawParams := map[string][]string{}
	recordRawParams(rawParams, rawURLQuery, req.QueryString)
	x := &exchange{
		when:               parseTime(e.StartedDateTime),
		id:                 e.MetaData.ID,
		method:             method,
		host:               strings.ToLower(u.Host),
		path:               u.EscapedPath(),
		rawURL:             req.URL,
		redirectURL:        e.Response.RedirectURL,
		headers:            map[string]string{},
		rawHeaderValues:    map[string][]string{},
		allReqHeaders:      map[string][]string{},
		allRespHeaders:     map[string][]string{},
		rawParamValues:     rawParams,
		rawRespParamValues: map[string][]string{},
		cookies:            map[string]string{},
		setCookies:         map[string]string{},
		respHeaders:        map[string][]string{},
		status:             e.Response.Status,
		query:              values(rawURLQuery, req.QueryString),
	}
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
				x.rawCookieValues = append(x.rawCookieValues, c.Value)
				x.cookies[c.Name] = c.Value
			}
			continue
		}
		if k != "" {
			x.allReqHeaders[k] = append(x.allReqHeaders[k], h.Value)
		}
		if !noise(k) {
			x.rawHeaderValues[k] = append(x.rawHeaderValues[k], h.Value)
			x.headers[k] = h.Value
		}
	}
	for _, c := range req.Cookies {
		x.rawCookieValues = append(x.rawCookieValues, c.Value)
		x.cookies[c.Name] = c.Value
	}
	for _, h := range e.Response.Headers {
		k := http.CanonicalHeaderKey(strings.TrimSpace(h.Name))
		if strings.EqualFold(k, "Set-Cookie") {
			if c, err := http.ParseSetCookie(h.Value); err == nil {
				x.rawCookieValues = append(x.rawCookieValues, c.Value)
				x.setCookies[c.Name] = c.Value
			} else {
				for _, fb := range (&http.Response{Header: http.Header{"Set-Cookie": {h.Value}}}).Cookies() {
					x.rawCookieValues = append(x.rawCookieValues, fb.Value)
					x.setCookies[fb.Name] = fb.Value
				}
			}
			continue
		}
		if k != "" {
			x.allRespHeaders[k] = append(x.allRespHeaders[k], h.Value)
			if !noise(k) {
				x.respHeaders[k] = append(x.respHeaders[k], h.Value)
			}
		}
	}
	for _, c := range e.Response.Cookies {
		x.rawCookieValues = append(x.rawCookieValues, c.Value)
		x.setCookies[c.Name] = c.Value
	}
	b := req.PostData
	x.rawReqMime = b.MimeType
	x.rawReqBody, _ = decodeHarBodyText(b)
	x.rawRespMime = e.Response.Content.MimeType
	x.rawRespBody, _ = decodeHarBodyText(e.Response.Content)
	kind, _, _ := mime.ParseMediaType(b.MimeType)
	switch {
	case b.Text.Boundary != "" || kind == "multipart/form-data":
		delete(x.headers, "Content-Type")
		parts := b.Text.parts
		x.uploads = parts.Files
		x.form = map[string]any{}
		for k, v := range parts.Fields {
			x.form[k] = v
			if len(parts.RawFields[k]) == 0 {
				x.rawParamValues[k] = append(x.rawParamValues[k], v)
			}
		}
		for k, vs := range parts.RawFields {
			x.rawParamValues[k] = append(x.rawParamValues[k], vs...)
		}
		recordRawParams(x.rawParamValues, nil, b.Params)
		if len(parts.Files) == 0 && len(parts.Fields) == 0 {
			for _, p := range b.Params {
				if p.FileName != "" {
					x.uploads = append(x.uploads, Upload{p.Name, p.FileName, p.ContentType, int64(len(p.Value))})
				} else {
					x.form[p.Name] = p.Value
				}
			}
		}
	case kind == "application/x-www-form-urlencoded":
		vals := parseRawDelimitedQuery(b.Text.raw)
		recordRawParams(x.rawParamValues, vals, b.Params)
		x.form = values(vals, b.Params)
	default:
		recordRawParams(x.rawParamValues, nil, b.Params)
		x.body = parseContent(b, false)
		if kind != "" && x.headers["Content-Type"] != "" {
			x.headers["Content-Type"] = kind
		}
	}
	// Response multipart fields feed only secret/identity harvesting; they
	// never shape the request structure (x.form).
	rcParts := e.Response.Content.Text.parts
	for k, v := range rcParts.Fields {
		if len(rcParts.RawFields[k]) == 0 {
			x.rawRespParamValues[k] = append(x.rawRespParamValues[k], v)
		}
	}
	for k, vs := range rcParts.RawFields {
		x.rawRespParamValues[k] = append(x.rawRespParamValues[k], vs...)
	}
	recordRawParams(x.rawRespParamValues, nil, e.Response.Content.Params)
	x.response, x.responseIsJSON = parseContentWithKind(e.Response.Content, true)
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
	err = readEntries(src, func(e *entry) error {
		ir.TotalRequests++
		if _, _, ok := matchEntryTarget(e.Request.Method, e.Request.URL, opts); !ok {
			return nil
		}
		if err := prepareHARBody(e); err != nil {
			return err
		}
		if x := parseEntry(e, opts); x != nil {
			xs = append(xs, x)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	chronological(xs)
	credentials := observeCredentials(xs)
	identities := observeIdentityKeys(xs)
	var group []*exchange
	flush := func() {
		if len(group) > 0 {
			ir.Flows = append(ir.Flows, buildFlow(group, catalog, opts, credentials, identities))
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
				if opts.InferSchemas {
					// Transfer accumulated polling responses in O(1) amortized time only when schema inference is enabled.
					prior := last.priorJSONResponses
					last.priorJSONResponses = nil
					if last.responseIsJSON {
						prior = append(prior, last.response)
					}
					x.priorJSONResponses = prior
				}
				group[n-1] = x
				continue
			}
		}
		group = append(group, x)
	}
	flush()
	ir.schemasInferred = opts.InferSchemas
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
