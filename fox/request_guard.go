package fox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// A guard lives only while building one request. Inspect source literals,
// never re-tokenize values returned by a lookup (including response data).
type requestGuard struct{ warnings map[string]bool }

var unresolvedPath = regexp.MustCompile(`\$(?:\.[A-Za-z_][A-Za-z_0-9]*|\[(?:\d+|'[^']+'|"[^"]+")\])+`)
var placeholderName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9.]*$`)

func (g *requestGuard) warn(loc, token string) {
	if len(g.warnings) >= 64 {
		return
	}
	if g.warnings == nil {
		g.warnings = make(map[string]bool)
	}
	if field, ok := strings.CutPrefix(loc, "request body."); ok {
		loc = fmt.Sprintf("request body field %q", field)
	}
	g.warnings[fmt.Sprintf("[unresolved-var] %s contains unexpanded placeholder %q", loc, token)] = true
}

// Evaluated fields may still have literal inline JSONPaths. Bare JSONPaths
// are lookups. Escapes and complete expression spans are never scanned again.
func (g *requestGuard) check(loc, src string, evaluated bool) {
	if g == nil || !strings.Contains(src, "$") {
		return
	}
	if evaluated && isRawJSONLookupExpr(strings.TrimSpace(src)) {
		return
	}
	paths := func(s string) {
		for _, p := range unresolvedPath.FindAllString(s, 64) {
			if strings.ContainsAny(p, "'\"") {
				p = "$[...]"
			}
			g.warn(loc, p)
		}
	}
	last := 0
	for _, tok := range scanExprTokens(src) {
		paths(src[last:tok.start])
		last = tok.end
		if evaluated || tok.isLiteral || tok.inner == "" {
			continue
		}
		name := src[tok.start:tok.end]
		if fn, _, ok := strings.Cut(tok.inner, "("); ok && placeholderName.MatchString(fn) {
			if tok.inner == fn+"()" {
				name = "${" + fn + "()}"
			} else {
				name = "${" + fn + "(...)}"
			}
		} else if !placeholderName.MatchString(tok.inner) {
			name = "${...}"
		}
		g.warn(loc, name)
	}
	paths(src[last:])
}

func (g *requestGuard) emit(r *Runner, red *Redactor, rep *StepReport) {
	var messages []string
	for w := range g.warnings {
		messages = append(messages, red.scrubLogText(w))
	}
	sort.Strings(messages)
	for _, w := range messages {
		rep.Warnings = append(rep.Warnings, w)
		r.logRedactedf(red, "    [WARN] %s\n", w)
	}
}

func (g *requestGuard) rawBody(body []byte) {
	if !bytes.Contains(body, []byte("$")) || !utf8.Valid(body) {
		return
	}
	var data any
	if json.Unmarshal(body, &data) == nil {
		g.container("request body", reflect.ValueOf(data), 0)
	} else {
		g.check("request body", string(body), false)
	}
}

func (g *requestGuard) url(raw string) {
	if g == nil {
		return
	}
	if strings.Contains(raw, "%24") {
		// Ordinary dollars are handled by evalString. Inspect only encoded ones.
		literal := strings.ReplaceAll(raw, "$", "$$")
		if decoded, err := url.PathUnescape(literal); err == nil {
			g.check("request URL", decoded, false)
		}
	}
	g.check("request URL", raw, true)
}

// Walk the acyclic, opaque Go types that evalValueVisited deliberately
// leaves alone. Do not call user-defined MarshalJSON or String methods.
func (g *requestGuard) container(path string, v reflect.Value, depth int) {
	if g == nil || depth > 64 || len(g.warnings) >= 64 {
		return
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		g.container(path, v.Elem(), depth+1)
	case reflect.String:
		g.check(path, v.String(), false)
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			g.container(path+"."+name, v.Field(i), depth+1)
		}
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			it := v.MapRange()
			for it.Next() {
				g.container(path+"[*]", it.Value(), depth+1)
			}
			return
		}
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		for _, k := range keys {
			g.check(path+" key", k.String(), false)
			g.container(path+"."+k.String(), v.MapIndex(k), depth+1)
		}
	case reflect.Array, reflect.Slice:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			if path == "request body" {
				g.rawBody(v.Bytes())
			} else if v.Type() == reflect.TypeOf(json.RawMessage{}) {
				g.check(path, string(v.Bytes()), false)
			}
			return
		}
		for i := 0; i < v.Len(); i++ {
			g.container(fmt.Sprintf("%s[%d]", path, i), v.Index(i), depth+1)
		}
	}
}

// crossOriginRedirectSafeHeaders lists the only request headers forwarded when a
// redirect leaves the original origin (unless PreserveRedirectHeaders is set).
var crossOriginRedirectSafeHeaders = map[string]bool{
	"Accept":           true,
	"Accept-Charset":   true,
	"Accept-Encoding":  true,
	"Accept-Language":  true,
	"Cache-Control":    true,
	"Content-Language": true,
	"Content-Type":     true,
	"Pragma":           true,
	"User-Agent":       true,
	// Tracing context is designed to cross service boundaries.
	"Traceparent":      true,
	"Tracestate":       true,
	"X-Request-Id":     true,
	"X-Trace-Id":       true,
	"X-Correlation-Id": true,
}

// stripDowngradedBodyHeaders removes body-describing headers when a 301/302/303
// redirect has turned the request into a body-less GET or HEAD (fetch spec).
// net/http only does this itself from Go 1.25; fox supports Go 1.24.
func stripDowngradedBodyHeaders(req *http.Request, via []*http.Request) {
	if len(via) == 0 || req.Method == via[len(via)-1].Method {
		return
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return
	}
	if req.Body != nil && req.Body != http.NoBody {
		return
	}
	for _, h := range []string{"Content-Type", "Content-Encoding", "Content-Language", "Content-Location"} {
		req.Header.Del(h)
	}
}
