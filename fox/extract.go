package fox

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/tidwall/gjson"
)

var errExtractNotFound = errors.New("extraction target not found")

func validateJSONPathSelectorSyntax(expr string) error {
	p := strings.TrimSpace(expr)
	if p == "" {
		return fmt.Errorf("empty JSONPath selector")
	}
	var quote byte
	inBracket := false
	escaped := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if inBracket {
			switch c {
			case '\'', '"':
				quote = c
			case ']':
				inBracket = false
			case '[':
				return fmt.Errorf("nested '[' inside JSONPath bracket in %q", expr)
			}
			continue
		}
		switch c {
		case '[':
			inBracket = true
		case ']':
			return fmt.Errorf("unmatched ']' in JSONPath %q", expr)
		}
	}
	if quote != 0 || inBracket {
		return fmt.Errorf("unclosed bracket or quote in JSONPath %q", expr)
	}
	return nil
}

type extractionKind string

const (
	extractJSONPath   extractionKind = "jsonpath"
	extractHeader     extractionKind = "header"
	extractCookie     extractionKind = "cookie"
	extractStatusCode extractionKind = "status_code"
	extractVarExpr    extractionKind = "varexpr"
	extractAIScore    extractionKind = "ai_score"
	extractAIDecision extractionKind = "ai_decision"
	extractAIReason   extractionKind = "ai_reason"
)

type extractionRule struct {
	kind       extractionKind
	expr       string
	valExpr    any
	varName    string
	optional   bool
	hasDefault bool
	defaultVal any
}

// ExtractBuilder chains response extraction rules onto a RequestStep.
type ExtractBuilder struct {
	s *stepSpec
}

func (e *ExtractBuilder) Name() string    { return e.s.name }
func (e *ExtractBuilder) Type() StepType  { return StepTypeRequest }
func (e *ExtractBuilder) spec() *stepSpec { return e.s }

// WithJSONPath extracts a value from the JSON response body using JSONPath
// (e.g. "$.data.token" or "body.data.token") and binds it to varName.
func (e *ExtractBuilder) WithJSONPath(path, varName string) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{kind: extractJSONPath, expr: path, varName: varName})
	return e
}

// WithJmesPath is an HttpRunner v5-compatible alias for WithJSONPath.
func (e *ExtractBuilder) WithJmesPath(path, varName string) *ExtractBuilder {
	return e.WithJSONPath(path, varName)
}

// WithHeader extracts a response header value into varName.
func (e *ExtractBuilder) WithHeader(headerName, varName string) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{kind: extractHeader, expr: headerName, varName: varName})
	return e
}

// WithCookie extracts a response or active session cookie value into varName.
func (e *ExtractBuilder) WithCookie(cookieName, varName string) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{kind: extractCookie, expr: cookieName, varName: varName})
	return e
}

// WithStatusCode extracts the HTTP status code into varName.
func (e *ExtractBuilder) WithStatusCode(varName string) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{kind: extractStatusCode, expr: "status_code", varName: varName})
	return e
}

// WithOptionalJSONPath extracts a value from the JSON response body if present and
// non-null; if missing or null, binds defaultVal (or "" when omitted) without failing.
func (e *ExtractBuilder) WithOptionalJSONPath(path, varName string, defaultVal ...any) *ExtractBuilder {
	def := any("")
	if len(defaultVal) > 0 {
		def = defaultVal[0]
	}
	e.s.extractions = append(e.s.extractions, extractionRule{
		kind:       extractJSONPath,
		expr:       path,
		varName:    varName,
		optional:   true,
		hasDefault: true,
		defaultVal: def,
	})
	return e
}

// Optional marks the immediately preceding extraction rule on this ExtractBuilder as
// optional, binding defaultVal (or "") when that selector is absent or JSON null instead
// of failing the step with ErrExtract.
func (e *ExtractBuilder) Optional(defaultVal ...any) *ExtractBuilder {
	if len(e.s.extractions) == 0 {
		e.s.configErr = newFoxErrf(ErrConfig, e.s.name, "step %q: Extract().Optional() must follow an extraction rule", e.s.name)
		return e
	}
	def := any("")
	if len(defaultVal) > 0 {
		def = deepCloneValue(defaultVal[0])
	}
	last := len(e.s.extractions) - 1
	e.s.extractions[last].optional = true
	e.s.extractions[last].hasDefault = true
	e.s.extractions[last].defaultVal = def
	return e
}

// WithVar evaluates expr against the active variable scope (including step-local
// variables such as computed deviceIds) and promotes it into varName in session scope.
func (e *ExtractBuilder) WithVar(varName string, expr any) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{
		kind:    extractVarExpr,
		expr:    fmt.Sprint(expr),
		valExpr: expr,
		varName: varName,
	})
	return e
}

// WithAIScore extracts the deterministic 0..100 integer score computed in Go from an
// AI Judge chat-completions HTTP response (clamping M1..M4 sub-metrics and applying
// hard Veto ceilings <= 39). When the AI step is disabled/omitted, varName defaults to "".
func (e *ExtractBuilder) WithAIScore(varName string) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{
		kind:       extractAIScore,
		expr:       "ai_score",
		varName:    varName,
		hasDefault: true,
		defaultVal: "",
	})
	return e
}

// WithAIDecision extracts the normalized 4-layer risk-control decision label
// ("pass" | "review" | "fail" | "blocked") from an AI Judge HTTP response.
// When the AI step is disabled/omitted, varName defaults to "".
func (e *ExtractBuilder) WithAIDecision(varName string) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{
		kind:       extractAIDecision,
		expr:       "ai_decision",
		varName:    varName,
		hasDefault: true,
		defaultVal: "",
	})
	return e
}

// WithAIReason extracts the concise judge explanation string from an AI Judge HTTP response.
// When the AI step is disabled/omitted, varName defaults to "".
func (e *ExtractBuilder) WithAIReason(varName string) *ExtractBuilder {
	e.s.extractions = append(e.s.extractions, extractionRule{
		kind:       extractAIReason,
		expr:       "ai_reason",
		varName:    varName,
		hasDefault: true,
		defaultVal: "",
	})
	return e
}

// When attaches an `if` condition (`If Controller`) to this step.
func (e *ExtractBuilder) When(cond WhenCondition) *ExtractBuilder {
	e.s.when = cond
	return e
}

// OmitWhenSkipped silently omits this step from CaseReport.Steps and HTML/JSON reports
// when its `When(...)` condition evaluates to false.
func (e *ExtractBuilder) OmitWhenSkipped() *ExtractBuilder {
	e.s.omitOnSkip = true
	return e
}

// SinkTo attaches one or more FileSinks (`Flexible File Writer`) executed after this step.
func (e *ExtractBuilder) SinkTo(sinks ...FileSink) *ExtractBuilder {
	for _, sk := range sinks {
		if sk != nil {
			e.s.sinks = append(e.s.sinks, sk)
		}
	}
	return e
}

// Validate transitions from extraction to response assertions.
func (e *ExtractBuilder) Validate() *ValidateBuilder {
	return &ValidateBuilder{s: e.s}
}

// TeardownHook registers a post-step hook.
func (e *ExtractBuilder) TeardownHook(fn HookFunc) *ExtractBuilder {
	if fn != nil {
		e.s.teardownHooks = append(e.s.teardownHooks, fn)
	}
	return e
}

// WithParameters drives this step across multiple parameter rows.
func (e *ExtractBuilder) WithParameters(params any) *ExtractBuilder {
	e.s.rawParameters = params
	e.s.hasParameters = true
	return e
}

// ContinueOnError continues executing remaining parameter rows (and subsequent
// steps in the case) even if an assertion or extraction fails.
func (e *ExtractBuilder) ContinueOnError() *ExtractBuilder {
	e.s.continueOnError = true
	return e
}

// HTTPResponse captures the observed HTTP response for extraction, validation,
// hooks, and reporting. Parsed JSON state is lazily cached across extractions and assertions.
type HTTPResponse struct {
	StatusCode int
	Proto      string
	Headers    http.Header
	Cookies    map[string]string
	Body       []byte
	DurationMs int64

	jsonOnce           sync.Once
	jsonValid          bool
	jsonParsed         gjson.Result
	aiOnce             sync.Once
	aiEval             *aiJudgeEvaluation
	aiErr              error
	aiThresholdExpr    any
	hasAIThresholdExpr bool
	aiThresholdOnce    sync.Once
	aiThreshold        int
	aiThresholdValid   bool
	scope              *varScope
}

func (r *HTTPResponse) effectiveAIPassThreshold() (int, bool) {
	if r == nil || !r.hasAIThresholdExpr {
		return defaultAIPassThreshold, false
	}
	r.aiThresholdOnce.Do(func() {
		expected := r.aiThresholdExpr
		if r.scope != nil {
			ev, err := r.scope.evalValue(expected)
			if err != nil {
				return
			}
			expected = ev
		}
		r.aiThreshold, r.aiThresholdValid = parseAIScoreThreshold(expected)
	})
	if !r.aiThresholdValid {
		return defaultAIPassThreshold, false
	}
	return r.aiThreshold, true
}

func (r *HTTPResponse) parsedAIJudge() (*aiJudgeEvaluation, error) {
	if r == nil {
		return nil, fmt.Errorf("nil HTTP response")
	}
	r.aiOnce.Do(func() {
		r.aiEval, r.aiErr = parseAndScoreAIJudgeResponse(r)
	})
	return r.aiEval, r.aiErr
}

func (r *HTTPResponse) parsedJSON() (gjson.Result, bool) {
	if r == nil {
		return gjson.Result{}, false
	}
	r.jsonOnce.Do(func() {
		if len(r.Body) > 0 && gjson.ValidBytes(r.Body) {
			r.jsonValid = true
			r.jsonParsed = gjson.ParseBytes(r.Body)
		}
	})
	return r.jsonParsed, r.jsonValid
}

// orderAIExtractions delays decisions until threshold inputs are staged.
// Values derived from a decision must stay after it, including transitive
// dependencies. Other extractions retain their original relative order.
func orderAIExtractions(rules []extractionRule) []extractionRule {
	deferred := make(map[string]bool)
	for _, rule := range rules {
		if rule.kind == extractAIDecision {
			deferred[rule.varName] = true
		}
	}
	if len(deferred) == 0 {
		return rules
	}
	ordered := make([]extractionRule, 0, len(rules))
	var late []extractionRule
	for _, rule := range rules {
		if rule.kind == extractVarExpr {
			for _, ref := range extractBareVarRefs(rule.expr) {
				if deferred[ref] {
					deferred[rule.varName] = true
					break
				}
			}
		}
		if deferred[rule.varName] {
			late = append(late, rule)
		} else {
			ordered = append(ordered, rule)
		}
	}
	return append(ordered, late...)
}

func evaluateExtraction(rule extractionRule, resp *HTTPResponse) (any, string, error) {
	if rule.varName == "" {
		return nil, "", fmt.Errorf("extraction variable name must not be empty")
	}
	switch rule.kind {
	case extractStatusCode:
		return resp.StatusCode, "number", nil
	case extractHeader:
		val := resp.Headers.Get(rule.expr)
		if val == "" && len(resp.Headers.Values(rule.expr)) == 0 {
			return nil, "", fmt.Errorf("%w: response header %q not found", errExtractNotFound, rule.expr)
		}
		return val, "string", nil
	case extractCookie:
		if resp.Cookies != nil {
			if val, ok := resp.Cookies[rule.expr]; ok {
				return val, "string", nil
			}
		}
		return nil, "", fmt.Errorf("%w: cookie %q not found in response or session jar", errExtractNotFound, rule.expr)
	case extractVarExpr:
		if resp != nil && resp.scope != nil {
			val, err := resp.scope.evalValue(rule.valExpr)
			if err != nil {
				return nil, "", err
			}
			if rule.optional && val == nil {
				def := any("")
				if rule.hasDefault {
					def = deepCloneValue(rule.defaultVal)
				}
				return def, valueTypeName(def), nil
			}
			return val, valueTypeName(val), nil
		}
		return rule.valExpr, valueTypeName(rule.valExpr), nil
	case extractAIScore:
		ev, err := resp.parsedAIJudge()
		if err != nil {
			return nil, "", err
		}
		return ev.TotalScore, "number", nil
	case extractAIDecision:
		ev, err := resp.parsedAIJudge()
		if err != nil {
			return nil, "", err
		}
		th, hasTh := resp.effectiveAIPassThreshold()
		return ev.decisionForThreshold(th, hasTh), "string", nil
	case extractAIReason:
		ev, err := resp.parsedAIJudge()
		if err != nil {
			return nil, "", err
		}
		return ev.Reason, "string", nil
	case extractJSONPath:
		if err := validateJSONPathSelectorSyntax(rule.expr); err != nil {
			return nil, "", err
		}
		root, ok := resp.parsedJSON()
		if !ok {
			return nil, "", fmt.Errorf("response body is not valid JSON for path %q", rule.expr)
		}
		gpath := jsonPathToGJSON(rule.expr, true)
		var res gjson.Result
		if gpath == "@this" {
			res = root
		} else {
			res = root.Get(gpath)
		}
		if !res.Exists() {
			return nil, "", fmt.Errorf("%w: json path %q not found in response", errExtractNotFound, rule.expr)
		}
		if rule.optional && res.Type == gjson.Null {
			def := any("")
			if rule.hasDefault {
				def = deepCloneValue(rule.defaultVal)
			}
			return def, valueTypeName(def), nil
		}
		val, err := decodeGJSONResult(res)
		if err != nil {
			return nil, "", err
		}
		return val, valueTypeName(val), nil
	default:
		return nil, "", fmt.Errorf("unsupported extraction kind %q", rule.kind)
	}
}

func selectResponseCheck(check string, resp *HTTPResponse) (any, bool, error) {
	c := strings.TrimSpace(check)
	switch {
	case c == "status_code":
		return resp.StatusCode, true, nil
	case c == "response_time_ms":
		return resp.DurationMs, true, nil
	case c == "body":
		if root, ok := resp.parsedJSON(); ok {
			v, err := decodeGJSONResult(root)
			return v, true, err
		}
		return string(resp.Body), true, nil
	case strings.HasPrefix(c, "headers."):
		name := strings.TrimPrefix(c, "headers.")
		vals := resp.Headers.Values(name)
		if len(vals) == 0 {
			return nil, false, nil
		}
		if len(vals) == 1 {
			return vals[0], true, nil
		}
		out := make([]any, len(vals))
		for i, v := range vals {
			out[i] = v
		}
		return out, true, nil
	case strings.HasPrefix(c, "header:"):
		name := strings.TrimPrefix(c, "header:")
		vals := resp.Headers.Values(name)
		if len(vals) == 0 {
			return nil, false, nil
		}
		return vals[0], true, nil
	case c == "cookies":
		out := make(map[string]any, len(resp.Cookies))
		for k, v := range resp.Cookies {
			out[k] = v
		}
		return out, true, nil
	case strings.HasPrefix(c, "cookies."):
		name := strings.TrimPrefix(c, "cookies.")
		if resp.Cookies == nil {
			return nil, false, nil
		}
		val, ok := resp.Cookies[name]
		if !ok {
			return nil, false, nil
		}
		return val, true, nil
	case strings.HasPrefix(c, "cookie:"):
		name := strings.TrimPrefix(c, "cookie:")
		if resp.Cookies == nil {
			return nil, false, nil
		}
		val, ok := resp.Cookies[name]
		if !ok {
			return nil, false, nil
		}
		return val, true, nil
	default:
		root, ok := resp.parsedJSON()
		if !ok {
			return nil, false, fmt.Errorf("response body is not valid JSON for selector %q", check)
		}
		gpath := jsonPathToGJSON(c, true)
		var res gjson.Result
		if gpath == "@this" {
			res = root
		} else {
			res = root.Get(gpath)
		}
		if !res.Exists() {
			return nil, false, nil
		}
		val, err := decodeGJSONResult(res)
		return val, true, err
	}
}
