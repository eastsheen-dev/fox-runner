package fox

import (
	"maps"
	"net/http"
	"sort"
	"strings"
	"time"
)

// StepType identifies the kind of step in a TestCase.
type StepType string

const (
	StepTypeRequest  StepType = "request"
	StepTypeTestCase StepType = "testcase"
	StepTypeDynamic  StepType = "dynamic"
)

// DynamicContext gives a DynamicStepsFunc read-only access to resolved case
// variables (step > session > platform > config) so business cases can build
// variable-length step loops at runtime (e.g. iterating over an earlier HTTP response).
type DynamicContext struct {
	scope *varScope
}

// Get returns a deep-cloned variable value from the active case scope so
// DynamicSteps callbacks cannot mutate shared container state in place.
func (d *DynamicContext) Get(name string) (any, bool) {
	if d == nil || d.scope == nil {
		return nil, false
	}
	v, ok := d.scope.lookupVar(name)
	if !ok {
		return nil, false
	}
	return deepCloneValue(v), true
}

// GetString returns a variable formatted as string (empty if absent).
func (d *DynamicContext) GetString(name string) string {
	v, ok := d.Get(name)
	if !ok {
		return ""
	}
	return formatScalar(v)
}

// DynamicStepsFunc builds zero or more child steps at runtime based on earlier outputs.
type DynamicStepsFunc func(ctx *DynamicContext) ([]IStep, error)

// IStep is implemented by all executable step builders (RequestStep,
// ExtractBuilder, ValidateBuilder, RefCaseStep).
type IStep interface {
	Name() string
	Type() StepType
	spec() *stepSpec
}

// HookContext gives SetupHook / TeardownHook controlled access to the active
// step variables, read-only access to the full variable scope (including
// staged extractions/exports during TeardownHook before session commit), and
// (for TeardownHook) the observed HTTP response.
type HookContext struct {
	StepName      string
	Vars          map[string]any
	Response      *HTTPResponse
	scope         *varScope
	stagedSession []stagedExtract
}

// SetSessionVar queues a variable update to be committed into the active case
// session scope when the current step succeeds.
func (h *HookContext) SetSessionVar(name string, val any) {
	if h == nil || strings.TrimSpace(name) == "" {
		return
	}
	cp := deepCloneValue(val)
	h.stagedSession = append(h.stagedSession, stagedExtract{name: name, val: cp})
	if h.scope != nil && h.scope.stagedSession != nil {
		h.scope.stagedSession[name] = cp
	}
}

// Get looks up a variable using step > stagedSession > session > platform > config
// precedence and returns a defensive copy of container values.
func (h *HookContext) Get(name string) (any, bool) {
	if h == nil {
		return nil, false
	}
	if h.Vars != nil {
		if v, ok := h.Vars[name]; ok {
			return deepCloneValue(v), true
		}
	}
	if h.scope == nil {
		return nil, false
	}
	v, ok := h.scope.lookupVar(name)
	if !ok {
		return nil, false
	}
	return deepCloneValue(v), true
}

// GetString formats the looked-up variable as string (empty if absent).
func (h *HookContext) GetString(name string) string {
	v, ok := h.Get(name)
	if !ok {
		return ""
	}
	return formatScalar(v)
}

// HookFunc is a callback executed before (SetupHook) or after (TeardownHook) a step.
type HookFunc func(ctx *HookContext) error

// UploadPart describes one multipart/form-data file part.
// Set FilePath to load a file from disk (supports Scheme A data/ lookup and $var),
// or set Data + UseData (or call WithUploadBytes) for in-memory binary payloads.
type UploadPart struct {
	Field       string
	FilePath    string
	FileName    string
	ContentType string
	Data        []byte
	UseData     bool
}

type headerOpKind uint8

const (
	headerOpSet headerOpKind = iota
	headerOpPatch
	headerOpDelete
)

type headerOp struct {
	kind  headerOpKind
	key   string
	value string
	raw   any
}

type stepSpec struct {
	name          string
	literalName   bool
	stepType      StepType
	sessionVars   map[string]any
	variables     map[string]any
	setupHooks    []HookFunc
	teardownHooks []HookFunc

	// HTTP request step fields
	method                  string
	url                     string
	headerOps               []headerOp
	cookies                 map[string]string
	params                  map[string]any
	jsonBody                any
	hasJSONBody             bool
	jsonFile                string
	jsonOverrides           map[string]any
	formFields              map[string]any
	hasForm                 bool
	uploadParts             []UploadPart
	rawBody                 []byte
	hasRawBody              bool
	bodyFile                string
	contentType             string
	timeout                 time.Duration
	idempotent              bool
	freshConn               bool
	followRedirects         *bool
	preserveRedirectHeaders *bool
	loop                    *LoopPolicy
	aiProvider              string
	aiJudge                 *AIJudge
	extractions             []extractionRule
	validators              []validatorRule
	customAsserts           []CustomAssertFunc

	// RefCase step fields
	refCase    ITestCase
	exportVars []string

	// Dynamic & parameterized step fields
	when            WhenCondition
	omitOnSkip      bool
	sinks           []FileSink
	literalRowVars  map[string]any
	dynamicFn       DynamicStepsFunc
	rawParameters   any
	hasParameters   bool
	continueOnError bool
	alwaysRun       bool
	isolateChildren bool
	configErr       error
}

// forParameterRow gives preflight and execution the same local frame. A
// literal cell wins over a step variable without re-evaluating its contents.
func (sp *stepSpec) forParameterRow(row ParameterRow) stepSpec {
	child := *sp
	child.hasParameters = false
	child.rawParameters = nil
	child.continueOnError = false
	child.variables = make(map[string]any, len(sp.variables)+len(row.Vars))
	maps.Copy(child.variables, sp.variables)
	if row.Literal {
		child.literalRowVars = make(map[string]any, len(sp.literalRowVars)+len(row.Vars))
		maps.Copy(child.literalRowVars, sp.literalRowVars)
		maps.Copy(child.literalRowVars, row.Vars)
		for name := range row.Vars {
			delete(child.variables, name)
		}
	} else {
		maps.Copy(child.variables, row.Vars)
	}
	return child
}

// StepBuilder starts constructing a named step.
type StepBuilder struct {
	s *stepSpec
}

// NewStep creates a new step builder with the given descriptive name.
func NewStep(name string) *StepBuilder {
	return &StepBuilder{
		s: &stepSpec{
			name:      name,
			variables: make(map[string]any),
			params:    make(map[string]any),
		},
	}
}

func (b *StepBuilder) withSessionVariables(vars map[string]any) *StepBuilder {
	if len(vars) == 0 {
		return b
	}
	if b.s.sessionVars == nil {
		b.s.sessionVars = make(map[string]any, len(vars))
	}
	for k, v := range vars {
		b.s.sessionVars[k] = v
	}
	return b
}

// WithVariables binds step-local variables (highest precedence in variable resolution).
func (b *StepBuilder) WithVariables(vars map[string]any) *StepBuilder {
	for k, v := range vars {
		b.s.variables[k] = v
	}
	return b
}

// WithParameters drives this single step across multiple parameter rows without
// repeating earlier steps (such as login).
func (b *StepBuilder) WithParameters(params any) *StepBuilder {
	b.s.rawParameters = params
	b.s.hasParameters = true
	return b
}

// When attaches an `if` condition (`If Controller`) to this sub-case step.
func (c *RefCaseStep) When(cond WhenCondition) *RefCaseStep {
	c.s.when = cond
	return c
}

// OmitWhenSkipped silently omits this sub-case step from CaseReport.Steps and HTML/JSON
// reports when its `When(...)` condition evaluates to false (zero `[SKIP]` noise).
func (c *RefCaseStep) OmitWhenSkipped() *RefCaseStep {
	c.s.omitOnSkip = true
	return c
}

// SinkTo attaches one or more FileSinks (`Flexible File Writer`) executed after this sub-case step.
func (c *RefCaseStep) SinkTo(sinks ...FileSink) *RefCaseStep {
	for _, sk := range sinks {
		if sk != nil {
			c.s.sinks = append(c.s.sinks, sk)
		}
	}
	return c
}

// ContinueOnError continues executing remaining parameter rows (and subsequent
// steps in the case) even if an assertion or request fails, while still failing
// the overall step and case.
func (b *StepBuilder) ContinueOnError() *StepBuilder {
	b.s.continueOnError = true
	return b
}

// AlwaysRun keeps this step eligible after an earlier failure. Its When
// condition, environment gates and context cancellation still apply.
func (b *StepBuilder) AlwaysRun() *StepBuilder {
	b.s.alwaysRun = true
	return b
}

// When attaches an `if` condition (`If Controller`) to this step. When cond evaluates
// to false, the step is marked `skipped` without executing or failing.
func (b *StepBuilder) When(cond WhenCondition) *StepBuilder {
	b.s.when = cond
	return b
}

// OmitWhenSkipped silently omits this step from CaseReport.Steps and HTML/JSON reports
// when its `When(...)` condition evaluates to false (zero `[SKIP]` rows).
func (b *StepBuilder) OmitWhenSkipped() *StepBuilder {
	b.s.omitOnSkip = true
	return b
}

// UseAI binds this HTTP step to a named AI provider under `ai_providers.<provider>`
// in `config/{env}/config.json` (e.g. `UseAI("deepseek")`), isolating its base URL,
// bearer credentials, and cookies from the business API under test. When AI evaluation
// is disabled (`ai_providers.enabled: false` and `--var aiJudge=true` is not set), the
// step is silently omitted from execution and reports without producing `[SKIP]` noise.
func (b *StepBuilder) UseAI(provider string) *StepBuilder {
	p := strings.TrimSpace(provider)
	if p == "" && b.s.configErr == nil {
		b.s.configErr = newFoxErrf(ErrConfig, b.s.name, "step %q: UseAI provider name must not be empty", b.s.name)
	}
	b.s.aiProvider = p
	b.s.omitOnSkip = true
	return b
}

// SinkTo attaches one or more FileSinks (`Flexible File Writer`) executed after this step.
func (b *StepBuilder) SinkTo(sinks ...FileSink) *StepBuilder {
	for _, sk := range sinks {
		if sk != nil {
			b.s.sinks = append(b.s.sinks, sk)
		}
	}
	return b
}

// SetupHook registers a hook executed before this step runs.
func (b *StepBuilder) SetupHook(fn HookFunc) *StepBuilder {
	if fn != nil {
		b.s.setupHooks = append(b.s.setupHooks, fn)
	}
	return b
}

// TeardownHook registers a hook executed after this step finishes.
func (b *StepBuilder) TeardownHook(fn HookFunc) *StepBuilder {
	if fn != nil {
		b.s.teardownHooks = append(b.s.teardownHooks, fn)
	}
	return b
}

func (b *StepBuilder) request(method, path string) *RequestStep {
	b.s.stepType = StepTypeRequest
	b.s.method = method
	b.s.url = path
	return &RequestStep{s: b.s}
}

// GET configures an HTTP GET request step.
func (b *StepBuilder) GET(url string) *RequestStep { return b.request(http.MethodGet, url) }

// POST configures an HTTP POST request step.
func (b *StepBuilder) POST(url string) *RequestStep { return b.request(http.MethodPost, url) }

// PUT configures an HTTP PUT request step.
func (b *StepBuilder) PUT(url string) *RequestStep { return b.request(http.MethodPut, url) }

// DELETE configures an HTTP DELETE request step.
func (b *StepBuilder) DELETE(url string) *RequestStep { return b.request(http.MethodDelete, url) }

// PATCH configures an HTTP PATCH request step.
func (b *StepBuilder) PATCH(url string) *RequestStep { return b.request(http.MethodPatch, url) }

// HEAD configures an HTTP HEAD request step.
func (b *StepBuilder) HEAD(url string) *RequestStep { return b.request(http.MethodHead, url) }

// OPTIONS configures an HTTP OPTIONS request step.
func (b *StepBuilder) OPTIONS(url string) *RequestStep { return b.request(http.MethodOptions, url) }

// CallRefCase invokes a reusable sub-TestCase as a step.
func (b *StepBuilder) CallRefCase(tc ITestCase) *RefCaseStep {
	if b.s.aiProvider != "" && b.s.configErr == nil {
		b.s.configErr = newFoxErrf(ErrConfig, b.s.name, "step %q: cannot combine UseAI with CallRefCase", b.s.name)
	}
	b.s.stepType = StepTypeTestCase
	b.s.refCase = tc
	return &RefCaseStep{s: b.s}
}

// DynamicSteps builds and executes child steps dynamically at runtime based on
// variables extracted by previous steps.
func (b *StepBuilder) DynamicSteps(fn DynamicStepsFunc) *DynamicStep {
	if b.s.aiProvider != "" && b.s.configErr == nil {
		b.s.configErr = newFoxErrf(ErrConfig, b.s.name, "step %q: cannot combine UseAI with DynamicSteps", b.s.name)
	}
	b.s.stepType = StepTypeDynamic
	b.s.dynamicFn = fn
	return &DynamicStep{s: b.s}
}

// RequestStep configures an HTTP request and transitions into Extract/Validate.
type RequestStep struct {
	s *stepSpec
}

func (r *RequestStep) Name() string    { return r.s.name }
func (r *RequestStep) Type() StepType  { return StepTypeRequest }
func (r *RequestStep) spec() *stepSpec { return r.s }

// WithHeaders merges HTTP headers into this request using incremental patch
// semantics (inherited config headers not listed here are preserved).
//
// Supported argument types:
//   - map[string]string: sets/overrides each key (case-insensitively), 100% compatible with HttpRunner v5.
//   - map[string]any: sets/overrides scalar/string values; a nil value deletes the inherited header.
//   - string: variable or JSONPath expression (e.g. "$extraHeaders", "$.headers.preset") that resolves
//     at runtime to map[string]string, map[string]any, or nil (no-op).
func (r *RequestStep) WithHeaders(headers any) *RequestStep {
	if headers == nil {
		return r
	}
	switch h := headers.(type) {
	case map[string]string:
		if len(h) == 0 {
			return r
		}
		cp := make(map[string]string, len(h))
		keys := make([]string, 0, len(h))
		for k := range h {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			setHeaderCI(cp, k, h[k])
		}
		r.s.headerOps = append(r.s.headerOps, headerOp{kind: headerOpPatch, raw: cp})
	case map[string]any:
		if len(h) == 0 {
			return r
		}
		cp := make(map[string]any, len(h))
		for k, v := range h {
			cp[k] = v
		}
		r.s.headerOps = append(r.s.headerOps, headerOp{kind: headerOpPatch, raw: cp})
	default:
		r.s.headerOps = append(r.s.headerOps, headerOp{kind: headerOpPatch, raw: headers})
	}
	return r
}

// WithHeader sets or overrides one HTTP header on this request (case-insensitively).
func (r *RequestStep) WithHeader(key, value string) *RequestStep {
	r.s.headerOps = append(r.s.headerOps, headerOp{kind: headerOpSet, key: key, value: value})
	return r
}

// WithoutHeaders removes one or more inherited HTTP headers (case-insensitively)
// so they are omitted from the outgoing request.
func (r *RequestStep) WithoutHeaders(keys ...string) *RequestStep {
	for _, k := range keys {
		if strings.TrimSpace(k) != "" {
			r.s.headerOps = append(r.s.headerOps, headerOp{kind: headerOpDelete, key: k})
		}
	}
	return r
}

// WithCookies merges HTTP cookies into this request.
func (r *RequestStep) WithCookies(cookies map[string]string) *RequestStep {
	if r.s.cookies == nil {
		r.s.cookies = make(map[string]string, len(cookies))
	}
	for k, v := range cookies {
		r.s.cookies[k] = v
	}
	return r
}

// WithCookie sets one HTTP cookie on this request.
func (r *RequestStep) WithCookie(name, value string) *RequestStep {
	if r.s.cookies == nil {
		r.s.cookies = make(map[string]string)
	}
	r.s.cookies[name] = value
	return r
}

// WithParams merges URL query parameters into this request.
func (r *RequestStep) WithParams(params map[string]any) *RequestStep {
	for k, v := range params {
		r.s.params[k] = v
	}
	return r
}

// WithJSON sets a JSON request body (map, slice, struct, json.RawMessage, or raw JSON string/bytes).
func (r *RequestStep) WithJSON(body any) *RequestStep {
	r.s.jsonBody = body
	r.s.hasJSONBody = true
	return r
}

// UseAI binds this HTTP request step to a named AI provider under `ai_providers.<provider>`.
func (r *RequestStep) UseAI(provider string) *RequestStep {
	p := strings.TrimSpace(provider)
	if p == "" && r.s.configErr == nil {
		r.s.configErr = newFoxErrf(ErrConfig, r.s.name, "step %q: UseAI provider name must not be empty", r.s.name)
	}
	r.s.aiProvider = p
	r.s.omitOnSkip = true
	return r
}

// WithAIJSON constructs a standard OpenAI / DeepSeek chat-completions JSON request body
// (`{"model", "temperature", "response_format": {"type": "json_object"}, "messages": [...]}`)
// from an AIJudge specification (supporting relative `.md`/`.txt` rubric files in `Criteria`,
// variable interpolation, and automatic omission of empty `Expected` sections).
func (r *RequestStep) WithAIJSON(judge AIJudge) *RequestStep {
	r.s.aiJudge = judge.clone()
	return r
}

// WithJSONFile loads a JSON request template file (e.g. "data/{env}/cases/login_by_tel.json")
// and evaluates any variable expressions ($var, ${JSON(...)}, ${ENV(...)}) inside it.
func (r *RequestStep) WithJSONFile(path string) *RequestStep {
	r.s.jsonFile = path
	return r
}

// WithJSONField sets or overrides one dot-separated field path (e.g. "data.tel")
// on the request JSON body loaded via WithJSONFile or WithJSON.
func (r *RequestStep) WithJSONField(dotPath string, value any) *RequestStep {
	if r.s.jsonOverrides == nil {
		r.s.jsonOverrides = make(map[string]any)
	}
	r.s.jsonOverrides[dotPath] = value
	return r
}

// WithJSONFieldsAt sets or overrides multiple fields under a shared JSONPath prefix
// (e.g. prefix="$.data.detail_list[0]", fields={"id": "$id", "name": "$name"})
// in deterministic key order.
func (r *RequestStep) WithJSONFieldsAt(prefix string, fields map[string]any) *RequestStep {
	if len(fields) == 0 {
		return r
	}
	cleanPrefix := strings.TrimRight(strings.TrimSpace(prefix), ".")
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		cleanKey := strings.TrimLeft(strings.TrimSpace(k), ".")
		if cleanPrefix != "" && cleanKey != "" {
			r.WithJSONField(cleanPrefix+"."+cleanKey, fields[k])
		} else if cleanKey != "" {
			r.WithJSONField(cleanKey, fields[k])
		}
	}
	return r
}

// WithBody sets a raw request body with an explicit Content-Type.
func (r *RequestStep) WithBody(body []byte, contentType string) *RequestStep {
	r.s.rawBody = append([]byte(nil), body...)
	r.s.hasRawBody = true
	r.s.contentType = contentType
	return r
}

// WithBodyFile sends the raw binary contents of path as the HTTP request body
// (e.g. pre-signed PUT upload). If contentType is empty, MIME is auto-detected.
func (r *RequestStep) WithBodyFile(path, contentType string) *RequestStep {
	r.s.bodyFile = path
	r.s.contentType = contentType
	return r
}

// WithForm merges form fields into this request. When used alone, the body is
// encoded as application/x-www-form-urlencoded; when combined with WithUpload*,
// fields are written as text parts inside the multipart/form-data payload.
func (r *RequestStep) WithForm(fields map[string]any) *RequestStep {
	if r.s.formFields == nil {
		r.s.formFields = make(map[string]any, len(fields))
	}
	for k, v := range fields {
		r.s.formFields[k] = v
	}
	r.s.hasForm = true
	return r
}

// WithFormField sets a single form field on this request.
func (r *RequestStep) WithFormField(key string, value any) *RequestStep {
	if r.s.formFields == nil {
		r.s.formFields = make(map[string]any)
	}
	r.s.formFields[key] = value
	r.s.hasForm = true
	return r
}

// WithUpload adds one or more file upload parts (fieldName -> filePath) in
// deterministic key order and switches the request to multipart/form-data.
func (r *RequestStep) WithUpload(files map[string]string) *RequestStep {
	if len(files) == 0 {
		return r
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r.s.uploadParts = append(r.s.uploadParts, UploadPart{
			Field:    k,
			FilePath: files[k],
		})
	}
	return r
}

// WithUploadFile appends one file upload part. May be called multiple times
// with the same field name (e.g. "files") for multi-image uploads.
func (r *RequestStep) WithUploadFile(field, filePath string) *RequestStep {
	r.s.uploadParts = append(r.s.uploadParts, UploadPart{
		Field:    field,
		FilePath: filePath,
	})
	return r
}

// WithUploadBytes appends an in-memory binary upload part without requiring a
// file on disk (ideal for 0-byte empty file, oversize, or malformed negative tests).
func (r *RequestStep) WithUploadBytes(field, fileName, contentType string, data []byte) *RequestStep {
	if r.s.configErr != nil {
		return r
	}
	if exceedErr := checkInMemoryUploadLimit(r.s.name, field, r.s.uploadParts, len(data)); exceedErr != nil {
		r.s.configErr = exceedErr
		return r
	}
	r.s.uploadParts = append(r.s.uploadParts, UploadPart{
		Field:       field,
		FileName:    fileName,
		ContentType: contentType,
		Data:        append([]byte(nil), data...),
		UseData:     true,
	})
	return r
}

// WithUploadPart appends a customized UploadPart (allowing explicit FileName
// or part Content-Type overrides).
func (r *RequestStep) WithUploadPart(part UploadPart) *RequestStep {
	if r.s.configErr != nil {
		return r
	}
	cp := part
	if cp.Data != nil {
		if exceedErr := checkInMemoryUploadLimit(r.s.name, cp.Field, r.s.uploadParts, len(cp.Data)); exceedErr != nil {
			r.s.configErr = exceedErr
			return r
		}
		cp.Data = append([]byte(nil), cp.Data...)
		cp.UseData = true
	}
	r.s.uploadParts = append(r.s.uploadParts, cp)
	return r
}

func checkInMemoryUploadLimit(stepName, field string, existing []UploadPart, addLen int) error {
	if int64(addLen) > defaultMaxRequestFileBytes {
		return newFoxErrf(ErrConfig, stepName, "upload part %q size %d exceeds max allowed %d bytes", field, addLen, defaultMaxRequestFileBytes)
	}
	var total int64 = int64(addLen)
	for _, p := range existing {
		if p.UseData {
			total += int64(len(p.Data))
		}
	}
	if total > defaultMaxRequestFileBytes {
		return newFoxErrf(ErrConfig, stepName, "upload part %q exceeds total max allowed %d bytes", field, defaultMaxRequestFileBytes)
	}
	return nil
}

// WithTimeout overrides the request timeout for this step.
func (r *RequestStep) WithTimeout(d time.Duration) *RequestStep {
	r.s.timeout = d
	return r
}

// Idempotent explicitly declares that replaying this HTTP step after a partial
// or timed-out network write is safe (allowing retries on POST/PUT/PATCH/DELETE).
func (r *RequestStep) Idempotent() *RequestStep {
	r.s.idempotent = true
	return r
}

// WithFreshConnection disables keep-alive connection reuse for this single step.
func (r *RequestStep) WithFreshConnection() *RequestStep {
	r.s.freshConn = true
	return r
}

// FollowRedirects overrides Config.WithFollowRedirects for this single HTTP step.
func (r *RequestStep) FollowRedirects(follow bool) *RequestStep {
	r.s.followRedirects = &follow
	return r
}

// WithPreserveRedirectHeaders overrides Config.WithPreserveRedirectHeaders for this single HTTP step.
func (r *RequestStep) WithPreserveRedirectHeaders(preserve bool) *RequestStep {
	r.s.preserveRedirectHeaders = &preserve
	return r
}

// PreserveRedirectHeaders is an alias for WithPreserveRedirectHeaders.
func (r *RequestStep) PreserveRedirectHeaders(preserve bool) *RequestStep {
	return r.WithPreserveRedirectHeaders(preserve)
}

// WithVariables merges step-local variables.
func (r *RequestStep) WithVariables(vars map[string]any) *RequestStep {
	for k, v := range vars {
		r.s.variables[k] = v
	}
	return r
}

// WithParameters drives this single HTTP step across multiple parameter rows
// (supporting map[string][][]any, []map[string]any, []ParameterRow, map[string][]any,
// map[string]any, or a .csv/.json file path) while preserving session variables
// like $token from prior steps.
func (r *RequestStep) WithParameters(params any) *RequestStep {
	r.s.rawParameters = params
	r.s.hasParameters = true
	return r
}

// When attaches an `if` condition (`If Controller`) to this HTTP step.
func (r *RequestStep) When(cond WhenCondition) *RequestStep {
	r.s.when = cond
	return r
}

// OmitWhenSkipped silently omits this HTTP step from CaseReport.Steps and HTML/JSON reports
// when its `When(...)` condition evaluates to false.
func (r *RequestStep) OmitWhenSkipped() *RequestStep {
	r.s.omitOnSkip = true
	return r
}

// SinkTo attaches one or more FileSinks (`Flexible File Writer`) executed after this HTTP step.
func (r *RequestStep) SinkTo(sinks ...FileSink) *RequestStep {
	for _, sk := range sinks {
		if sk != nil {
			r.s.sinks = append(r.s.sinks, sk)
		}
	}
	return r
}

// ContinueOnError executes all parameter rows (and lets subsequent steps in the
// case continue) even when an assertion fails, aggregating all failures into the report.
func (r *RequestStep) ContinueOnError() *RequestStep {
	r.s.continueOnError = true
	return r
}

// AlwaysRun keeps this step eligible after an earlier failure. Its When
// condition, environment gates and context cancellation still apply.
func (r *RequestStep) AlwaysRun() *RequestStep {
	r.s.alwaysRun = true
	return r
}

// SetupHook registers a pre-step hook.
func (r *RequestStep) SetupHook(fn HookFunc) *RequestStep {
	if fn != nil {
		r.s.setupHooks = append(r.s.setupHooks, fn)
	}
	return r
}

// TeardownHook registers a post-step hook.
func (r *RequestStep) TeardownHook(fn HookFunc) *RequestStep {
	if fn != nil {
		r.s.teardownHooks = append(r.s.teardownHooks, fn)
	}
	return r
}

// Extract begins defining variable extractions from the HTTP response.
func (r *RequestStep) Extract() *ExtractBuilder {
	return &ExtractBuilder{s: r.s}
}

// Validate begins defining assertions against the HTTP response.
func (r *RequestStep) Validate() *ValidateBuilder {
	return &ValidateBuilder{s: r.s}
}

// RefCaseStep invokes a reusable sub-case and optionally exports its variables
// into the parent test case session.
type RefCaseStep struct {
	s *stepSpec
}

func (c *RefCaseStep) Name() string    { return c.s.name }
func (c *RefCaseStep) Type() StepType  { return StepTypeTestCase }
func (c *RefCaseStep) spec() *stepSpec { return c.s }

// WithVariables passes variables into the referenced sub-case.
func (c *RefCaseStep) WithVariables(vars map[string]any) *RefCaseStep {
	for k, v := range vars {
		c.s.variables[k] = v
	}
	return c
}

// Export promotes the named variables from the sub-case into the caller's session.
func (c *RefCaseStep) Export(names ...string) *RefCaseStep {
	c.s.exportVars = append(c.s.exportVars, names...)
	return c
}

// WithParameters drives this sub-case call across multiple parameter rows.
func (c *RefCaseStep) WithParameters(params any) *RefCaseStep {
	c.s.rawParameters = params
	c.s.hasParameters = true
	return c
}

// ContinueOnError continues executing remaining parameter rows (and subsequent
// steps in the case) when a row or sub-case call fails.
func (c *RefCaseStep) ContinueOnError() *RefCaseStep {
	c.s.continueOnError = true
	return c
}

// AlwaysRun keeps this step eligible after an earlier failure. Its When
// condition, environment gates and context cancellation still apply.
func (c *RefCaseStep) AlwaysRun() *RefCaseStep {
	c.s.alwaysRun = true
	return c
}

// SetupHook registers a pre-step hook.
func (c *RefCaseStep) SetupHook(fn HookFunc) *RefCaseStep {
	if fn != nil {
		c.s.setupHooks = append(c.s.setupHooks, fn)
	}
	return c
}

// TeardownHook registers a post-step hook.
func (c *RefCaseStep) TeardownHook(fn HookFunc) *RefCaseStep {
	if fn != nil {
		c.s.teardownHooks = append(c.s.teardownHooks, fn)
	}
	return c
}

// DynamicStep executes a runtime-generated slice of child steps.
type DynamicStep struct {
	s *stepSpec
}

func (d *DynamicStep) Name() string    { return d.s.name }
func (d *DynamicStep) Type() StepType  { return StepTypeDynamic }
func (d *DynamicStep) spec() *stepSpec { return d.s }

// When attaches an `if` condition (`If Controller`) to this dynamic step.
func (d *DynamicStep) When(cond WhenCondition) *DynamicStep {
	d.s.when = cond
	return d
}

// OmitWhenSkipped silently omits this dynamic step from CaseReport.Steps and HTML/JSON reports
// when its `When(...)` condition evaluates to false.
func (d *DynamicStep) OmitWhenSkipped() *DynamicStep {
	d.s.omitOnSkip = true
	return d
}

// SinkTo attaches one or more FileSinks (`Flexible File Writer`) executed after this dynamic step.
func (d *DynamicStep) SinkTo(sinks ...FileSink) *DynamicStep {
	for _, sk := range sinks {
		if sk != nil {
			d.s.sinks = append(d.s.sinks, sk)
		}
	}
	return d
}

// ContinueOnError executes all generated child steps even if an earlier child
// step fails, reporting every failure in the step report.
func (d *DynamicStep) ContinueOnError() *DynamicStep {
	d.s.continueOnError = true
	return d
}

// AlwaysRun keeps this step eligible after an earlier failure. Its When
// condition, environment gates and context cancellation still apply.
func (d *DynamicStep) AlwaysRun() *DynamicStep {
	d.s.alwaysRun = true
	return d
}

func (d *DynamicStep) withIsolatedChildren() *DynamicStep {
	d.s.isolateChildren = true
	return d
}
