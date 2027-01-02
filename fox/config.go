// Package fox provides an independent HttpRunner v5-style Go API automation
// framework. It supports arbitrary HTTP/HTTPS targets, multi-source variables
// (ENV + project JSON files via JSONPath), reusable sub-cases (CallRefCase),
// fluent Extract/Validate chains, go test execution, and fox.safe-report/v1
// report export for managed runners & CI integration.
package fox

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var (
	globalSubCaseIsolation atomic.Bool
	testCaseConfigMu       sync.RWMutex
)

// SetSubCaseIsolation controls whether CallRefCase sub-cases run in strict
// variable isolation by default (inheriting only platform variables, declared
// RequireVars/OptionalVars, and step-level WithVariables). Disabled by default.
func SetSubCaseIsolation(enabled bool) {
	globalSubCaseIsolation.Store(enabled)
}

// IsSubCaseIsolationEnabled reports the global sub-case isolation flag.
func IsSubCaseIsolationEnabled() bool {
	return globalSubCaseIsolation.Load()
}

const (
	defaultRequestTimeout = 30 * time.Second
	defaultRetryBackoff   = 300 * time.Millisecond
	defaultMaxResponseKB  = 10240 // 10 MiB
	defaultReportBodyKB   = 256   // 256 KiB
	defaultHTMLBodyKB     = 64    // 64 KiB
)

// ReportLimits bounds in-memory response reads and stored JSON/HTML report body sizes.
type ReportLimits struct {
	MaxResponseKB int `json:"max_response_kb,omitempty"`
	BodyKB        int `json:"body_kb,omitempty"`
	HTMLBodyKB    int `json:"html_body_kb,omitempty"`
}

func (l ReportLimits) effectiveMaxResponseBytes() int64 {
	if l.MaxResponseKB > 0 {
		return int64(l.MaxResponseKB) * 1024
	}
	return int64(defaultMaxResponseKB) * 1024
}

func (l ReportLimits) effectiveBodyBytes() int {
	if l.BodyKB > 0 {
		return l.BodyKB * 1024
	}
	return defaultReportBodyKB * 1024
}

func (l ReportLimits) effectiveHTMLBodyBytes() int {
	if l.HTMLBodyKB > 0 {
		return l.HTMLBodyKB * 1024
	}
	return defaultHTMLBodyKB * 1024
}

// RetryPolicy configures transport retry attempts and initial exponential backoff.
type RetryPolicy struct {
	Max     int
	Backoff time.Duration
}

// ITestCase is the common interface implemented by TestCase and custom cases.
type ITestCase interface {
	GetConfig() *Config
	GetSteps() []IStep
}

// TestCase defines a runnable API test case with its configuration and ordered steps.
type TestCase struct {
	Config    *Config
	TestSteps []IStep
}

// GetConfig returns the test case configuration, creating a default if nil.
// Lazy initialization is synchronized so concurrent suite workers sharing a
// reusable sub-case never race on tc.Config.
func (tc *TestCase) GetConfig() *Config {
	if tc == nil {
		return NewConfig("")
	}
	testCaseConfigMu.RLock()
	cfg := tc.Config
	testCaseConfigMu.RUnlock()
	if cfg != nil {
		return cfg
	}
	testCaseConfigMu.Lock()
	if tc.Config == nil {
		tc.Config = NewConfig("")
	}
	cfg = tc.Config
	testCaseConfigMu.Unlock()
	return cfg
}

// GetSteps returns the ordered test steps.
func (tc *TestCase) GetSteps() []IStep {
	if tc == nil {
		return nil
	}
	return tc.TestSteps
}

// Config holds case-level configuration such as ID, Name, Tags, Envs, BaseURL,
// variables, headers, external JSON config/data files, timeouts, and exported variable names.
type Config struct {
	ID                      string
	Name                    string
	Tags                    []string
	Envs                    []string
	SubCase                 bool
	BaseURL                 string
	Variables               map[string]any
	Headers                 map[string]string
	Cookies                 map[string]string
	CookieJar               *bool
	Export                  []string
	RequiredInputs          []string
	OptionalInputs          map[string]any
	IsolatedScope           bool
	SensitiveNames          []string
	Env                     string
	ConfigFiles             []string
	DataFiles               []string
	Timeout                 time.Duration
	timeoutDefaulted        bool
	VerifySSL               *bool
	FollowRedirects         *bool
	PreserveRedirectHeaders *bool
	ProxyURL                string
	Retries                 int
	RetryBackoff            time.Duration
	Parameters              any
	hasParameters           bool
	AIEnabled               *bool
	AIProviders             *AIProvidersConfig
	declarativeSupportFiles []string
}

// NewConfig creates a new Config with the given test case name.
func NewConfig(name string) *Config {
	return &Config{
		Name:             name,
		Variables:        make(map[string]any),
		Headers:          make(map[string]string),
		Timeout:          defaultRequestTimeout,
		timeoutDefaulted: true,
	}
}

// WithID sets the explicit unique case / interface identifier (used by CLI --case
// and fox.entrypoints.json). Overrides the default ID derived from Name.
func (c *Config) WithID(id string) *Config {
	c.ID = id
	return c
}

// WithTags appends grouping tags (e.g. "shop", "app", "positive", "smoke") for
// CLI --tag filtering and automatic registration.
func (c *Config) WithTags(tags ...string) *Config {
	c.Tags = append(c.Tags, tags...)
	return c
}

// WithEnvs sets the environments supported by this case (e.g. "sit", "uat", "pro").
// Calling WithEnvs again replaces the previous list so a case can narrow helper defaults
// (for example restricting a destructive test to "sit" only).
func (c *Config) WithEnvs(envs ...string) *Config {
	c.Envs = append([]string(nil), envs...)
	return c
}

// AsSubCase marks this case as a reusable sub-case invoked via CallRefCase.
// Sub-cases remain in fox.entrypoints.json but are skipped from top-level
// batch registration in zz_register_gen.go.
func (c *Config) AsSubCase() *Config {
	c.SubCase = true
	return c
}

// SetBaseURL sets the base URL (any valid http:// or https:// URL, supporting
// variable expressions such as ${ENV(API_BASE_URL)} or ${JSON($.base_url)}).
func (c *Config) SetBaseURL(baseURL string) *Config {
	c.BaseURL = baseURL
	return c
}

// WithVariables merges variables into the case configuration.
func (c *Config) WithVariables(vars map[string]any) *Config {
	if c.Variables == nil {
		c.Variables = make(map[string]any, len(vars))
	}
	for k, v := range vars {
		c.Variables[k] = v
	}
	return c
}

// WithParameters configures case-level data-driven rows (compatible with HttpRunner v5).
// Supported inputs include:
//   - map[string][][]any{"col1-col2": {{v1, v2}, ...}}
//   - map[string]any{"col1-col2": [][]any{{v1, v2}, ...}} or `{product: {...}}`
//   - []map[string]any or []ParameterRow
//   - map[string][]any (Cartesian product axes)
//   - string (.csv or .json file path)
func (c *Config) WithParameters(params any) *Config {
	c.Parameters = params
	c.hasParameters = true
	return c
}

// WithHeaders merges default HTTP headers applied to every HTTP step in the case.
func (c *Config) WithHeaders(headers map[string]string) *Config {
	if c.Headers == nil {
		c.Headers = make(map[string]string, len(headers))
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		setHeaderCI(c.Headers, k, headers[k])
	}
	return c
}

// WithCookies merges default HTTP cookies applied to the case session.
func (c *Config) WithCookies(cookies map[string]string) *Config {
	if c.Cookies == nil {
		c.Cookies = make(map[string]string, len(cookies))
	}
	for k, v := range cookies {
		c.Cookies[k] = v
	}
	return c
}

// WithCookie sets one default HTTP cookie on the case configuration.
func (c *Config) WithCookie(name, value string) *Config {
	if c.Cookies == nil {
		c.Cookies = make(map[string]string)
	}
	c.Cookies[name] = value
	return c
}

// WithCookieJar controls automatic session Set-Cookie persistence across steps
// within a TestCase (and its CallRefCase sub-cases). Enabled (true) by default.
func (c *Config) WithCookieJar(enabled bool) *Config {
	c.CookieJar = &enabled
	return c
}

// WithEnv narrows the allowed environments for this case.
//
// Deprecated: Use WithEnvs instead. Config.WithEnv no longer acts as a fallback
// for FOX_ENV and does not bypass the Way B FOX_ENV safety guard.
func (c *Config) WithEnv(env string) *Config {
	if env == "" {
		return c
	}
	return c.WithEnvs(env)
}

// WithConfigFile registers a JSON config file (e.g. "data/{env}/config.json")
// whose top-level base_url, headers, and timeout_ms are applied automatically
// as case defaults (explicit SetBaseURL / WithHeaders / WithTimeout override).
func (c *Config) WithConfigFile(path string) *Config {
	if path != "" {
		c.ConfigFiles = append(c.ConfigFiles, path)
	}
	return c
}

// WithDataFile registers a JSON data file (e.g. "data/sit/sit.json" or
// "data/{env}/data.json") for ${JSON($.path)} lookups. Multiple files may be
// added; later files take precedence on matching paths.
func (c *Config) WithDataFile(path string) *Config {
	if path != "" {
		c.DataFiles = append(c.DataFiles, path)
	}
	return c
}

// WithTimeout sets the default per-request timeout (defaults to 30s).
func (c *Config) WithTimeout(d time.Duration) *Config {
	c.Timeout = d
	c.timeoutDefaulted = false
	return c
}

func (c *Config) hasEffectiveParameters() bool {
	return c != nil && (c.hasParameters || c.Parameters != nil)
}

func (c *Config) hasExplicitTimeout() bool {
	return c != nil && !c.timeoutDefaulted && c.Timeout > 0
}

// WithVerifySSL controls TLS certificate verification (defaults to true).
func (c *Config) WithVerifySSL(verify bool) *Config {
	c.VerifySSL = &verify
	return c
}

// WithFollowRedirects controls whether 3xx redirects are automatically followed (defaults to true).
// When set to false, the 3xx response is returned directly for status_code and Location assertions.
func (c *Config) WithFollowRedirects(follow bool) *Config {
	c.FollowRedirects = &follow
	return c
}

// WithPreserveRedirectHeaders controls whether sensitive/authentication request headers
// are preserved across cross-origin 3xx redirects (defaults to false, stripping sensitive headers).
func (c *Config) WithPreserveRedirectHeaders(preserve bool) *Config {
	c.PreserveRedirectHeaders = &preserve
	return c
}

// WithProxy configures an explicit HTTP/HTTPS proxy URL for requests in this case.
func (c *Config) WithProxy(proxyURL string) *Config {
	c.ProxyURL = proxyURL
	return c
}

// WithRetries sets the automatic retry count on safe transport error (defaults to 0).
func (c *Config) WithRetries(retries int) *Config {
	if retries < 0 {
		retries = 0
	}
	c.Retries = retries
	return c
}

// WithRetryPolicy sets the retry count and base exponential backoff duration.
func (c *Config) WithRetryPolicy(p RetryPolicy) *Config {
	max := p.Max
	if max < 0 {
		max = 0
	}
	c.Retries = max
	c.RetryBackoff = p.Backoff
	return c
}

func (c *Config) effectiveRetryBackoff() time.Duration {
	if c == nil || c.RetryBackoff < 0 {
		return 0
	}
	if c.RetryBackoff == 0 {
		return defaultRetryBackoff
	}
	return c.RetryBackoff
}

// ExportVars declares variable names exported when this case is invoked via CallRefCase.
func (c *Config) ExportVars(names ...string) *Config {
	c.Export = append(c.Export, names...)
	return c
}

// RequireVars declares mandatory input variable names expected when this case
// is invoked as a sub-case via CallRefCase.
func (c *Config) RequireVars(names ...string) *Config {
	for _, n := range names {
		if n != "" {
			c.RequiredInputs = append(c.RequiredInputs, n)
		}
	}
	return c
}

// OptionalVars declares optional input variables and their fallback default
// values when this case is invoked via CallRefCase. Unrelated variables of the
// same name in the parent case will not accidentally override these defaults.
func (c *Config) OptionalVars(defaults map[string]any) *Config {
	if c.OptionalInputs == nil {
		c.OptionalInputs = make(map[string]any, len(defaults))
	}
	for k, v := range defaults {
		c.OptionalInputs[k] = v
	}
	return c
}

// Isolated restricts this sub-case's variable scope to platform variables,
// declared RequireVars/OptionalVars, step-level WithVariables, and its own Config.
func (c *Config) Isolated() *Config {
	c.IsolatedScope = true
	return c
}

// SensitiveVars marks variable names as sensitive for redaction and catalog metadata.
func (c *Config) SensitiveVars(names ...string) *Config {
	for _, n := range names {
		if n != "" {
			c.SensitiveNames = append(c.SensitiveNames, n)
		}
	}
	return c
}

// WithAIEnabled sets the case-level default enablement for `UseAI(...)` HTTP judge steps
// (runtime `--var aiJudge=true|false` or `FOX_AI_JUDGE=true|false` still takes higher precedence).
func (c *Config) WithAIEnabled(enabled bool) *Config {
	c.AIEnabled = &enabled
	return c
}

// WithAIProvider registers or overrides a named LLM judge endpoint (e.g. "deepseek") on this case.
func (c *Config) WithAIProvider(name string, prov AIProviderConfig) *Config {
	key := normalizeProviderKey(name)
	if key == "" {
		return c
	}
	if c.AIProviders == nil {
		c.AIProviders = &AIProvidersConfig{}
	}
	if c.AIProviders.Providers == nil {
		c.AIProviders.Providers = make(map[string]AIProviderConfig)
	}
	c.AIProviders.Providers[key] = mergeAIProviderConfig(c.AIProviders.Providers[key], prov)
	return c
}

// WithAIProviders merges an AIProvidersConfig block into this case configuration.
func (c *Config) WithAIProviders(aiCfg AIProvidersConfig) *Config {
	c.AIProviders = mergeAIProvidersConfig(c.AIProviders, &aiCfg)
	return c
}

func (c *Config) verifySSL() bool {
	if c == nil || c.VerifySSL == nil {
		return true
	}
	return *c.VerifySSL
}

func (c *Config) cookieJarEnabled() bool {
	if c == nil || c.CookieJar == nil {
		return true
	}
	return *c.CookieJar
}

func (c *Config) requestTimeout() time.Duration {
	if c == nil || c.Timeout <= 0 {
		return defaultRequestTimeout
	}
	return c.Timeout
}
