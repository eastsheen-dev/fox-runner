// Package catalogbridge provides an internal seam between the core fox runtime
// and the fox/catalog static scanner so declarative YAML/JSON spec validation
// and built-in sensitive-key rules stay strictly single-sourced without adding
// go/ast dependencies to package fox or polluting fox's public API.
package catalogbridge

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	authorIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)
	SafeIDRe      = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)
)

// SanitizeSafeID normalizes raw into an identifier-safe ASCII token.
func SanitizeSafeID(raw, fallback string) string {
	s := SafeIDRe.ReplaceAllString(strings.TrimSpace(raw), "_")
	s = strings.Trim(s, "_.-")
	if s == "" {
		return fallback
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// DeriveInterfaceID derives a canonical interface/case identifier from caseName and funcName.
func DeriveInterfaceID(caseName, funcName string) string {
	candidate := caseName
	if idx := strings.Index(candidate, "-"); idx > 0 {
		prefix := strings.TrimSpace(candidate[:idx])
		if authorIdentRe.MatchString(prefix) {
			return prefix
		}
	}
	if authorIdentRe.MatchString(candidate) {
		return candidate
	}
	clean := SanitizeSafeID(candidate, funcName)
	if authorIdentRe.MatchString(clean) {
		return clean
	}
	return funcName
}

// NormalizeEnvs trims, deduplicates, and sorts environment names.
func NormalizeEnvs(envs []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, e := range envs {
		e = strings.TrimSpace(e)
		if e != "" && !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	sort.Strings(out)
	return out
}

// CaseSpec mirrors the declarative YAML/JSON test case document structure.
type CaseSpec struct {
	Config     ConfigSpec `yaml:"config" json:"config"`
	Parameters any        `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	TestSteps  []StepSpec `yaml:"teststeps" json:"teststeps"`
}

// ConfigSpec mirrors the `config` section of a declarative test case.
type ConfigSpec struct {
	ID                      string            `yaml:"id,omitempty" json:"id,omitempty"`
	Name                    string            `yaml:"name,omitempty" json:"name,omitempty"`
	Tags                    []string          `yaml:"tags,omitempty" json:"tags,omitempty"`
	Envs                    []string          `yaml:"envs,omitempty" json:"envs,omitempty"`
	SubCase                 bool              `yaml:"sub_case,omitempty" json:"sub_case,omitempty"`
	RequireVars             []string          `yaml:"require_vars,omitempty" json:"require_vars,omitempty"`
	OptionalVars            map[string]any    `yaml:"optional_vars,omitempty" json:"optional_vars,omitempty"`
	Isolated                bool              `yaml:"isolated,omitempty" json:"isolated,omitempty"`
	Sensitive               []string          `yaml:"sensitive_vars,omitempty" json:"sensitive_vars,omitempty"`
	Export                  []string          `yaml:"export,omitempty" json:"export,omitempty"`
	BaseURL                 string            `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	ConfigFile              string            `yaml:"config_file,omitempty" json:"config_file,omitempty"`
	ConfigFiles             []string          `yaml:"config_files,omitempty" json:"config_files,omitempty"`
	DataFile                string            `yaml:"data_file,omitempty" json:"data_file,omitempty"`
	DataFiles               []string          `yaml:"data_files,omitempty" json:"data_files,omitempty"`
	Variables               map[string]any    `yaml:"variables,omitempty" json:"variables,omitempty"`
	Headers                 map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Cookies                 map[string]string `yaml:"cookies,omitempty" json:"cookies,omitempty"`
	CookieJar               *bool             `yaml:"cookie_jar,omitempty" json:"cookie_jar,omitempty"`
	TimeoutMs               *int64            `yaml:"timeout_ms,omitempty" json:"timeout_ms,omitempty"`
	Retries                 *int              `yaml:"retries,omitempty" json:"retries,omitempty"`
	VerifySSL               *bool             `yaml:"verify_ssl,omitempty" json:"verify_ssl,omitempty"`
	FollowRedirects         *bool             `yaml:"follow_redirects,omitempty" json:"follow_redirects,omitempty"`
	PreserveRedirectHeaders *bool             `yaml:"preserve_redirect_headers,omitempty" json:"preserve_redirect_headers,omitempty"`
	Proxy                   string            `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	AIProviders             map[string]any    `yaml:"ai_providers,omitempty" json:"ai_providers,omitempty"`
	Parameters              any               `yaml:"parameters,omitempty" json:"parameters,omitempty"`
}

// StepSpec mirrors one entry in `teststeps`.
type StepSpec struct {
	Name            string            `yaml:"name" json:"name"`
	UseAI           string            `yaml:"use_ai,omitempty" json:"use_ai,omitempty"`
	When            *WhenSpec         `yaml:"when,omitempty" json:"when,omitempty"`
	OmitWhenSkipped bool              `yaml:"omit_when_skipped,omitempty" json:"omit_when_skipped,omitempty"`
	Variables       map[string]any    `yaml:"variables,omitempty" json:"variables,omitempty"`
	Parameters      any               `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	AlwaysRun       bool              `yaml:"always_run,omitempty" json:"always_run,omitempty"`
	ContinueOnError bool              `yaml:"continue_on_error,omitempty" json:"continue_on_error,omitempty"`
	Request         *RequestSpec      `yaml:"request,omitempty" json:"request,omitempty"`
	Loop            *LoopSpec         `yaml:"loop,omitempty" json:"loop,omitempty"`
	Extract         map[string]string `yaml:"extract,omitempty" json:"extract,omitempty"`
	Validate        []map[string]any  `yaml:"validate,omitempty" json:"validate,omitempty"`
	TestCase        string            `yaml:"testcase,omitempty" json:"testcase,omitempty"`
	Export          []string          `yaml:"export,omitempty" json:"export,omitempty"`
	Sink            *SinkSpec         `yaml:"sink,omitempty" json:"sink,omitempty"`
}

// WhenSpec mirrors the `when` conditional execution block (`If Controller`) of a declarative step.
type WhenSpec struct {
	Eq       []any      `yaml:"eq,omitempty" json:"eq,omitempty"`
	Ne       []any      `yaml:"ne,omitempty" json:"ne,omitempty"`
	In       []any      `yaml:"in,omitempty" json:"in,omitempty"`
	NotEmpty string     `yaml:"not_empty,omitempty" json:"not_empty,omitempty"`
	Empty    string     `yaml:"empty,omitempty" json:"empty,omitempty"`
	And      []WhenSpec `yaml:"and,omitempty" json:"and,omitempty"`
	Or       []WhenSpec `yaml:"or,omitempty" json:"or,omitempty"`
	Not      *WhenSpec  `yaml:"not,omitempty" json:"not,omitempty"`
}

// SinkColumnSpec mirrors one `{header, expr}` entry in `sink.columns`.
type SinkColumnSpec struct {
	Header string `yaml:"header,omitempty" json:"header,omitempty"`
	Expr   string `yaml:"expr" json:"expr"`
}

// SinkSpec mirrors the `sink` file-writer block (`Flexible File Writer`) of a declarative step.
type SinkSpec struct {
	Path     string           `yaml:"path" json:"path"`
	Format   string           `yaml:"format,omitempty" json:"format,omitempty"`
	When     string           `yaml:"when,omitempty" json:"when,omitempty"`
	Append   bool             `yaml:"append,omitempty" json:"append,omitempty"`
	NoHeader bool             `yaml:"no_header,omitempty" json:"no_header,omitempty"`
	BOM      bool             `yaml:"bom,omitempty" json:"bom,omitempty"`
	ForExcel bool             `yaml:"for_excel,omitempty" json:"for_excel,omitempty"`
	Columns  []SinkColumnSpec `yaml:"columns,omitempty" json:"columns,omitempty"`
	Fields   []string         `yaml:"fields,omitempty" json:"fields,omitempty"`
	Line     string           `yaml:"line,omitempty" json:"line,omitempty"`
}

// OptionalAny distinguishes an omitted declarative key (Set == false) from an
// explicitly configured `null` value (Set == true, Value == nil) in YAML/JSON.
type OptionalAny struct {
	Set   bool
	Value any
}

// UnmarshalJSON decodes an explicit JSON value (including `null` and large integers via json.Number).
func (o *OptionalAny) UnmarshalJSON(data []byte) error {
	o.Set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		o.Value = nil
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return err
	}
	o.Value = v
	return nil
}

// UnmarshalYAML decodes an explicit YAML value (including `null` / `~`).
func (o *OptionalAny) UnmarshalYAML(node *yaml.Node) error {
	o.Set = true
	if node == nil || node.Tag == "!!null" {
		o.Value = nil
		return nil
	}
	var v any
	if err := node.Decode(&v); err != nil {
		return err
	}
	o.Value = v
	return nil
}

// LoopSpec mirrors the `loop` block of a declarative HTTP request step.
type LoopSpec struct {
	MaxAttempts     int         `yaml:"max_attempts" json:"max_attempts"`
	TotalTimeoutMs  *int64      `yaml:"total_timeout_ms,omitempty" json:"total_timeout_ms,omitempty"`
	IntervalMs      *int64      `yaml:"interval_ms,omitempty" json:"interval_ms,omitempty"`
	IntervalPath    string      `yaml:"interval_path,omitempty" json:"interval_path,omitempty"`
	InitialDelayMs  *int64      `yaml:"initial_delay_ms,omitempty" json:"initial_delay_ms,omitempty"`
	InitialDelayVar string      `yaml:"initial_delay_var,omitempty" json:"initial_delay_var,omitempty"`
	MaxIntervalMs   *int64      `yaml:"max_interval_ms,omitempty" json:"max_interval_ms,omitempty"`
	BreakPath       string      `yaml:"break_path" json:"break_path"`
	BreakEquals     OptionalAny `yaml:"break_equals,omitempty" json:"break_equals,omitempty"`
	BreakIn         []any       `yaml:"break_in,omitempty" json:"break_in,omitempty"`
	BreakNotEmpty   bool        `yaml:"break_not_empty,omitempty" json:"break_not_empty,omitempty"`
	FailPath        string      `yaml:"fail_path,omitempty" json:"fail_path,omitempty"`
	FailEquals      OptionalAny `yaml:"fail_equals,omitempty" json:"fail_equals,omitempty"`
	FailIn          []any       `yaml:"fail_in,omitempty" json:"fail_in,omitempty"`
}

// UnmarshalYAML preserves strict KnownFields validation while distinguishing
// `break_equals: null` / `fail_equals: null` from omitted keys (yaml.v3 skips
// field-level UnmarshalYAML on !!null scalars).
func (ls *LoopSpec) UnmarshalYAML(node *yaml.Node) error {
	type rawLoop LoopSpec
	outBytes, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	var alias rawLoop
	dec := yaml.NewDecoder(bytes.NewReader(outBytes))
	dec.KnownFields(true)
	if err := dec.Decode(&alias); err != nil {
		return err
	}
	*ls = LoopSpec(alias)
	if node != nil && node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			switch node.Content[i].Value {
			case "break_equals":
				ls.BreakEquals.Set = true
			case "fail_equals":
				ls.FailEquals.Set = true
			}
		}
	}
	return nil
}

// AIJudgeSpec mirrors the `request.ai_json` block of a declarative AI Judge step.
type AIJudgeSpec struct {
	Model       string   `yaml:"model,omitempty" json:"model,omitempty"`
	Premise     string   `yaml:"premise,omitempty" json:"premise,omitempty"`
	Criteria    string   `yaml:"criteria,omitempty" json:"criteria,omitempty"`
	Question    string   `yaml:"question" json:"question"`
	Actual      string   `yaml:"actual" json:"actual"`
	Expected    string   `yaml:"expected,omitempty" json:"expected,omitempty"`
	Context     string   `yaml:"context,omitempty" json:"context,omitempty"`
	Temperature *float64 `yaml:"temperature,omitempty" json:"temperature,omitempty"`
}

// RequestSpec mirrors the `request` block of a declarative step.
type RequestSpec struct {
	Method                  string            `yaml:"method" json:"method"`
	URL                     string            `yaml:"url,omitempty" json:"url,omitempty"`
	Headers                 any               `yaml:"headers,omitempty" json:"headers,omitempty"`
	Cookies                 map[string]string `yaml:"cookies,omitempty" json:"cookies,omitempty"`
	Params                  map[string]any    `yaml:"params,omitempty" json:"params,omitempty"`
	JSON                    any               `yaml:"json,omitempty" json:"json,omitempty"`
	JSONFile                string            `yaml:"json_file,omitempty" json:"json_file,omitempty"`
	JSONFields              map[string]any    `yaml:"json_fields,omitempty" json:"json_fields,omitempty"`
	AIJSON                  *AIJudgeSpec      `yaml:"ai_json,omitempty" json:"ai_json,omitempty"`
	Form                    map[string]any    `yaml:"form,omitempty" json:"form,omitempty"`
	Upload                  map[string]any    `yaml:"upload,omitempty" json:"upload,omitempty"`
	BodyFile                string            `yaml:"body_file,omitempty" json:"body_file,omitempty"`
	TimeoutMs               *int64            `yaml:"timeout_ms,omitempty" json:"timeout_ms,omitempty"`
	FollowRedirects         *bool             `yaml:"follow_redirects,omitempty" json:"follow_redirects,omitempty"`
	PreserveRedirectHeaders *bool             `yaml:"preserve_redirect_headers,omitempty" json:"preserve_redirect_headers,omitempty"`
	FreshConnection         bool              `yaml:"fresh_connection,omitempty" json:"fresh_connection,omitempty"`
	Idempotent              bool              `yaml:"idempotent,omitempty" json:"idempotent,omitempty"`
}

// Registered by package fox init() when imported by fox/catalog.
var (
	ParseDeclarativeSpecFile   func(path string) (*CaseSpec, error)
	ResolveDeclarativeParamVar func(raw any, sourcePath string) ([]map[string]any, bool, error)
	ResolveRelativeSupportFile func(relPath, sourcePath string) string
	IsBuiltInSensitiveKey      func(key string) bool
	ExtractBareVarRefs         func(s string) []string
)
