package fox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/eastsheen-dev/fox-runner/fox/internal/catalogbridge"
)

type (
	declarativeCaseSpec    = catalogbridge.CaseSpec
	declarativeConfigSpec  = catalogbridge.ConfigSpec
	declarativeStepSpec    = catalogbridge.StepSpec
	declarativeRequestSpec = catalogbridge.RequestSpec
	declarativeLoopSpec    = catalogbridge.LoopSpec
)

func init() {
	catalogbridge.ParseDeclarativeSpecFile = func(path string) (*declarativeCaseSpec, error) { return parseDeclarativeSpecFile("", path) }
	catalogbridge.ResolveDeclarativeParamVar = func(raw any, sourcePath string) ([]map[string]any, bool, error) {
		rows, ok, _, err := resolveDeclarativeParameters(raw, sourcePath, "")
		if err != nil || !ok {
			return nil, ok, err
		}
		out := make([]map[string]any, len(rows))
		for i, r := range rows {
			out[i] = r.Vars
		}
		return out, true, nil
	}
	catalogbridge.ResolveRelativeSupportFile = resolveRelativeSupportFile
	catalogbridge.IsBuiltInSensitiveKey = isBuiltInSensitiveKey
	catalogbridge.ExtractBareVarRefs = extractBareVarRefs
}

func extractBareVarRefs(s string) []string {
	tokens := scanExprTokens(s)
	var refs []string
	for _, tok := range tokens {
		if tok.isLiteral {
			continue
		}
		expr := strings.TrimSpace(tok.inner)
		if expr == "" || strings.HasPrefix(expr, "$.") || strings.HasPrefix(expr, "$[") {
			continue
		}
		if openIdx := strings.IndexByte(expr, '('); openIdx > 0 && strings.HasSuffix(expr, ")") {
			innerArgs := expr[openIdx+1 : len(expr)-1]
			if strings.Contains(innerArgs, "$") {
				refs = append(refs, extractBareVarRefs(innerArgs)...)
			}
			continue
		}
		if strings.Contains(expr, "(") {
			continue
		}
		refs = append(refs, expr)
	}
	return refs
}

func deriveInterfaceID(caseName, funcName string) string {
	return catalogbridge.DeriveInterfaceID(caseName, funcName)
}

func normalizeEnvs(envs []string) []string {
	return catalogbridge.NormalizeEnvs(envs)
}

// IsDeclarativeCaseFile checks whether path is a .yaml/.yml/.json file whose
// top-level structure contains both `config` (object) and `teststeps` (array).
// Non-case JSON/YAML files (such as envs.json or data/rows.json) return (false, nil),
// while malformed case files containing `teststeps` return a parse error with line details.
func IsDeclarativeCaseFile(path string) (bool, error) {
	return isDeclarativeCaseFileIn("", path)
}

// isDeclarativeCaseFileIn is IsDeclarativeCaseFile reading through openInWorkspace.
func isDeclarativeCaseFileIn(allowedRoot, path string) (bool, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".yaml" && ext != ".yml" && ext != ".json" {
		return false, nil
	}
	raw, err := readFileInWorkspace(allowedRoot, path)
	if err != nil {
		return false, err
	}
	ok, err := isDeclarativeCaseBytesWithError(raw, ext)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return ok, nil
}

func isDeclarativeCaseBytes(raw []byte, formatHint string) bool {
	ok, _ := isDeclarativeCaseBytesWithError(raw, formatHint)
	return ok
}

func looksLikeDeclarativeCaseText(raw []byte) bool {
	return bytes.Contains(raw, []byte("teststeps"))
}

func isDeclarativeCaseBytesWithError(raw []byte, formatHint string) (bool, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(raw)) == 0 {
		return false, nil
	}
	var top map[string]any
	if strings.EqualFold(formatHint, ".json") || strings.EqualFold(formatHint, "json") {
		if err := json.Unmarshal(raw, &top); err != nil {
			if looksLikeDeclarativeCaseText(raw) {
				return false, annotateJSONSyntaxOffset(raw, err)
			}
			return false, nil
		}
	} else {
		if err := yaml.Unmarshal(raw, &top); err != nil {
			if looksLikeDeclarativeCaseText(raw) {
				return false, err
			}
			return false, nil
		}
	}
	if len(top) == 0 {
		return false, nil
	}
	cfgVal, hasConfig := top["config"]
	stepsVal, hasSteps := top["teststeps"]
	if !hasConfig || !hasSteps {
		return false, nil
	}
	if _, ok := cfgVal.(map[string]any); !ok {
		return false, fmt.Errorf("`config` must be a YAML/JSON object")
	}
	if _, ok := stepsVal.([]any); !ok {
		return false, fmt.Errorf("`teststeps` must be a YAML/JSON array")
	}
	return true, nil
}

func annotateJSONSyntaxOffset(raw []byte, err error) error {
	if synErr, ok := err.(*json.SyntaxError); ok && synErr.Offset > 0 {
		off := int(synErr.Offset)
		if off > len(raw) {
			off = len(raw)
		}
		line := 1 + bytes.Count(raw[:off], []byte("\n"))
		return fmt.Errorf("line %d: %w", line, err)
	}
	return err
}

// LoadTestCaseFile reads a YAML (.yaml/.yml) or JSON (.json) declarative case
// file and compiles it into an executable *fox.TestCase.
func LoadTestCaseFile(path string) (*TestCase, error) {
	tc, _, err := loadTestCaseFileWithPath(path, "")
	return tc, err
}

// LoadTestCaseFileWithBoundary reads a declarative case file while restricting any
// external `parameters` or `testcase` file references to allowedRoot (when non-empty).
func LoadTestCaseFileWithBoundary(path, allowedRoot string) (*TestCase, error) {
	tc, _, err := loadTestCaseFileWithPath(path, allowedRoot)
	return tc, err
}

// MustLoadTestCaseFile loads a YAML/JSON test case from path and panics on error.
// Used by generated code in zz_register_gen.go.
func MustLoadTestCaseFile(path string) *TestCase {
	tc, err := LoadTestCaseFile(path)
	if err != nil {
		panic(fmt.Sprintf("fox: load test case %q: %v", path, err))
	}
	return tc
}

// LoadTestCaseBytes parses raw YAML or JSON bytes (formatHint: "yaml", "yml", or "json")
// into a *fox.TestCase, resolving relative files/configs against sourcePath.
func LoadTestCaseBytes(raw []byte, formatHint, sourcePath string) (*TestCase, error) {
	return LoadTestCaseBytesWithBoundary(raw, formatHint, sourcePath, "")
}

// LoadTestCaseBytesWithBoundary parses raw YAML or JSON bytes while restricting any
// external `parameters` or `testcase` file references to allowedRoot (when non-empty).
func LoadTestCaseBytesWithBoundary(raw []byte, formatHint, sourcePath, allowedRoot string) (*TestCase, error) {
	visited := make(map[string]bool)
	if sourcePath != "" {
		if abs, err := filepath.Abs(sourcePath); err == nil {
			visited[abs] = true
		}
	}
	return compileDeclarativeBytes(raw, formatHint, sourcePath, allowedRoot, visited)
}

func loadTestCaseFileWithPath(path, allowedRoot string) (*TestCase, string, error) {
	visited := make(map[string]bool)
	return loadDeclarativeRecursive(path, allowedRoot, visited)
}

func loadDeclarativeRecursive(path, allowedRoot string, visited map[string]bool) (*TestCase, string, error) {
	resolved := resolveCaseFileLocationBounded(path, allowedRoot)
	abs, err := filepath.Abs(resolved)
	if err != nil {
		return nil, "", fmt.Errorf("resolve case path %q: %w", path, err)
	}
	if allowedRoot != "" {
		if err := enforceWorkspaceBoundary(allowedRoot, abs); err != nil {
			return nil, "", err
		}
	}
	if visited[abs] {
		return nil, "", fmt.Errorf("cyclic testcase reference detected at %q", path)
	}
	visited[abs] = true
	defer delete(visited, abs)

	raw, err := readFileInWorkspace(allowedRoot, abs)
	if err != nil {
		return nil, "", fmt.Errorf("read case file %q: %w", path, err)
	}
	ext := strings.ToLower(filepath.Ext(abs))
	tc, err := compileDeclarativeBytes(raw, ext, abs, allowedRoot, visited)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	return tc, abs, nil
}

func fileExistsBounded(path, allowedRoot string) bool {
	return (allowedRoot == "" || enforceWorkspaceBoundary(allowedRoot, path) == nil) && fileExists(path)
}

func resolveCaseFileLocationBounded(path, allowedRoot string) string {
	if allowedRoot != "" && path != "" {
		path = filepath.Clean(path)
	}
	if filepath.IsAbs(path) || fileExistsBounded(path, allowedRoot) {
		return path
	}
	if cwd, err := os.Getwd(); err == nil {
		if modRoot := findModuleRootBounded(cwd, allowedRoot); modRoot != "" {
			candidate := filepath.Join(modRoot, path)
			if fileExistsBounded(candidate, allowedRoot) {
				return candidate
			}
		}
	}
	return path
}

func findModuleRoot(start string) string {
	return findModuleRootBounded(start, "")
}

func findModuleRootBounded(start, allowedRoot string) string {
	cur, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for i := 0; i < 8; i++ {
		if allowedRoot != "" && enforceWorkspaceBoundary(allowedRoot, cur) != nil {
			return ""
		}
		if fileExistsBounded(filepath.Join(cur, "go.mod"), allowedRoot) {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
	return ""
}

func parseDeclarativeSpecFile(allowedRoot, path string) (*declarativeCaseSpec, error) {
	raw, err := readFileInWorkspace(allowedRoot, path)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	return decodeDeclarativeSpec(raw, ext, path)
}

func decodeDeclarativeSpec(raw []byte, formatHint, sourceLabel string) (*declarativeCaseSpec, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("empty test case file")
	}
	hint := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(formatHint)), ".")
	if hint == "" {
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			hint = "json"
		} else {
			hint = "yaml"
		}
	}

	var spec declarativeCaseSpec
	switch hint {
	case "json":
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		dec.DisallowUnknownFields()
		if err := dec.Decode(&spec); err != nil {
			return nil, fmt.Errorf("parse JSON case: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, fmt.Errorf("unexpected trailing content in JSON case")
		}
	case "yaml", "yml":
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&spec); err != nil {
			return nil, fmt.Errorf("parse YAML case: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, fmt.Errorf("multiple YAML documents in one file are not supported (%s)", sourceLabel)
		}
	default:
		return nil, fmt.Errorf("unsupported declarative case format %q (expected yaml, yml, or json)", formatHint)
	}

	if err := checkRawDeclarativeStepConstraints(raw, hint); err != nil {
		return nil, err
	}
	if err := validateDeclarativeSpec(&spec); err != nil {
		return nil, err
	}
	return &spec, nil
}

func checkRawDeclarativeStepConstraints(raw []byte, hint string) error {
	var top map[string]any
	switch hint {
	case "json":
		if json.Unmarshal(raw, &top) != nil {
			return nil
		}
	default:
		if yaml.Unmarshal(raw, &top) != nil {
			return nil
		}
	}
	rawSteps, ok := top["teststeps"].([]any)
	if !ok {
		return nil
	}
	for i, item := range rawSteps {
		sm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tcVal, hasTC := sm["testcase"]
		if !hasTC || tcVal == nil {
			continue
		}
		tcStr, _ := tcVal.(string)
		if strings.TrimSpace(tcStr) == "" {
			continue
		}
		if _, hasValidate := sm["validate"]; hasValidate {
			stepLabel, _ := sm["name"].(string)
			if strings.TrimSpace(stepLabel) == "" {
				stepLabel = fmt.Sprintf("#%d", i+1)
			}
			return newFoxErrf(ErrConfig, stepLabel, "step %q: \"testcase\" step cannot specify \"validate\"; declare assertions inside the referenced sub-case", stepLabel)
		}
	}
	return nil
}

func declarativeExtractNames(step string, extracts map[string]string) (map[string]string, error) {
	if len(extracts) == 0 {
		return nil, nil
	}
	names := make(map[string]string, len(extracts))
	seen := make(map[string]bool, len(extracts))
	for raw := range extracts {
		name := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "?"))
		if name == "" {
			return nil, newFoxErrf(ErrConfig, step, "step %q extract variable name %q must not be empty", step, raw)
		}
		if seen[name] {
			return nil, newFoxErrf(ErrConfig, step, "step %q duplicate extract variable %q", step, name)
		}
		seen[name] = true
		names[raw] = name
	}
	return names, nil
}

func validateDeclarativeSpec(spec *declarativeCaseSpec) error {
	if spec.Config.TimeoutMs != nil && (*spec.Config.TimeoutMs <= 0 || *spec.Config.TimeoutMs > maxDurationMillis) {
		return newFoxErrf(ErrConfig, "", "config.timeout_ms must be > 0 and <= %d (got %d)", maxDurationMillis, *spec.Config.TimeoutMs)
	}
	if spec.Config.Retries != nil && *spec.Config.Retries < 0 {
		return newFoxErrf(ErrConfig, "", "config.retries must be >= 0 (got %d)", *spec.Config.Retries)
	}
	if len(spec.TestSteps) == 0 {
		return newFoxErrf(ErrConfig, "", "teststeps must contain at least one step")
	}
	for i, st := range spec.TestSteps {
		stepLabel := st.Name
		if stepLabel == "" {
			stepLabel = fmt.Sprintf("#%d", i+1)
		}
		if _, err := declarativeExtractNames(stepLabel, st.Extract); err != nil {
			return err
		}
		hasReq := st.Request != nil
		hasRef := strings.TrimSpace(st.TestCase) != ""
		if hasReq == hasRef {
			return newFoxErrf(ErrConfig, "", "step %q must specify exactly one of `request` or `testcase`", stepLabel)
		}
		if hasRef && st.Loop != nil {
			return newFoxErrf(ErrConfig, "", "step %q cannot combine `testcase` and `loop`", stepLabel)
		}
		if hasRef && strings.TrimSpace(st.UseAI) != "" {
			return newFoxErrf(ErrConfig, "", "step %q cannot combine `testcase` and `use_ai`", stepLabel)
		}
		if st.When != nil {
			if _, err := buildDeclarativeWhenCondition(stepLabel, st.When); err != nil {
				return err
			}
		}
		if st.Sink != nil {
			if _, err := buildDeclarativeSink(stepLabel, st.Sink); err != nil {
				return err
			}
		}
		if st.Loop != nil {
			if _, err := buildDeclarativeLoopPolicy(stepLabel, st.Loop); err != nil {
				return err
			}
		}
		if hasReq {
			req := st.Request
			method := strings.ToUpper(strings.TrimSpace(req.Method))
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions:
			default:
				return newFoxErrf(ErrConfig, "", "step %q has unsupported HTTP method %q", stepLabel, req.Method)
			}
			if strings.TrimSpace(req.URL) == "" && strings.TrimSpace(st.UseAI) == "" {
				return newFoxErrf(ErrConfig, "", "step %q requires non-empty `request.url`", stepLabel)
			}
			if req.AIJSON != nil {
				if strings.TrimSpace(st.UseAI) == "" {
					return newFoxErrf(ErrConfig, "", "step %q `request.ai_json` requires `use_ai`", stepLabel)
				}
				if strings.TrimSpace(req.AIJSON.Question) == "" {
					return newFoxErrf(ErrConfig, "", "step %q `request.ai_json.question` must not be empty", stepLabel)
				}
				if strings.TrimSpace(req.AIJSON.Actual) == "" {
					return newFoxErrf(ErrConfig, "", "step %q `request.ai_json.actual` must not be empty", stepLabel)
				}
			}
			if req.Headers != nil {
				if err := validateDeclarativeHeaders(stepLabel, req.Headers); err != nil {
					return err
				}
			}
			if req.TimeoutMs != nil && (*req.TimeoutMs <= 0 || *req.TimeoutMs > maxDurationMillis) {
				return newFoxErrf(ErrConfig, "", "step %q request.timeout_ms must be > 0 and <= %d (got %d)", stepLabel, maxDurationMillis, *req.TimeoutMs)
			}
			if req.JSON != nil && strings.TrimSpace(req.JSONFile) != "" {
				return newFoxErrf(ErrConfig, "", "step %q cannot combine `request.json` and `request.json_file`", stepLabel)
			}
			if len(req.JSONFields) > 0 && req.JSON == nil && strings.TrimSpace(req.JSONFile) == "" && req.AIJSON == nil {
				return newFoxErrf(ErrConfig, "", "step %q `request.json_fields` requires `request.json`, `request.json_file`, or `request.ai_json`", stepLabel)
			}
			hasJSON := req.JSON != nil || strings.TrimSpace(req.JSONFile) != "" || (len(req.JSONFields) > 0 && req.AIJSON == nil)
			hasAIJSON := req.AIJSON != nil
			hasFormOrUpload := len(req.Form) > 0 || len(req.Upload) > 0
			hasBodyFile := strings.TrimSpace(req.BodyFile) != ""
			bodyKinds := 0
			if hasJSON {
				bodyKinds++
			}
			if hasAIJSON {
				bodyKinds++
			}
			if hasFormOrUpload {
				bodyKinds++
			}
			if hasBodyFile {
				bodyKinds++
			}
			if bodyKinds > 1 {
				return newFoxErrf(ErrConfig, "", "step %q cannot combine multiple body encodings (json/json_file/json_fields, ai_json, form/upload, body_file)", stepLabel)
			}
		}
	}
	return nil
}

func compileDeclarativeBytes(raw []byte, formatHint, sourcePath, allowedRoot string, visited map[string]bool) (*TestCase, error) {
	spec, err := decodeDeclarativeSpec(raw, formatHint, sourcePath)
	if err != nil {
		return nil, err
	}

	baseName := strings.TrimSuffix(filepath.Base(sourcePath), filepath.Ext(sourcePath))
	caseID := strings.TrimSpace(spec.Config.ID)
	caseName := strings.TrimSpace(spec.Config.Name)
	if caseID == "" && caseName != "" {
		caseID = deriveInterfaceID(caseName, baseName)
	}
	if caseID == "" {
		caseID = sanitizeSafeID(baseName, "declarative_case")
	}
	if caseName == "" {
		caseName = caseID
	}

	cfg := NewConfig(caseName).WithID(caseID)
	if len(spec.Config.Tags) > 0 {
		cfg.WithTags(spec.Config.Tags...)
	}
	if len(spec.Config.Envs) > 0 {
		cfg.WithEnvs(spec.Config.Envs...)
	}
	if spec.Config.SubCase {
		cfg.AsSubCase()
	}
	if len(spec.Config.RequireVars) > 0 {
		cfg.RequireVars(spec.Config.RequireVars...)
	}
	if len(spec.Config.OptionalVars) > 0 {
		cfg.OptionalVars(spec.Config.OptionalVars)
	}
	if spec.Config.Isolated {
		cfg.Isolated()
	}
	if len(spec.Config.Sensitive) > 0 {
		cfg.SensitiveVars(spec.Config.Sensitive...)
	}
	if len(spec.Config.Export) > 0 {
		cfg.ExportVars(spec.Config.Export...)
	}
	if spec.Config.BaseURL != "" {
		cfg.SetBaseURL(spec.Config.BaseURL)
	}
	if len(spec.Config.Headers) > 0 {
		cfg.WithHeaders(spec.Config.Headers)
	}
	if len(spec.Config.Cookies) > 0 {
		cfg.WithCookies(spec.Config.Cookies)
	}
	if spec.Config.CookieJar != nil {
		cfg.WithCookieJar(*spec.Config.CookieJar)
	}
	if len(spec.Config.Variables) > 0 {
		cfg.WithVariables(spec.Config.Variables)
	}
	if spec.Config.TimeoutMs != nil {
		cfg.WithTimeout(time.Duration(*spec.Config.TimeoutMs) * time.Millisecond)
	}
	if spec.Config.Retries != nil {
		cfg.WithRetries(*spec.Config.Retries)
	}
	if spec.Config.VerifySSL != nil {
		cfg.WithVerifySSL(*spec.Config.VerifySSL)
	}
	if spec.Config.FollowRedirects != nil {
		cfg.WithFollowRedirects(*spec.Config.FollowRedirects)
	}
	if spec.Config.PreserveRedirectHeaders != nil {
		cfg.WithPreserveRedirectHeaders(*spec.Config.PreserveRedirectHeaders)
	}
	if strings.TrimSpace(spec.Config.Proxy) != "" {
		cfg.WithProxy(strings.TrimSpace(spec.Config.Proxy))
	}
	if len(spec.Config.AIProviders) > 0 {
		rawAI, mErr := json.Marshal(spec.Config.AIProviders)
		if mErr != nil {
			return nil, newFoxErrf(ErrConfig, "", "config.ai_providers: %w", mErr)
		}
		var parsedAI AIProvidersConfig
		if uErr := json.Unmarshal(rawAI, &parsedAI); uErr != nil {
			return nil, newFoxErrf(ErrConfig, "", "config.ai_providers: %w", uErr)
		}
		cfg.WithAIProviders(parsedAI)
	}

	applyDeclarativeConfigAndDataFiles(cfg, &spec.Config, sourcePath, allowedRoot)

	rawCaseParams := spec.Parameters
	if spec.Config.Parameters != nil {
		if rawCaseParams != nil {
			return nil, newFoxErrf(ErrConfig, "", "cannot specify parameters at both top-level and config.parameters")
		}
		rawCaseParams = spec.Config.Parameters
	}
	var supportFiles []string
	if rawCaseParams != nil {
		dynSrc, paramFile, err := compileDeclarativeParameterValue(rawCaseParams, sourcePath, allowedRoot)
		if err != nil {
			return nil, err
		}
		if paramFile != "" {
			supportFiles = append(supportFiles, paramFile)
		}
		cfg.WithParameters(dynSrc)
	}

	steps, stepSupportFiles, err := buildDeclarativeSteps(spec, sourcePath, allowedRoot, visited)
	if err != nil {
		return nil, err
	}
	supportFiles = append(supportFiles, stepSupportFiles...)
	cfg.declarativeSupportFiles = supportFiles
	return &TestCase{Config: cfg, TestSteps: steps}, nil
}

func applyDeclarativeConfigAndDataFiles(cfg *Config, spec *declarativeConfigSpec, sourcePath, allowedRoot string) {
	explicitConfig := spec.ConfigFile != "" || len(spec.ConfigFiles) > 0
	explicitData := spec.DataFile != "" || len(spec.DataFiles) > 0

	if spec.ConfigFile != "" {
		cfg.WithConfigFile(spec.ConfigFile)
	}
	for _, f := range spec.ConfigFiles {
		cfg.WithConfigFile(f)
	}
	if spec.DataFile != "" {
		cfg.WithDataFile(spec.DataFile)
	}
	for _, f := range spec.DataFiles {
		cfg.WithDataFile(f)
	}

	if explicitConfig && explicitData {
		return
	}
	if sourcePath == "" {
		return
	}
	startDir := filepath.Dir(sourcePath)
	endRoot, ok := findNearestAncestorRootBounded(startDir, allowedRoot, "config")
	if !ok {
		return
	}
	cfgDir := filepath.Join(endRoot, "config")
	if !explicitConfig && (fileExistsBounded(filepath.Join(cfgDir, "config.example.json"), allowedRoot) || hasEnvFileInSubdirs(cfgDir, "config.json", allowedRoot)) {
		cfg.WithConfigFile("config/{env}/config.json")
	}
	if !explicitData && (fileExistsBounded(filepath.Join(cfgDir, "data.example.json"), allowedRoot) || hasEnvFileInSubdirs(cfgDir, "data.json", allowedRoot)) {
		cfg.WithDataFile("config/{env}/data.json")
	}
}

func hasEnvFileInSubdirs(cfgDir, targetFile, allowedRoot string) bool {
	entries, err := os.ReadDir(cfgDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() && fileExistsBounded(filepath.Join(cfgDir, e.Name(), targetFile), allowedRoot) {
			return true
		}
	}
	return false
}

func buildDeclarativeSteps(spec *declarativeCaseSpec, sourcePath, allowedRoot string, visited map[string]bool) ([]IStep, []string, error) {
	var supportFiles []string
	steps := make([]IStep, 0, len(spec.TestSteps))
	for i, st := range spec.TestSteps {
		compiled, stepFiles, err := compileSingleStep(i, st, nil, sourcePath, allowedRoot, visited)
		if err != nil {
			return nil, nil, err
		}
		supportFiles = append(supportFiles, stepFiles...)
		steps = append(steps, compiled)
	}
	return steps, supportFiles, nil
}

func compileDeclarativeParameterValue(raw any, sourcePath, allowedRoot string) (any, string, error) {
	if rawStr, isStr := raw.(string); isStr && (strings.Contains(rawStr, "{env}") || strings.Contains(rawStr, "$")) {
		return strings.TrimSpace(rawStr), "", nil
	}
	if m, isMap := raw.(map[string]any); isMap {
		if _, hasCSV := m["csv"]; hasCSV {
			b, err := parseDeclarativeCSVDataSet(m)
			if err != nil {
				return nil, "", err
			}
			b.sourcePath = sourcePath
			if strings.Contains(b.path, "{env}") || strings.Contains(b.path, "$") {
				return b, "", nil
			}
			_, supportFile, err := b.resolveRows(nil, sourcePath, "", allowedRoot)
			if err != nil {
				return nil, "", err
			}
			return b, supportFile, nil
		}
		if _, hasRange := m["range"]; hasRange {
			rb, err := parseDeclarativeRangeDataSet(m)
			if err != nil {
				return nil, "", err
			}
			if _, _, err := rb.resolveRows(nil, sourcePath, "", allowedRoot); err != nil {
				return nil, "", err
			}
			return rb, "", nil
		}
	}
	rows, _, supportFile, err := resolveDeclarativeParameters(raw, sourcePath, allowedRoot)
	if err != nil {
		return nil, "", err
	}
	return rows, supportFile, nil
}

func resolveDeclarativeParameters(raw any, sourcePath, allowedRoot string) ([]ParameterRow, bool, string, error) {
	if raw == nil {
		return nil, false, "", nil
	}
	if rawStr, isStr := raw.(string); isStr && (strings.Contains(rawStr, "{env}") || strings.Contains(rawStr, "$")) {
		return nil, false, "", nil
	}
	rows, supportFile, err := resolveParametersSpec(raw, sourcePath, "", allowedRoot)
	if err != nil {
		return nil, false, "", err
	}
	return rows, true, supportFile, nil
}

func resolveRelativeSupportFile(relPath, sourcePath string) string {
	return resolveRelativeSupportFileBounded(relPath, sourcePath, "")
}

func resolveRelativeSupportFileBounded(relPath, sourcePath, allowedRoot string) string {
	if filepath.IsAbs(relPath) {
		return filepath.Clean(relPath)
	}
	if sourcePath != "" {
		startDir := filepath.Dir(sourcePath)
		direct := filepath.Join(startDir, relPath)
		if fileExistsBounded(direct, allowedRoot) {
			return direct
		}
		for _, endRoot := range findAncestorRootsBounded(startDir, allowedRoot, "data", "config", "testdata") {
			candidate := filepath.Join(endRoot, relPath)
			if fileExistsBounded(candidate, allowedRoot) {
				return candidate
			}
		}
		if modRoot := findModuleRootBounded(startDir, allowedRoot); modRoot != "" {
			candidate := filepath.Join(modRoot, relPath)
			if fileExistsBounded(candidate, allowedRoot) {
				return candidate
			}
		}
		return direct
	}
	cand := resolveCaseFileLocationBounded(relPath, allowedRoot)
	if allowedRoot != "" && enforceWorkspaceBoundary(allowedRoot, cand) != nil {
		return filepath.Join(allowedRoot, relPath)
	}
	return cand
}

func compileSingleStep(idx int, st declarativeStepSpec, rowVars map[string]any, sourcePath, allowedRoot string, visited map[string]bool) (IStep, []string, error) {
	stepName := strings.TrimSpace(st.Name)
	if stepName == "" {
		stepName = fmt.Sprintf("step-%d", idx+1)
	}
	cleanByRaw, err := declarativeExtractNames(stepName, st.Extract)
	if err != nil {
		return nil, nil, err
	}
	sb := NewStep(stepName)
	if len(rowVars) > 0 {
		sb.withSessionVariables(rowVars)
	}
	if len(st.Variables) > 0 {
		sb.WithVariables(st.Variables)
	}
	if strings.TrimSpace(st.UseAI) != "" {
		sb.UseAI(strings.TrimSpace(st.UseAI))
	}
	if st.When != nil {
		wc, err := buildDeclarativeWhenCondition(stepName, st.When)
		if err != nil {
			return nil, nil, err
		}
		sb.When(wc)
	}
	if st.OmitWhenSkipped {
		sb.OmitWhenSkipped()
	}
	if st.Sink != nil {
		sk, err := buildDeclarativeSink(stepName, st.Sink)
		if err != nil {
			return nil, nil, err
		}
		sb.SinkTo(sk)
	}
	var stepParamFiles []string
	if st.Parameters != nil {
		dynSrc, stepParamFile, err := compileDeclarativeParameterValue(st.Parameters, sourcePath, allowedRoot)
		if err != nil {
			return nil, nil, wrapFoxErr(KindOf(err), stepName, fmt.Errorf("step %q parameters: %w", stepName, err))
		}
		if stepParamFile != "" {
			stepParamFiles = append(stepParamFiles, stepParamFile)
		}
		sb.WithParameters(dynSrc)
	}
	if st.AlwaysRun {
		sb.AlwaysRun()
	}
	if st.ContinueOnError {
		sb.ContinueOnError()
	}

	if ref := strings.TrimSpace(st.TestCase); ref != "" {
		if len(st.Validate) > 0 {
			return nil, nil, newFoxErrf(ErrConfig, stepName, "step %q: \"testcase\" step cannot specify \"validate\"; declare assertions inside the referenced sub-case", stepName)
		}
		var subCase ITestCase
		stepFiles := append([]string(nil), stepParamFiles...)
		ext := strings.ToLower(filepath.Ext(ref))
		if ext == ".yaml" || ext == ".yml" || ext == ".json" {
			refPath := resolveRelativeSupportFileBounded(ref, sourcePath, allowedRoot)
			loaded, absRef, err := loadDeclarativeRecursive(refPath, allowedRoot, visited)
			if err != nil {
				return nil, nil, wrapFoxErr(KindOf(err), stepName, fmt.Errorf("step %q testcase %q: %w", stepName, ref, err))
			}
			stepFiles = append(stepFiles, absRef)
			stepFiles = append(stepFiles, loaded.GetConfig().declarativeSupportFiles...)
			subCase = loaded
		} else {
			var pcs [128]uintptr
			if runtime.Callers(1, pcs[:]) >= 120 {
				return nil, nil, newFoxErrf(ErrConfig, stepName, "step %q: cyclic sub-case ID reference detected at %q", stepName, ref)
			}
			factoryE, ok := LookupSubCaseE(ref)
			if !ok {
				return nil, nil, fmt.Errorf("step %q: unknown sub-case ID %q (ensure `catalog sync` has run or use a relative file path)", stepName, ref)
			}
			loadedSub, err := factoryE()
			if err != nil {
				return nil, nil, fmt.Errorf("step %q sub-case %q: %w", stepName, ref, err)
			}
			stepFiles = append(stepFiles, loadedSub.GetConfig().declarativeSupportFiles...)
			subCase = loadedSub
		}
		refStep := sb.CallRefCase(subCase)
		if len(st.Export) > 0 {
			refStep.Export(st.Export...)
		}
		return refStep, stepFiles, nil
	}

	reqSpec := st.Request
	method := strings.ToUpper(strings.TrimSpace(reqSpec.Method))
	var rs *RequestStep
	switch method {
	case http.MethodGet:
		rs = sb.GET(reqSpec.URL)
	case http.MethodPost:
		rs = sb.POST(reqSpec.URL)
	case http.MethodPut:
		rs = sb.PUT(reqSpec.URL)
	case http.MethodDelete:
		rs = sb.DELETE(reqSpec.URL)
	case http.MethodPatch:
		rs = sb.PATCH(reqSpec.URL)
	case http.MethodHead:
		rs = sb.HEAD(reqSpec.URL)
	case http.MethodOptions:
		rs = sb.OPTIONS(reqSpec.URL)
	default:
		return nil, nil, fmt.Errorf("step %q: unsupported HTTP method %q", stepName, reqSpec.Method)
	}

	if reqSpec.Headers != nil {
		if err := validateDeclarativeHeaders(stepName, reqSpec.Headers); err != nil {
			return nil, nil, err
		}
		rs.WithHeaders(reqSpec.Headers)
	}
	if len(reqSpec.Cookies) > 0 {
		rs.WithCookies(reqSpec.Cookies)
	}
	if len(reqSpec.Params) > 0 {
		rs.WithParams(reqSpec.Params)
	}
	if reqSpec.JSON != nil {
		rs.WithJSON(reqSpec.JSON)
	}
	if reqSpec.JSONFile != "" {
		rs.WithJSONFile(reqSpec.JSONFile)
	}
	if reqSpec.AIJSON != nil {
		rs.WithAIJSON(AIJudge{
			Model:       reqSpec.AIJSON.Model,
			Premise:     reqSpec.AIJSON.Premise,
			Criteria:    reqSpec.AIJSON.Criteria,
			Question:    reqSpec.AIJSON.Question,
			Actual:      reqSpec.AIJSON.Actual,
			Expected:    reqSpec.AIJSON.Expected,
			Context:     reqSpec.AIJSON.Context,
			Temperature: reqSpec.AIJSON.Temperature,
		})
		crit := strings.TrimSpace(reqSpec.AIJSON.Criteria)
		if crit != "" && !strings.Contains(crit, "$") && !strings.Contains(crit, "{env}") && looksLikeRubricFilePath(crit) {
			resolvedCrit := resolveRelativeSupportFileBounded(crit, sourcePath, allowedRoot)
			if allowedRoot != "" {
				if err := enforceWorkspaceBoundary(allowedRoot, resolvedCrit); err != nil {
					return nil, nil, err
				}
			}
			stepParamFiles = append(stepParamFiles, resolvedCrit)
		}
	}
	if len(reqSpec.JSONFields) > 0 {
		fieldKeys := make([]string, 0, len(reqSpec.JSONFields))
		for k := range reqSpec.JSONFields {
			fieldKeys = append(fieldKeys, k)
		}
		sort.Strings(fieldKeys)
		for _, k := range fieldKeys {
			rs.WithJSONField(k, reqSpec.JSONFields[k])
		}
	}
	if len(reqSpec.Form) > 0 {
		rs.WithForm(reqSpec.Form)
	}
	if len(reqSpec.Upload) > 0 {
		if err := applyDeclarativeUploads(rs, reqSpec.Upload); err != nil {
			return nil, nil, fmt.Errorf("step %q upload: %w", stepName, err)
		}
	}
	if strings.TrimSpace(reqSpec.BodyFile) != "" {
		rs.WithBodyFile(strings.TrimSpace(reqSpec.BodyFile), "")
	}
	if reqSpec.TimeoutMs != nil {
		rs.WithTimeout(time.Duration(*reqSpec.TimeoutMs) * time.Millisecond)
	}
	if reqSpec.FollowRedirects != nil {
		rs.FollowRedirects(*reqSpec.FollowRedirects)
	}
	if reqSpec.PreserveRedirectHeaders != nil {
		rs.WithPreserveRedirectHeaders(*reqSpec.PreserveRedirectHeaders)
	}
	if reqSpec.FreshConnection {
		rs.WithFreshConnection()
	}
	if reqSpec.Idempotent {
		rs.Idempotent()
	}
	if st.Loop != nil {
		lp, err := buildDeclarativeLoopPolicy(stepName, st.Loop)
		if err != nil {
			return nil, nil, err
		}
		rs.Loop(lp)
	}

	if len(st.Extract) > 0 {
		eb := rs.Extract()
		var directKeys, derivedKeys []string
		for rawVarName, rawExpr := range st.Extract {
			if strings.HasPrefix(strings.TrimSpace(rawExpr), "var:") {
				derivedKeys = append(derivedKeys, rawVarName)
			} else {
				directKeys = append(directKeys, rawVarName)
			}
		}
		sort.Strings(directKeys)
		sort.Strings(derivedKeys)

		sortedDerived, err := topoSortDerivedExtracts(stepName, derivedKeys, cleanByRaw, st.Extract)
		if err != nil {
			return nil, nil, err
		}
		extKeys := append(directKeys, sortedDerived...)
		for _, rawVarName := range extKeys {
			expr := strings.TrimSpace(st.Extract[rawVarName])
			isOpt := strings.HasSuffix(strings.TrimSpace(rawVarName), "?")
			varName := cleanByRaw[rawVarName]
			startLen := len(eb.s.extractions)
			switch {
			case expr == "status_code":
				eb.WithStatusCode(varName)
			case expr == "ai_score":
				eb.WithAIScore(varName)
			case expr == "ai_decision":
				eb.WithAIDecision(varName)
			case expr == "ai_reason":
				eb.WithAIReason(varName)
			case strings.HasPrefix(expr, "header:"):
				eb.WithHeader(strings.TrimPrefix(expr, "header:"), varName)
			case strings.HasPrefix(expr, "headers."):
				eb.WithHeader(strings.TrimPrefix(expr, "headers."), varName)
			case strings.HasPrefix(expr, "cookie:"):
				eb.WithCookie(strings.TrimPrefix(expr, "cookie:"), varName)
			case strings.HasPrefix(expr, "cookies."):
				eb.WithCookie(strings.TrimPrefix(expr, "cookies."), varName)
			case strings.HasPrefix(expr, "var:"):
				eb.WithVar(varName, strings.TrimPrefix(expr, "var:"))
			default:
				if isOpt {
					eb.WithOptionalJSONPath(expr, varName)
				} else {
					eb.WithJSONPath(expr, varName)
				}
			}
			if isOpt && len(eb.s.extractions) > startLen {
				eb.s.extractions[len(eb.s.extractions)-1].optional = true
				eb.s.extractions[len(eb.s.extractions)-1].hasDefault = true
				eb.s.extractions[len(eb.s.extractions)-1].defaultVal = ""
			}
		}
	}

	if len(st.Validate) > 0 {
		vb := rs.Validate()
		for _, rawRule := range st.Validate {
			if err := applyDeclarativeValidator(vb, rawRule); err != nil {
				return nil, nil, fmt.Errorf("step %q validate: %w", stepName, err)
			}
		}
	}

	return rs, stepParamFiles, nil
}

func applyDeclarativeUploads(rs *RequestStep, uploads map[string]any) error {
	keys := make([]string, 0, len(uploads))
	for k := range uploads {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, field := range keys {
		if err := addDeclarativeUploadValue(rs, field, uploads[field]); err != nil {
			return err
		}
	}
	return nil
}

func addDeclarativeUploadValue(rs *RequestStep, field string, raw any) error {
	switch val := raw.(type) {
	case string:
		if strings.TrimSpace(val) == "" {
			return fmt.Errorf("field %q has empty file path", field)
		}
		rs.WithUploadFile(field, strings.TrimSpace(val))
		return nil
	case []any:
		if len(val) == 0 {
			return fmt.Errorf("field %q upload array must not be empty", field)
		}
		for _, item := range val {
			if err := addDeclarativeUploadValue(rs, field, item); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		part, err := parseDeclarativeUploadPart(field, val)
		if err != nil {
			return err
		}
		rs.WithUploadPart(part)
		return nil
	default:
		return fmt.Errorf("field %q upload value must be a file path string, array, or {path, filename, content_type} object, got %T", field, raw)
	}
}

func parseDeclarativeUploadPart(field string, m map[string]any) (UploadPart, error) {
	part := UploadPart{Field: field}
	for k, v := range m {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "path", "file", "file_path":
			s, ok := v.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return UploadPart{}, fmt.Errorf("field %q upload.path must be a non-empty string", field)
			}
			part.FilePath = strings.TrimSpace(s)
		case "filename", "file_name":
			s, ok := v.(string)
			if !ok {
				return UploadPart{}, fmt.Errorf("field %q upload.filename must be a string", field)
			}
			part.FileName = strings.TrimSpace(s)
		case "content_type", "mime":
			s, ok := v.(string)
			if !ok {
				return UploadPart{}, fmt.Errorf("field %q upload.content_type must be a string", field)
			}
			part.ContentType = strings.TrimSpace(s)
		default:
			return UploadPart{}, fmt.Errorf("field %q has unknown upload property %q", field, k)
		}
	}
	if part.FilePath == "" {
		return UploadPart{}, fmt.Errorf("field %q upload object requires `path`", field)
	}
	return part, nil
}

func applyDeclarativeValidator(vb *ValidateBuilder, rawRule map[string]any) error {
	if len(rawRule) != 1 {
		return fmt.Errorf("each validate item must have exactly 1 operator key, got %d (%v)", len(rawRule), rawRule)
	}
	for op, val := range rawRule {
		normOp := strings.ToLower(strings.TrimSpace(op))
		switch normOp {
		case "exists", "not_exists", "empty", "not_empty":
			check, desc, err := parseOneArgAssertion(normOp, val)
			if err != nil {
				return err
			}
			switch normOp {
			case "exists":
				if desc != "" {
					vb.AssertExists(check, desc)
				} else {
					vb.AssertExists(check)
				}
			case "not_exists":
				if desc != "" {
					vb.AssertNotExists(check, desc)
				} else {
					vb.AssertNotExists(check)
				}
			case "empty":
				if desc != "" {
					vb.AssertEmpty(check, desc)
				} else {
					vb.AssertEmpty(check)
				}
			case "not_empty":
				if desc != "" {
					vb.AssertNotEmpty(check, desc)
				} else {
					vb.AssertNotEmpty(check)
				}
			}
			return nil

		case "eq", "equal", "equals",
			"ne", "not_equal", "not_equals",
			"gt", "greater_than",
			"ge", "greater_or_equal", "greater_or_equals",
			"lt", "less_than",
			"le", "less_or_equal", "less_or_equals",
			"type", "type_match",
			"len_eq", "length_equal",
			"len_gt", "length_greater_than",
			"len_ge", "length_greater_or_equal", "length_greater_or_equals",
			"len_lt", "length_less_than",
			"len_le", "length_less_or_equal", "length_less_or_equals",
			"contains", "not_contains",
			"startswith", "starts_with",
			"endswith", "ends_with",
			"regex", "regex_match":
			check, expected, desc, err := parseTwoArgAssertion(normOp, val)
			if err != nil {
				return err
			}
			switch normOp {
			case "eq", "equal", "equals":
				vb.AssertEqual(check, expected, desc)
			case "ne", "not_equal", "not_equals":
				vb.AssertNotEqual(check, expected, desc)
			case "gt", "greater_than":
				vb.AssertGreaterThan(check, expected, desc)
			case "ge", "greater_or_equal", "greater_or_equals":
				vb.AssertGreaterOrEqual(check, expected, desc)
			case "lt", "less_than":
				vb.AssertLessThan(check, expected, desc)
			case "le", "less_or_equal", "less_or_equals":
				vb.AssertLessOrEqual(check, expected, desc)
			case "type", "type_match":
				typeStr := "null"
				if expected != nil {
					typeStr = fmt.Sprint(expected)
				}
				vb.AssertTypeMatch(check, typeStr, desc)
			case "len_eq", "length_equal":
				n, ok := toInt(expected)
				if !ok {
					return fmt.Errorf("%s expected length must be an integer, got %v", op, expected)
				}
				vb.AssertLengthEqual(check, n, desc)
			case "len_gt", "length_greater_than":
				n, ok := toInt(expected)
				if !ok {
					return fmt.Errorf("%s expected length must be an integer, got %v", op, expected)
				}
				vb.AssertLengthGreaterThan(check, n, desc)
			case "len_ge", "length_greater_or_equal", "length_greater_or_equals":
				n, ok := toInt(expected)
				if !ok {
					return fmt.Errorf("%s expected length must be an integer, got %v", op, expected)
				}
				vb.AssertLengthGreaterOrEqual(check, n, desc)
			case "len_lt", "length_less_than":
				n, ok := toInt(expected)
				if !ok {
					return fmt.Errorf("%s expected length must be an integer, got %v", op, expected)
				}
				vb.AssertLengthLessThan(check, n, desc)
			case "len_le", "length_less_or_equal", "length_less_or_equals":
				n, ok := toInt(expected)
				if !ok {
					return fmt.Errorf("%s expected length must be an integer, got %v", op, expected)
				}
				vb.AssertLengthLessOrEqual(check, n, desc)
			case "contains":
				vb.AssertContains(check, expected, desc)
			case "not_contains":
				vb.AssertNotContains(check, expected, desc)
			case "startswith", "starts_with":
				s, ok := expected.(string)
				if !ok {
					return fmt.Errorf("%s expected prefix must be a string, got %T", op, expected)
				}
				vb.AssertStartsWith(check, s, desc)
			case "endswith", "ends_with":
				s, ok := expected.(string)
				if !ok {
					return fmt.Errorf("%s expected suffix must be a string, got %T", op, expected)
				}
				vb.AssertEndsWith(check, s, desc)
			case "regex", "regex_match":
				vb.AssertRegexMatch(check, fmt.Sprint(expected), desc)
			}
			return nil

		case "ai_score", "ai_score_ge":
			minVal, desc, err := parseAIScoreAssertion(normOp, val)
			if err != nil {
				return err
			}
			if desc != "" {
				vb.AssertAIScore(minVal, desc)
			} else {
				vb.AssertAIScore(minVal)
			}
			return nil

		case "schema_drift", "schema_match":
			if op != "schema_drift" && op != "schema_match" {
				return newFoxErrf(ErrConfig, "", "unknown validate operator %q (use exact lowercase %q)", op, normOp)
			}
			check, spec, desc, err := parseSchemaDriftAssertion(normOp, val)
			if err != nil {
				return err
			}
			if spec.inline != nil {
				vb.AssertSchemaDriftInline(check, spec.inline, spec.strict, desc)
			} else if spec.strict {
				vb.AssertSchemaDriftStrict(check, spec.filePath, desc)
			} else {
				vb.AssertSchemaDrift(check, spec.filePath, desc)
			}
			return nil

		default:
			return fmt.Errorf("unknown validate operator %q", op)
		}
	}
	return nil
}

func parseSchemaDriftAssertion(op string, val any) (string, schemaDriftSpec, string, error) {
	switch v := val.(type) {
	case []any:
		if len(v) < 2 || len(v) > 3 {
			return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s expects [check, file_or_schema] or [check, file_or_schema, description]", op)
		}
		check, ok := v[0].(string)
		if !ok || strings.TrimSpace(check) == "" || hasNonSpaceControlRune(check) {
			return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s check selector must be a non-empty string without control characters", op)
		}
		var desc string
		if len(v) == 3 && v[2] != nil {
			desc, ok = v[2].(string)
			if !ok {
				return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s description must be a string", op)
			}
		}
		switch target := v[1].(type) {
		case string:
			cleanTarget, pErr := validateStaticBaselineFileSyntax(op, target)
			if pErr != nil {
				return "", schemaDriftSpec{}, "", pErr
			}
			return strings.TrimSpace(check), schemaDriftSpec{filePath: cleanTarget}, desc, nil
		case map[string]any:
			inline, err := ParseResponseSchemaValue(target)
			if err != nil {
				return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s inline schema: %v", op, err)
			}
			return strings.TrimSpace(check), schemaDriftSpec{inline: inline}, desc, nil
		default:
			return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s target must be a baseline file path or inline schema object, got %T", op, v[1])
		}
	case map[string]any:
		check := "$"
		var spec schemaDriftSpec
		var desc string
		var hasFile, hasInline, hasDesc, hasDescription bool
		for k, raw := range v {
			switch k {
			case "check":
				s, ok := raw.(string)
				if !ok || strings.TrimSpace(s) == "" || hasNonSpaceControlRune(s) {
					return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s.check must be a non-empty string without control characters", op)
				}
				check = strings.TrimSpace(s)
			case "file":
				s, ok := raw.(string)
				if !ok {
					return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s.file must be a non-empty string", op)
				}
				cleanTarget, pErr := validateStaticBaselineFileSyntax(op+".file", s)
				if pErr != nil {
					return "", schemaDriftSpec{}, "", pErr
				}
				spec.filePath = cleanTarget
				hasFile = true
			case "schema":
				inline, err := ParseResponseSchemaValue(raw)
				if err != nil {
					return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s.schema: %v", op, err)
				}
				spec.inline = inline
				hasInline = true
			case "strict":
				b, ok := raw.(bool)
				if !ok {
					return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s.strict must be a boolean", op)
				}
				spec.strict = b
			case "desc":
				hasDesc = true
				if raw != nil {
					s, ok := raw.(string)
					if !ok {
						return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s.desc must be a string", op)
					}
					desc = s
				}
			case "description":
				hasDescription = true
				if raw != nil {
					s, ok := raw.(string)
					if !ok {
						return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s.description must be a string", op)
					}
					desc = s
				}
			default:
				return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s unknown property %q", op, k)
			}
		}
		if hasDesc && hasDescription {
			return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s object cannot specify both \"desc\" and \"description\"", op)
		}
		if hasFile == hasInline {
			return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s object requires exactly one of \"file\" or \"schema\"", op)
		}
		return check, spec, desc, nil
	default:
		return "", schemaDriftSpec{}, "", newFoxErrf(ErrConfig, "", "%s expects [check, file_or_schema, desc?] or {check, file|schema, strict?, desc?}", op)
	}
}

func validateStaticBaselineFileSyntax(label, raw string) (string, error) {
	if hasNonSpaceControlRune(raw) {
		return "", newFoxErrf(ErrConfig, "", "%s baseline file path must not contain control characters", label)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", newFoxErrf(ErrConfig, "", "%s baseline file path must be a non-empty string", label)
	}
	if strings.Contains(trimmed, "$") {
		return "", newFoxErrf(ErrConfig, "", "%s baseline file path %q must not contain runtime variable expressions ($)", label, raw)
	}
	lower := strings.ToLower(trimmed)
	var extLen int
	switch {
	case strings.HasSuffix(lower, ".json"), strings.HasSuffix(lower, ".yaml"):
		extLen = 5
	case strings.HasSuffix(lower, ".yml"):
		extLen = 4
	default:
		return "", newFoxErrf(ErrConfig, "", "%s baseline file path %q must use .json, .yaml, or .yml extension", label, raw)
	}
	stem := trimmed[:len(trimmed)-extLen]
	lastRune := rune(0)
	for _, r := range stem {
		lastRune = r
	}
	if stem == "" || lastRune == '/' || lastRune == '\\' || (lastRune >= 0 && lastRune <= ' ') || strings.TrimSpace(string(lastRune)) == "" {
		return "", newFoxErrf(ErrConfig, "", "%s baseline file path %q must include a non-whitespace filename before extension", label, raw)
	}
	return trimmed, nil
}

func parseAIScoreAssertion(op string, val any) (any, string, error) {
	var desc string
	if args, ok := val.([]any); ok {
		if len(args) < 1 || len(args) > 2 || args[0] == nil {
			return nil, "", newFoxErrf(ErrConfig, "", "%s expects <threshold> or [<threshold>, description]", op)
		}
		if len(args) == 2 && args[1] != nil {
			desc, ok = args[1].(string)
			if !ok {
				return nil, "", newFoxErrf(ErrConfig, "", "%s description must be a string", op)
			}
		}
		val = args[0]
	}
	if str, ok := val.(string); ok {
		val = strings.TrimSpace(str)
		if strings.Contains(str, "$") {
			return val, desc, nil
		}
	}
	if _, ok := parseAIScoreThreshold(val); !ok {
		return nil, "", newFoxErrf(ErrConfig, "", "%s threshold must be an integer in 0..100 or a variable expression", op)
	}
	return val, desc, nil
}

func parseOneArgAssertion(op string, val any) (string, string, error) {
	switch v := val.(type) {
	case string:
		check := strings.TrimSpace(v)
		if check == "" {
			return "", "", fmt.Errorf("%s requires non-empty selector", op)
		}
		return check, "", nil
	case []any:
		if len(v) < 1 || len(v) > 2 {
			return "", "", fmt.Errorf("%s expects [check] or [check, description], got %d args", op, len(v))
		}
		if v[0] == nil {
			return "", "", fmt.Errorf("%s selector must not be empty", op)
		}
		check := strings.TrimSpace(fmt.Sprint(v[0]))
		if check == "" {
			return "", "", fmt.Errorf("%s selector must not be empty", op)
		}
		desc := ""
		if len(v) == 2 && v[1] != nil {
			desc = fmt.Sprint(v[1])
		}
		return check, desc, nil
	default:
		return "", "", fmt.Errorf("%s expects string or [check, description], got %T", op, val)
	}
}

func parseTwoArgAssertion(op string, val any) (string, any, string, error) {
	arr, ok := val.([]any)
	if !ok || len(arr) < 2 || len(arr) > 3 {
		return "", nil, "", fmt.Errorf("%s expects [check, expected] or [check, expected, description]", op)
	}
	if arr[0] == nil {
		return "", nil, "", fmt.Errorf("%s selector must not be empty", op)
	}
	check := strings.TrimSpace(fmt.Sprint(arr[0]))
	if check == "" {
		return "", nil, "", fmt.Errorf("%s selector must not be empty", op)
	}
	desc := ""
	if len(arr) == 3 && arr[2] != nil {
		desc = fmt.Sprint(arr[2])
	}
	return check, arr[1], desc, nil
}

// LoadCaseEntriesFromPath discovers top-level declarative YAML/JSON test cases
// from a single file or recursively from a directory (skipping config/data dirs
// and non-case JSON/YAML files).
func LoadCaseEntriesFromPath(path string) ([]CaseEntry, error) {
	return LoadCaseEntriesFromPathWithBoundary(path, "")
}

// LoadCaseEntriesFromPathWithBoundary discovers top-level declarative YAML/JSON test
// cases while restricting case and external `parameters` / `testcase` references to allowedRoot.
func LoadCaseEntriesFromPathWithBoundary(path, allowedRoot string) ([]CaseEntry, error) {
	resolved := resolveCaseFileLocationBounded(path, allowedRoot)
	if allowedRoot != "" {
		if err := enforceWorkspaceBoundary(allowedRoot, resolved); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}

	var entries []CaseEntry
	seen := make(map[string]string)
	seenSub := make(map[string]string)

	var candidateFiles []string
	if !info.IsDir() {
		ok, err := isDeclarativeCaseFileIn(allowedRoot, resolved)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%q is not a valid declarative fox test case (must contain `config` object and `teststeps` array)", path)
		}
		candidateFiles = []string{resolved}
	} else {
		err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				base := d.Name()
				if p != resolved && (strings.HasPrefix(base, ".") || base == "config" || base == "data" || base == "cases" || base == "testdata" || base == "vendor") {
					return filepath.SkipDir
				}
				return nil
			}
			if allowedRoot != "" {
				if bErr := enforceWorkspaceBoundary(allowedRoot, p); bErr != nil {
					return bErr
				}
			}
			ok, cErr := isDeclarativeCaseFileIn(allowedRoot, p)
			if cErr != nil || !ok {
				return cErr
			}
			candidateFiles = append(candidateFiles, p)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	// Pass 1: Pre-register all sub_case: true specifications before compiling step
	// bodies so parent files alphabetically preceding their sub-cases resolve cleanly.
	for _, filePath := range candidateFiles {
		absPath, err := filepath.Abs(filePath)
		if err != nil {
			return nil, err
		}
		spec, err := parseDeclarativeSpecFile(allowedRoot, absPath)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filePath, err)
		}
		if !spec.Config.SubCase {
			continue
		}
		baseName := strings.TrimSuffix(filepath.Base(absPath), filepath.Ext(absPath))
		subID := strings.TrimSpace(spec.Config.ID)
		if subID == "" && strings.TrimSpace(spec.Config.Name) != "" {
			subID = deriveInterfaceID(strings.TrimSpace(spec.Config.Name), baseName)
		}
		if subID == "" {
			subID = sanitizeSafeID(baseName, "declarative_case")
		}
		if prev, dup := seenSub[subID]; dup && prev != absPath {
			return nil, fmt.Errorf("duplicate declarative sub-case ID %q in %s and %s", subID, prev, absPath)
		}
		seenSub[subID] = absPath
		pSub := absPath
		ReplaceSubCaseE(subID, func() (ITestCase, error) {
			return LoadTestCaseFileWithBoundary(pSub, allowedRoot)
		})
	}

	// Pass 2: Compile and validate every discovered sub-case and top-level case.
	for _, filePath := range candidateFiles {
		tc, absPath, err := loadTestCaseFileWithPath(filePath, allowedRoot)
		if err != nil {
			return nil, err
		}
		cfg := tc.GetConfig()
		if cfg.SubCase {
			continue
		}
		if prev, dup := seen[cfg.ID]; dup {
			return nil, fmt.Errorf("duplicate declarative case ID %q in %s and %s", cfg.ID, prev, absPath)
		}
		seen[cfg.ID] = absPath
		pCopy := absPath
		entries = append(entries, CaseEntry{
			ID:      cfg.ID,
			Name:    cfg.Name,
			Tags:    normalizeEnvs(cfg.Tags),
			Envs:    normalizeEnvs(cfg.Envs),
			WorkDir: filepath.Dir(absPath),
			File:    pCopy,
			FactoryE: func() (ITestCase, error) {
				return LoadTestCaseFileWithBoundary(pCopy, allowedRoot)
			},
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries, nil
}

func validateDeclarativeHeaders(stepName string, raw any) error {
	switch h := raw.(type) {
	case string:
		if strings.TrimSpace(h) == "" {
			return newFoxErrf(ErrConfig, stepName, "step %q: request.headers expression must not be empty", stepName)
		}
		return nil
	case map[string]string:
		for k := range h {
			if strings.TrimSpace(k) == "" {
				return newFoxErrf(ErrConfig, stepName, "step %q: request.headers key must not be empty", stepName)
			}
		}
		return nil
	case map[string]any:
		for k, v := range h {
			if strings.TrimSpace(k) == "" {
				return newFoxErrf(ErrConfig, stepName, "step %q: request.headers key must not be empty", stepName)
			}
			if v != nil && !isScalarHeaderVal(v) {
				return newFoxErrf(ErrConfig, stepName, "step %q: request.headers[%q] must be string, number, boolean, or null, got %T", stepName, k, v)
			}
		}
		return nil
	default:
		return newFoxErrf(ErrConfig, stepName, "step %q: request.headers must be an object or variable expression string, got %T", stepName, raw)
	}
}

func topoSortDerivedExtracts(stepName string, derivedKeys []string, cleanByRaw map[string]string, extractMap map[string]string) ([]string, error) {
	if len(derivedKeys) == 0 {
		return derivedKeys, nil
	}
	rawByClean := make(map[string]string, len(derivedKeys))
	for _, rk := range derivedKeys {
		rawByClean[cleanByRaw[rk]] = rk
	}
	deps := make(map[string][]string, len(derivedKeys))
	for _, rk := range derivedKeys {
		tmpl := strings.TrimPrefix(strings.TrimSpace(extractMap[rk]), "var:")
		selfClean := cleanByRaw[rk]
		for _, ref := range extractBareVarRefs(tmpl) {
			if depRaw, isSiblingDerived := rawByClean[ref]; isSiblingDerived {
				if ref == selfClean {
					return nil, newFoxErrf(ErrConfig, stepName, "step %q extract %q has cyclic self-reference", stepName, selfClean)
				}
				deps[rk] = append(deps[rk], depRaw)
			}
		}
	}
	state := make(map[string]int, len(derivedKeys)) // 0: unvisited, 1: visiting, 2: done
	var ordered []string
	var visit func(rk string) error
	visit = func(rk string) error {
		switch state[rk] {
		case 2:
			return nil
		case 1:
			return newFoxErrf(ErrConfig, stepName, "step %q extract has cyclic `var:` dependency involving %q", stepName, cleanByRaw[rk])
		}
		state[rk] = 1
		for _, d := range deps[rk] {
			if err := visit(d); err != nil {
				return err
			}
		}
		state[rk] = 2
		ordered = append(ordered, rk)
		return nil
	}
	for _, rk := range derivedKeys {
		if err := visit(rk); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}
