package fox

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
)

// varScope resolves variables in strict precedence order:
//
//	step > session (extracted/exported/parameter row) > platform > config > jsonFiles > env
type varScope struct {
	envName                    string
	runID                      string
	baseDir                    string
	allowedRoot                string
	cookieJar                  http.CookieJar
	dotenv                     map[string]string
	dotenvDir                  string
	jsonFiles                  []loadedJSONFile
	aiProviders                *AIProvidersConfig
	config                     map[string]any
	session                    map[string]any
	stagedSession              map[string]any
	lastFailedExtracts         map[string]any
	pendingRowVars             map[string]any
	pendingRowVarsLiteral      bool
	activeRows                 []ParameterRow
	step                       map[string]any
	platform                   map[string]any
	warnf                      func(string, ...any)
	warnedShadow               map[string]bool
	callChain                  []string
	subCaseName                string
	declaredVars               map[string]bool
	parentKeys                 map[string]bool
	warnedParent               map[string]bool
	warnings                   []string
	pendingKeys                map[string]bool
	evaluatingKey              string
	onReadKeyVal               func(key, val string)
	whenRed                    *Redactor
	inPreflight                bool
	preflightTaintedVars       map[string]bool
	preflightAllSessionTainted bool
	preflightStaticStepVars    map[string]bool
	guard                      *requestGuard
	ownSessionWrites           map[string]bool
	aiSecrets                  map[string]bool
	schemaSecrets              map[string]bool
	schemaSecretBudgetExceeded bool
	schemaSecretScanErr        schemaSecretScanFailure
	hasSchemaDrift             bool
}

type loadedJSONFile struct {
	path string
	raw  []byte
}

func newVarScope(envName string, platformVars map[string]any) *varScope {
	jar, _ := cookiejar.New(nil)
	s := &varScope{
		envName:      envName,
		cookieJar:    jar,
		config:       make(map[string]any),
		session:      make(map[string]any),
		step:         make(map[string]any),
		platform:     make(map[string]any),
		warnedShadow: make(map[string]bool),
	}
	for k, v := range platformVars {
		s.platform[k] = deepCloneValue(v)
	}
	return s
}

var timeValueType = reflect.TypeOf(time.Time{})

type cloneVisitKey struct {
	typ      reflect.Type
	ptr      uintptr
	sliceLen int
}

func deepCloneValue(v any) any {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return val
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			out[k] = item
		}
		return out
	case []string:
		return append([]string(nil), val...)
	case []byte:
		return append([]byte(nil), val...)
	}
	visited := make(map[cloneVisitKey]reflect.Value)
	return deepCloneReflectValue(reflect.ValueOf(v), visited).Interface()
}

func deepCloneReflectValue(rv reflect.Value, visited map[cloneVisitKey]reflect.Value) reflect.Value {
	if !rv.IsValid() {
		return rv
	}
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return rv
		}
		cloned := deepCloneReflectValue(rv.Elem(), visited)
		if !cloned.IsValid() {
			return rv
		}
		out := reflect.New(rv.Type()).Elem()
		out.Set(cloned)
		return out
	case reflect.Slice:
		if rv.IsNil() {
			return rv
		}
		if rv.Len() == 0 {
			return reflect.MakeSlice(rv.Type(), 0, 0)
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer(), sliceLen: rv.Len()}
		if prev, ok := visited[key]; ok {
			return prev
		}
		cp := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		visited[key] = cp
		for i := 0; i < rv.Len(); i++ {
			cp.Index(i).Set(deepCloneReflectValue(rv.Index(i), visited))
		}
		return cp
	case reflect.Map:
		if rv.IsNil() {
			return rv
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if prev, ok := visited[key]; ok {
			return prev
		}
		cp := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		visited[key] = cp
		iter := rv.MapRange()
		for iter.Next() {
			ck := deepCloneReflectValue(iter.Key(), visited)
			cv := deepCloneReflectValue(iter.Value(), visited)
			cp.SetMapIndex(ck, cv)
		}
		return cp
	case reflect.Pointer:
		if rv.IsNil() {
			return rv
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if prev, ok := visited[key]; ok {
			return prev
		}
		cp := reflect.New(rv.Type().Elem())
		visited[key] = cp
		cp.Elem().Set(deepCloneReflectValue(rv.Elem(), visited))
		return cp
	case reflect.Array:
		cp := reflect.New(rv.Type()).Elem()
		for i := 0; i < rv.Len(); i++ {
			cp.Index(i).Set(deepCloneReflectValue(rv.Index(i), visited))
		}
		return cp
	case reflect.Struct:
		if rv.Type() == timeValueType {
			return rv
		}
		cp := reflect.New(rv.Type()).Elem()
		cp.Set(rv)
		for i := 0; i < rv.NumField(); i++ {
			if cp.Field(i).CanSet() {
				cp.Field(i).Set(deepCloneReflectValue(rv.Field(i), visited))
			}
		}
		return cp
	default:
		return rv
	}
}

func checkUnexportedMutableContainers(v any) error {
	if v == nil {
		return nil
	}
	visited := make(map[cloneVisitKey]bool)
	return checkUnexportedMutableReflect(reflect.ValueOf(v), visited)
}

func checkUnexportedMutableReflect(rv reflect.Value, visited map[cloneVisitKey]bool) error {
	if !rv.IsValid() {
		return nil
	}
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		return checkUnexportedMutableReflect(rv.Elem(), visited)
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if visited[key] {
			return nil
		}
		visited[key] = true
		return checkUnexportedMutableReflect(rv.Elem(), visited)
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if visited[key] {
			return nil
		}
		visited[key] = true
		iter := rv.MapRange()
		for iter.Next() {
			if err := checkUnexportedMutableReflect(iter.Key(), visited); err != nil {
				return err
			}
			if err := checkUnexportedMutableReflect(iter.Value(), visited); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice:
		if rv.IsNil() || rv.Len() == 0 {
			return nil
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer(), sliceLen: rv.Len()}
		if visited[key] {
			return nil
		}
		visited[key] = true
		for i := 0; i < rv.Len(); i++ {
			if err := checkUnexportedMutableReflect(rv.Index(i), visited); err != nil {
				return err
			}
		}
		return nil
	case reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			if err := checkUnexportedMutableReflect(rv.Index(i), visited); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
		if rv.Type() == timeValueType {
			return nil
		}
		for i := 0; i < rv.NumField(); i++ {
			sf := rv.Type().Field(i)
			fv := rv.Field(i)
			if !sf.IsExported() {
				if hasNonNilMutableContainer(fv, make(map[cloneVisitKey]bool)) {
					return fmt.Errorf("struct %s contains unexported mutable container field %q; export the field or pass value maps/slices so scope isolation can be enforced", rv.Type(), sf.Name)
				}
				continue
			}
			if err := checkUnexportedMutableReflect(fv, visited); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func hasNonNilMutableContainer(rv reflect.Value, visited map[cloneVisitKey]bool) bool {
	if !rv.IsValid() {
		return false
	}
	switch rv.Kind() {
	case reflect.Map:
		return !rv.IsNil()
	case reflect.Slice:
		return !rv.IsNil()
	case reflect.Interface:
		if rv.IsNil() {
			return false
		}
		return hasNonNilMutableContainer(rv.Elem(), visited)
	case reflect.Pointer:
		if rv.IsNil() {
			return false
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if visited[key] {
			return true
		}
		visited[key] = true
		return hasNonNilMutableContainer(rv.Elem(), visited)
	case reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			if hasNonNilMutableContainer(rv.Index(i), visited) {
				return true
			}
		}
		return false
	case reflect.Struct:
		if rv.Type() == timeValueType {
			return false
		}
		for i := 0; i < rv.NumField(); i++ {
			if hasNonNilMutableContainer(rv.Field(i), visited) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (s *varScope) cloneForSubCase(explicitVars map[string]any, subCfg *Config) *varScope {
	isolated := (subCfg != nil && subCfg.IsolatedScope) || IsSubCaseIsolationEnabled()
	child := &varScope{
		envName:      s.envName,
		runID:        s.runID,
		activeRows:   s.activeRows,
		baseDir:      s.baseDir,
		allowedRoot:  s.allowedRoot,
		cookieJar:    s.cookieJar,
		dotenv:       s.dotenv,
		config:       make(map[string]any),
		session:      make(map[string]any),
		step:         make(map[string]any),
		platform:     make(map[string]any, len(s.platform)),
		warnf:        s.warnf,
		warnedShadow: s.warnedShadow,
		onReadKeyVal: s.onReadKeyVal,
		callChain:    append([]string(nil), s.callChain...),
	}
	for k, v := range s.platform {
		child.platform[k] = deepCloneValue(v)
	}
	for sec := range s.schemaSecrets {
		child.noteSchemaSecret(sec)
	}
	if s.schemaSecretBudgetExceeded {
		child.schemaSecretBudgetExceeded = true
	}
	child.hasSchemaDrift = s.hasSchemaDrift
	child.aiProviders = s.aiProviders.clone()
	if !isolated {
		child.jsonFiles = append([]loadedJSONFile(nil), s.jsonFiles...)
		for k, v := range s.config {
			child.config[k] = deepCloneValue(v)
		}
		for k, v := range s.session {
			child.session[k] = deepCloneValue(v)
		}
		for k, v := range s.step {
			child.session[k] = deepCloneValue(v)
		}
	}

	// Shield declared OptionalVars and sub-case Config.WithVariables defaults from
	// accidental parent variable collisions when not explicitly supplied on CallRefCase.WithVariables.
	if subCfg != nil {
		reqSet := make(map[string]bool, len(subCfg.RequiredInputs))
		for _, req := range subCfg.RequiredInputs {
			reqSet[req] = true
		}
		for k := range subCfg.Variables {
			if _, explicitlyPassed := explicitVars[k]; explicitlyPassed || reqSet[k] {
				continue
			}
			delete(child.session, k)
			delete(child.config, k)
		}
		for k, defVal := range subCfg.OptionalInputs {
			if _, explicitlyPassed := explicitVars[k]; explicitlyPassed {
				continue
			}
			delete(child.session, k)
			delete(child.config, k)
			child.config[k] = deepCloneValue(defVal)
		}
	}

	for k, v := range explicitVars {
		child.session[k] = deepCloneValue(v)
	}

	// Opt-in implicit parent variable read tracking when sub-case declares input contract.
	if subCfg != nil && !isolated && (len(subCfg.RequiredInputs) > 0 || len(subCfg.OptionalInputs) > 0) {
		child.subCaseName = subCfg.Name
		child.declaredVars = make(map[string]bool)
		for _, req := range subCfg.RequiredInputs {
			child.declaredVars[req] = true
		}
		for opt := range subCfg.OptionalInputs {
			child.declaredVars[opt] = true
		}
		for exp := range explicitVars {
			child.declaredVars[exp] = true
		}
		for local := range subCfg.Variables {
			child.declaredVars[local] = true
		}
		child.parentKeys = make(map[string]bool)
		for k := range s.config {
			if !child.declaredVars[k] {
				child.parentKeys[k] = true
			}
		}
		for k := range s.session {
			if !child.declaredVars[k] {
				child.parentKeys[k] = true
			}
		}
		for k := range s.step {
			if !child.declaredVars[k] {
				child.parentKeys[k] = true
			}
		}
		child.warnedParent = make(map[string]bool)
	}
	return child
}

// cloneIsolatedRowScope creates a per-row scope for declarative `parameters`
// execution with its own clean session variables and fresh CookieJar, matching
// Runner.RunWithParameters isolation.
func (s *varScope) cloneIsolatedRowScope() *varScope {
	var jar http.CookieJar
	if s.cookieJar != nil {
		jar, _ = cookiejar.New(nil)
	}
	child := &varScope{
		envName:      s.envName,
		runID:        s.runID,
		activeRows:   s.activeRows,
		baseDir:      s.baseDir,
		allowedRoot:  s.allowedRoot,
		cookieJar:    jar,
		dotenv:       s.dotenv,
		jsonFiles:    append([]loadedJSONFile(nil), s.jsonFiles...),
		aiProviders:  s.aiProviders.clone(),
		config:       make(map[string]any, len(s.config)),
		session:      make(map[string]any),
		step:         make(map[string]any),
		platform:     make(map[string]any, len(s.platform)),
		warnf:        s.warnf,
		warnedShadow: s.warnedShadow,
		onReadKeyVal: s.onReadKeyVal,
		callChain:    append([]string(nil), s.callChain...),
	}
	for k, v := range s.config {
		child.config[k] = deepCloneValue(v)
	}
	for k, v := range s.platform {
		child.platform[k] = deepCloneValue(v)
	}
	for sec := range s.schemaSecrets {
		child.noteSchemaSecret(sec)
	}
	if s.schemaSecretBudgetExceeded {
		child.schemaSecretBudgetExceeded = true
	}
	child.hasSchemaDrift = s.hasSchemaDrift
	return child
}

func (s *varScope) loadJSONFile(path string) error {
	_, err := s.loadJSONFileBytes(path)
	return err
}

func (s *varScope) checkPathBoundary(candidate string) (string, error) {
	if s.allowedRoot == "" {
		return candidate, nil
	}
	if err := enforceWorkspaceBoundary(s.allowedRoot, candidate); err != nil {
		return "", err
	}
	return filepath.Clean(candidate), nil
}

// errWorkspaceEscape marks a path that resolves outside the workspace boundary.
var errWorkspaceEscape = errors.New("path escapes workspace")

// isRootEscape reports whether err came from os.Root refusing a path (or a
// symlink) that leaves the root. os does not export a sentinel for this, so
// match the stable message of the wrapped error.
func isRootEscape(err error) bool {
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return pe.Err.Error() == "path escapes from parent"
	}
	return false
}

// workspaceRel returns the directory to anchor an os.Root at and targetPath
// relative to it. Lexical escapes are rejected before touching the target.
// Both the configured root and its physical path (symlinked checkout) are
// accepted.
func workspaceRel(allowedRoot, targetPath string) (rootDir, rel string, err error) {
	absRoot, err := filepath.Abs(allowedRoot)
	if err != nil {
		return "", "", err
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", "", err
	}
	rel, err = filepath.Rel(absRoot, absTarget)
	if err == nil && filepath.IsLocal(rel) {
		return absRoot, rel, nil
	}
	realRoot, resolveErr := filepath.EvalSymlinks(absRoot)
	if resolveErr != nil {
		return "", "", errWorkspaceEscape
	}
	rel, err = filepath.Rel(realRoot, absTarget)
	if err != nil || !filepath.IsLocal(rel) {
		return "", "", errWorkspaceEscape
	}
	return realRoot, rel, nil
}

func workspaceBlocked(path, allowedRoot string, cause error) error {
	return newFoxErrf(ErrConfig, "", "platform mode blocked access to path %q outside workspace boundary %q: %w", path, allowedRoot, cause)
}

// openInWorkspace opens path through an os.Root anchored at allowedRoot, so the
// boundary check and the open are one operation and a symlink swapped in after
// enforceWorkspaceBoundary cannot redirect the open outside the workspace.
// With an empty allowedRoot it behaves like os.OpenFile. Only boundary
// violations are reported as "blocked"; ordinary I/O errors inside the
// workspace (permission, not-exist, too many files) are returned as-is.
func openInWorkspace(allowedRoot, path string, flag int, perm os.FileMode) (*os.File, error) {
	if strings.TrimSpace(allowedRoot) == "" {
		return os.OpenFile(path, flag, perm)
	}
	rootDir, rel, err := workspaceRel(allowedRoot, path)
	if err != nil {
		return nil, workspaceBlocked(path, allowedRoot, err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, newFoxErrf(ErrConfig, "", "open workspace root %q: %w", allowedRoot, err)
	}
	defer root.Close()
	f, err := root.OpenFile(rel, flag, perm)
	if err != nil {
		if isRootEscape(err) {
			return nil, workspaceBlocked(path, allowedRoot, err)
		}
		return nil, err
	}
	return f, nil
}

// readFileInWorkspace is os.ReadFile constrained by openInWorkspace.
func readFileInWorkspace(allowedRoot, path string) ([]byte, error) {
	f, err := openInWorkspace(allowedRoot, path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// enforceWorkspaceBoundary validates targetPath against allowedRoot without
// opening it. A missing target is allowed (search fallbacks, new sink files);
// a missing or unopenable workspace root fails closed.
func enforceWorkspaceBoundary(allowedRoot, targetPath string) error {
	rootDir, rel, err := workspaceRel(allowedRoot, targetPath)
	if err != nil {
		if errors.Is(err, errWorkspaceEscape) {
			return workspaceBlocked(targetPath, allowedRoot, err)
		}
		return newFoxErrf(ErrConfig, "", "resolve workspace path %q: %w", targetPath, err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return newFoxErrf(ErrConfig, "", "open workspace root %q: %w", allowedRoot, err)
	}
	defer root.Close()
	// Root.Lstat-style lookup: refuses symlinks escaping the workspace
	// without probing their targets, including dangling links.
	if _, err := root.Stat(rel); err != nil && !os.IsNotExist(err) {
		if isRootEscape(err) {
			return workspaceBlocked(targetPath, allowedRoot, err)
		}
		return newFoxErrf(ErrConfig, "", "stat workspace path %q: %w", targetPath, err)
	}
	return nil
}

func (s *varScope) resolveFilePath(path string) (string, error) {
	resolved, err := s.expandPathExpr(path)
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(resolved) {
		return s.checkPathBoundary(resolved)
	}
	startDir := s.effectiveBaseDir()
	// Direct match in startDir always wins.
	direct := filepath.Join(startDir, resolved)
	if _, err := s.checkPathBoundary(direct); err != nil {
		return "", err
	}
	if fileExists(direct) {
		return direct, nil
	}
	// If running from a nested business module subfolder (e.g. testcase/shop/app/auth),
	// walk upward until the nearest client-end root matching the config/data marker.
	// Never cross past a directory that already owns its own marker so missing env
	// configs fail strictly instead of leaking from another directory.
	slashRel := filepath.ToSlash(filepath.Clean(resolved))
	markers := []string{"config", "data"}
	if strings.HasPrefix(slashRel, "config/") {
		markers = []string{"config"}
	} else if strings.HasPrefix(slashRel, "data/") {
		markers = []string{"data"}
	}
	ancestors := findAncestorRootsBounded(startDir, s.allowedRoot, markers...)
	for _, endDir := range ancestors {
		cand := filepath.Join(endDir, resolved)
		if _, err := s.checkPathBoundary(cand); err != nil {
			return "", err
		}
		if fileExists(cand) {
			return cand, nil
		}
	}
	if len(ancestors) > 0 {
		return s.checkPathBoundary(filepath.Join(ancestors[0], resolved))
	}
	return s.checkPathBoundary(direct)
}

// resolveAssetPath resolves a relative template or binary test asset (e.g.
// "data/files/sample.png") using Scheme A environment-override +
// client-end ancestor root lookup.
func (s *varScope) resolveAssetPath(path string) (string, error) {
	return s.resolveJSONTemplatePath(path)
}

// resolveJSONTemplatePath resolves a request template file passed to WithJSONFile:
//   - Scheme A ("data/login_by_tel.json", no {env}): checks env override
//     "config/{env}/data/login_by_tel.json" first, then shared "data/login_by_tel.json".
//   - Also supports "cases/login_by_tel.json" ("data/{env}/cases/..." -> "cases/...")
//     and explicit "{env}" paths ("config/{env}/data/..." -> "data/...",
//     "data/{env}/cases/..." -> "cases/...").
//   - Supports nested module subfolders (e.g. testcase/shop/app/auth/) by resolving
//     against both the subfolder and the nearest ancestor client-end root.
func (s *varScope) resolveJSONTemplatePath(path string) (string, error) {
	hasEnvPlaceholder := strings.Contains(path, "{env}")
	resolved, err := s.expandPathExpr(path)
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(resolved) {
		return s.checkPathBoundary(resolved)
	}
	startDir := s.effectiveBaseDir()
	roots := append([]string{startDir}, findAncestorRootsBounded(startDir, s.allowedRoot, "config", "data", "cases")...)

	slashRel := filepath.ToSlash(filepath.Clean(resolved))
	var candidates []string
	switch {
	case hasEnvPlaceholder || strings.HasPrefix(slashRel, "config/") || (strings.HasPrefix(slashRel, "data/") && s.envName != "" && strings.HasPrefix(slashRel, "data/"+s.envName+"/")):
		for _, r := range roots {
			candidates = append(candidates, filepath.Join(r, resolved))
		}
		if s.envName != "" {
			for _, prefix := range []string{"config/" + s.envName + "/", "data/" + s.envName + "/"} {
				if strings.HasPrefix(slashRel, prefix) {
					fallbackRel := filepath.FromSlash(strings.TrimPrefix(slashRel, prefix))
					for _, r := range roots {
						candidates = append(candidates, filepath.Join(r, fallbackRel))
					}
					break
				}
			}
		}
	case strings.HasPrefix(slashRel, "cases/"):
		// Legacy layout: try data/<env>/cases/<file> override first, then shared cases/<file>.
		if s.envName != "" {
			envOverride := filepath.Join("data", s.envName, resolved)
			for _, r := range roots {
				candidates = append(candidates, filepath.Join(r, envOverride))
			}
		}
		for _, r := range roots {
			candidates = append(candidates, filepath.Join(r, resolved))
		}
	default:
		// Scheme A default (e.g. "data/login_by_tel.json"): try config/<env>/<rel> override first, then shared <rel>.
		if s.envName != "" {
			envOverride := filepath.Join("config", s.envName, resolved)
			for _, r := range roots {
				candidates = append(candidates, filepath.Join(r, envOverride))
			}
		}
		for _, r := range roots {
			candidates = append(candidates, filepath.Join(r, resolved))
		}
	}

	for _, c := range candidates {
		if _, err := s.checkPathBoundary(c); err != nil {
			return "", err
		}
		if fileExists(c) {
			return c, nil
		}
	}
	// Return the most helpful primary path for the caller's error message.
	if len(candidates) > 0 {
		return s.checkPathBoundary(candidates[len(candidates)-1])
	}
	return s.checkPathBoundary(filepath.Join(startDir, resolved))
}

func (s *varScope) expandPathExpr(path string) (string, error) {
	resolved := strings.ReplaceAll(path, "{env}", s.envName)
	if strings.Contains(resolved, "$") {
		v, err := s.evalString(resolved)
		if err != nil {
			return "", fmt.Errorf("resolve json file path %q: %w", path, err)
		}
		resolved = v
	}
	return resolved, nil
}

func (s *varScope) effectiveBaseDir() string {
	if s.baseDir != "" {
		return s.baseDir
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// findNearestAncestorRoot returns the closest directory at or above startDir
// containing any of markers, stopping at go.mod.
func findNearestAncestorRoot(startDir string, markers ...string) (string, bool) {
	return findNearestAncestorRootBounded(startDir, "", markers...)
}

func findNearestAncestorRootBounded(startDir, allowedRoot string, markers ...string) (string, bool) {
	if allowedRoot != "" && enforceWorkspaceBoundary(allowedRoot, startDir) != nil {
		return "", false
	}
	if dirExistsInMarkers(startDir, allowedRoot, markers...) {
		abs, err := filepath.Abs(startDir)
		if err == nil {
			return abs, true
		}
	}
	roots := findAncestorRootsBounded(startDir, allowedRoot, markers...)
	if len(roots) > 0 {
		return roots[0], true
	}
	return "", false
}

// findAncestorRoots walks level-by-level above startDir up to go.mod and returns
// every ancestor directory (closest first) containing any of markers.
func findAncestorRoots(startDir string, markers ...string) []string {
	return findAncestorRootsBounded(startDir, "", markers...)
}

func findAncestorRootsBounded(startDir, allowedRoot string, markers ...string) []string {
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return nil
	}
	var out []string
	cur := absStart
	for i := 0; i < 10; i++ {
		if allowedRoot != "" && enforceWorkspaceBoundary(allowedRoot, cur) != nil {
			break
		}
		if cur != absStart && dirExistsInMarkers(cur, allowedRoot, markers...) {
			out = append(out, cur)
		}
		if fileExistsBounded(filepath.Join(cur, "go.mod"), allowedRoot) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return out
}

func dirExistsInMarkers(dir, allowedRoot string, markers ...string) bool {
	for _, m := range markers {
		path := filepath.Join(dir, m)
		if (allowedRoot == "" || enforceWorkspaceBoundary(allowedRoot, path) == nil) && dirExists(path) {
			return true
		}
	}
	return false
}

func (s *varScope) loadJSONFileBytes(path string) ([]byte, error) {
	resolved, err := s.resolveFilePath(path)
	if err != nil {
		return nil, err
	}
	raw, err := readFileInWorkspace(s.allowedRoot, resolved)
	if err != nil {
		return nil, fmt.Errorf("read json file %q: %w", resolved, err)
	}
	if !gjson.ValidBytes(raw) {
		return nil, fmt.Errorf("invalid json in file %q", resolved)
	}
	s.jsonFiles = append(s.jsonFiles, loadedJSONFile{path: resolved, raw: raw})
	return raw, nil
}

func (s *varScope) setConfigVars(vars map[string]any) error {
	return s.evalMapMultiPass(vars, s.config, "config variable")
}

// pushStepVars pushes a new step-local variable frame onto s.step, inheriting
// any enclosing step variables (for nested DynamicSteps) and returning a
// restore closure that pops the frame.
func (s *varScope) pushStepVars(vars map[string]any) (func(), error) {
	return s.pushStepVarsWithLiterals(vars, nil)
}

func (s *varScope) pushStepVarsWithLiterals(vars, literalVars map[string]any) (func(), error) {
	prev := s.step
	next := make(map[string]any, len(prev)+len(literalVars)+len(vars))
	for k, v := range prev {
		next[k] = v
	}
	for k, v := range literalVars {
		next[k] = deepCloneValue(v)
	}
	s.step = next
	if err := s.evalMapMultiPass(vars, s.step, "step variable"); err != nil {
		s.step = prev
		return func() {}, err
	}
	return func() {
		s.step = prev
	}, nil
}

// evalMapMultiPass evaluates a map of variables deterministically across
// multiple passes so intra-map references (e.g. "b": "$a") work regardless of
// Go map iteration order and never silently fall back to shadowed outer values
// while a sibling key in the same map is still pending.
func (s *varScope) evalMapMultiPass(src, dst map[string]any, label string) error {
	if len(src) == 0 {
		return nil
	}
	pending := make([]string, 0, len(src))
	pendingSet := make(map[string]bool, len(src))
	for k := range src {
		pending = append(pending, k)
		pendingSet[k] = true
	}
	sort.Strings(pending)

	prevPending := s.pendingKeys
	prevEvaluating := s.evaluatingKey
	s.pendingKeys = pendingSet
	defer func() {
		s.pendingKeys = prevPending
		s.evaluatingKey = prevEvaluating
	}()

	for len(pending) > 0 {
		var next []string
		var firstErr error
		var firstKey string
		progressed := false
		for _, k := range pending {
			s.evaluatingKey = k
			evaluated, err := s.evalValue(src[k])
			if err != nil {
				if firstErr == nil {
					firstErr = err
					firstKey = k
				}
				next = append(next, k)
				continue
			}
			dst[k] = evaluated
			delete(pendingSet, k)
			progressed = true
		}
		if !progressed {
			if len(pending) > 1 {
				return fmt.Errorf("%s cyclic or unresolved dependency among [%s] (%q: %w)", label, strings.Join(pending, ", "), firstKey, firstErr)
			}
			return fmt.Errorf("%s %q: %w", label, firstKey, firstErr)
		}
		pending = next
	}
	return nil
}

func (s *varScope) setSessionVar(name string, val any) {
	s.session[name] = val
	if s.ownSessionWrites == nil {
		s.ownSessionWrites = make(map[string]bool)
	}
	s.ownSessionWrites[name] = true
	if s.declaredVars != nil {
		s.declaredVars[name] = true
		delete(s.parentKeys, name)
	}
}

func (s *varScope) noteAISecret(secret string) {
	if s == nil {
		return
	}
	k := strings.TrimSpace(secret)
	if k == "" {
		return
	}
	if s.aiSecrets == nil {
		s.aiSecrets = make(map[string]bool)
	}
	s.aiSecrets[k] = true
}

func (s *varScope) noteSchemaSecret(secret string) {
	if s == nil {
		return
	}
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return
	}
	if s.schemaSecrets == nil {
		s.schemaSecrets = make(map[string]bool)
	}
	s.schemaSecrets[secret] = true
	s.schemaSecrets[trimmed] = true
}

func (s *varScope) noteShadowPlatform(tier, name string) {
	if _, ok := s.platform[name]; !ok {
		return
	}
	if s.warnedShadow == nil {
		s.warnedShadow = make(map[string]bool)
	}
	key := tier + ":" + name
	if s.warnedShadow[key] {
		return
	}
	s.warnedShadow[key] = true
	if s.warnf != nil {
		s.warnf("[WARN] %s variable %q shadows platform variable (use ${PLATFORM(%s)} to read platform value)\n", tier, name, name)
	}
}

func (s *varScope) noteImplicitParentRead(name string) {
	if s.parentKeys == nil || !s.parentKeys[name] || (s.declaredVars != nil && s.declaredVars[name]) {
		return
	}
	if _, inStep := s.step[name]; inStep {
		return
	}
	if s.warnedParent[name] {
		return
	}
	s.warnedParent[name] = true
	msg := fmt.Sprintf("sub-case %q implicitly read parent variable %q not declared in RequireVars/OptionalVars", s.subCaseName, name)
	s.warnings = append(s.warnings, msg)
	if s.warnf != nil {
		s.warnf("[WARN] %s\n", msg)
	}
}

func (s *varScope) lookupVar(name string) (any, bool) {
	if s.pendingKeys != nil && s.pendingKeys[name] && name != s.evaluatingKey {
		return nil, false
	}
	if v, ok := s.step[name]; ok {
		s.noteShadowPlatform("step", name)
		return v, true
	}
	if v, ok := s.stagedSession[name]; ok {
		s.noteShadowPlatform("session", name)
		return v, true
	}
	if v, ok := s.session[name]; ok {
		s.noteShadowPlatform("session", name)
		s.noteImplicitParentRead(name)
		return v, true
	}
	if v, ok := s.platform[name]; ok {
		return v, true
	}
	if v, ok := s.config[name]; ok {
		s.noteImplicitParentRead(name)
		return v, true
	}
	if name == "FOX_RUN_ID" && s.runID != "" {
		return s.runID, true
	}
	return nil, false
}

func (s *varScope) lookupEnv(name string) (string, bool) {
	notify := func(val string) string {
		if s.onReadKeyVal != nil && val != "" {
			s.onReadKeyVal(name, val)
		}
		return val
	}
	if v, ok := s.platform[name]; ok {
		return notify(formatScalar(v)), true
	}
	if v, ok := os.LookupEnv(name); ok {
		return notify(v), true
	}
	baseDir := s.effectiveBaseDir()
	if s.dotenv == nil || s.dotenvDir != baseDir {
		s.dotenv = loadDotEnvFilesCached(baseDir, s.envName, s.allowedRoot)
		s.dotenvDir = baseDir
	}
	if v, ok := s.dotenv[name]; ok {
		return notify(v), true
	}
	if name == "FOX_RUN_ID" && s.runID != "" {
		return s.runID, true
	}
	return "", false
}

func (s *varScope) lookupJSONPath(fileOverride, path string) (any, bool, error) {
	gpath := jsonPathToGJSON(path, false)
	if fileOverride != "" {
		resolved, err := s.resolveFilePath(strings.TrimSpace(fileOverride))
		if err != nil {
			return nil, false, err
		}
		raw, err := readFileInWorkspace(s.allowedRoot, resolved)
		if err != nil {
			return nil, false, fmt.Errorf("read json file %q: %w", resolved, err)
		}
		res := gjson.GetBytes(raw, gpath)
		if !res.Exists() {
			return nil, false, nil
		}
		val, err := decodeGJSONResult(res)
		return val, true, err
	}
	// Search loaded JSON files in reverse order (later files override earlier).
	for i := len(s.jsonFiles) - 1; i >= 0; i-- {
		res := gjson.GetBytes(s.jsonFiles[i].raw, gpath)
		if res.Exists() {
			val, err := decodeGJSONResult(res)
			return val, true, err
		}
	}
	return nil, false, nil
}

// evalValue recursively resolves variable expressions inside maps, slices, and
// strings while preserving native Go/JSON types for whole-value references,
// rejecting cyclic value graphs and unexported mutable container fields.
func (s *varScope) evalValue(v any) (any, error) {
	return s.evalValueVisited(v, nil, "request body")
}

func (s *varScope) evalValueVisited(v any, visiting map[cloneVisitKey]bool, path string) (any, error) {
	switch val := v.(type) {
	case nil:
		return nil, nil
	case string:
		s.guard.check(path, val, true)
		return s.evalStringTyped(val)
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return val, nil
	case map[string]any:
		ptr := reflect.ValueOf(val).Pointer()
		var key cloneVisitKey
		if ptr != 0 {
			if visiting == nil {
				visiting = make(map[cloneVisitKey]bool)
			}
			key = cloneVisitKey{typ: reflect.TypeOf(val), ptr: ptr}
			if visiting[key] {
				return nil, fmt.Errorf("cyclic map reference detected")
			}
			visiting[key] = true
			defer delete(visiting, key)
		}
		out := make(map[string]any, len(val))
		for k, item := range val {
			s.guard.check(path+" key", k, false)
			ev, err := s.evalValueVisited(item, visiting, path+"."+k)
			if err != nil {
				return nil, fmt.Errorf("field %q: %w", k, err)
			}
			out[k] = ev
		}
		return out, nil
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			s.guard.check(path+" key", k, false)
			s.guard.check(path+"."+k, item, true)
			ev, err := s.evalString(item)
			if err != nil {
				return nil, fmt.Errorf("field %q: %w", k, err)
			}
			out[k] = ev
		}
		return out, nil
	case []any:
		var key cloneVisitKey
		if len(val) > 0 {
			if visiting == nil {
				visiting = make(map[cloneVisitKey]bool)
			}
			key = cloneVisitKey{typ: reflect.TypeOf(val), ptr: reflect.ValueOf(val).Pointer(), sliceLen: len(val)}
			if visiting[key] {
				return nil, fmt.Errorf("cyclic slice reference detected")
			}
			visiting[key] = true
			defer delete(visiting, key)
		}
		out := make([]any, len(val))
		for i, item := range val {
			ev, err := s.evalValueVisited(item, visiting, fmt.Sprintf("%s[%d]", path, i))
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			out[i] = ev
		}
		return out, nil
	case []string:
		if val == nil {
			return []string(nil), nil
		}
		out := make([]string, len(val))
		for i, item := range val {
			s.guard.check(fmt.Sprintf("%s[%d]", path, i), item, true)
			ev, err := s.evalString(item)
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			out[i] = ev
		}
		return out, nil
	case []map[string]any:
		if val == nil {
			return []map[string]any(nil), nil
		}
		var key cloneVisitKey
		if len(val) > 0 {
			if visiting == nil {
				visiting = make(map[cloneVisitKey]bool)
			}
			key = cloneVisitKey{typ: reflect.TypeOf(val), ptr: reflect.ValueOf(val).Pointer(), sliceLen: len(val)}
			if visiting[key] {
				return nil, fmt.Errorf("cyclic slice reference detected")
			}
			visiting[key] = true
			defer delete(visiting, key)
		}
		out := make([]map[string]any, len(val))
		for i, item := range val {
			if item == nil {
				out[i] = nil
				continue
			}
			ev, err := s.evalValueVisited(item, visiting, fmt.Sprintf("%s[%d]", path, i))
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			out[i] = ev.(map[string]any)
		}
		return out, nil
	case []map[string]string:
		if val == nil {
			return []map[string]string(nil), nil
		}
		out := make([]map[string]string, len(val))
		for i, item := range val {
			if item == nil {
				out[i] = nil
				continue
			}
			m := make(map[string]string, len(item))
			for k, sv := range item {
				s.guard.check(path+" key", k, false)
				s.guard.check(fmt.Sprintf("%s[%d].%s", path, i, k), sv, true)
				ev, err := s.evalString(sv)
				if err != nil {
					return nil, fmt.Errorf("index %d field %q: %w", i, k, err)
				}
				m[k] = ev
			}
			out[i] = m
		}
		return out, nil
	default:
		if visiting == nil {
			visiting = make(map[cloneVisitKey]bool)
		}
		if err := checkAcyclicAndIsolatableReflect(reflect.ValueOf(v), visiting); err != nil {
			return nil, err
		}
		s.guard.container(path, reflect.ValueOf(v), 0)
		return deepCloneValue(v), nil
	}
}

func checkAcyclicAndIsolatableReflect(rv reflect.Value, visiting map[cloneVisitKey]bool) error {
	if !rv.IsValid() {
		return nil
	}
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		return checkAcyclicAndIsolatableReflect(rv.Elem(), visiting)
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if visiting[key] {
			return fmt.Errorf("cyclic pointer reference detected (%s)", rv.Type())
		}
		visiting[key] = true
		defer delete(visiting, key)
		return checkAcyclicAndIsolatableReflect(rv.Elem(), visiting)
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if visiting[key] {
			return fmt.Errorf("cyclic map reference detected (%s)", rv.Type())
		}
		visiting[key] = true
		defer delete(visiting, key)
		iter := rv.MapRange()
		for iter.Next() {
			if err := checkAcyclicAndIsolatableReflect(iter.Key(), visiting); err != nil {
				return err
			}
			if err := checkAcyclicAndIsolatableReflect(iter.Value(), visiting); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice:
		if rv.IsNil() || rv.Len() == 0 {
			return nil
		}
		key := cloneVisitKey{typ: rv.Type(), ptr: rv.Pointer(), sliceLen: rv.Len()}
		if visiting[key] {
			return fmt.Errorf("cyclic slice reference detected (%s)", rv.Type())
		}
		visiting[key] = true
		defer delete(visiting, key)
		for i := 0; i < rv.Len(); i++ {
			if err := checkAcyclicAndIsolatableReflect(rv.Index(i), visiting); err != nil {
				return err
			}
		}
		return nil
	case reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			if err := checkAcyclicAndIsolatableReflect(rv.Index(i), visiting); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
		if rv.Type() == timeValueType {
			return nil
		}
		for i := 0; i < rv.NumField(); i++ {
			sf := rv.Type().Field(i)
			fv := rv.Field(i)
			if !sf.IsExported() {
				if hasNonNilMutableContainer(fv, make(map[cloneVisitKey]bool)) {
					return fmt.Errorf("struct %s contains unexported mutable container field %q; export the field or pass value maps/slices so scope isolation can be enforced", rv.Type(), sf.Name)
				}
				continue
			}
			if err := checkAcyclicAndIsolatableReflect(fv, visiting); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func (s *varScope) evalString(input string) (string, error) {
	v, err := s.evalStringTyped(input)
	if err != nil {
		return "", err
	}
	return formatScalar(v), nil
}

func (s *varScope) evalBareJSONPathWithKey(trimmed string) (any, string, error) {
	pathExpr := trimmed
	if rest := trimmed[2:]; strings.Contains(rest, "$") {
		evRest, err := s.evalString(rest)
		if err != nil {
			return nil, "", err
		}
		pathExpr = trimmed[:2] + evRest
	}
	val, found, err := s.lookupJSONPath("", pathExpr)
	if err != nil {
		return nil, "", err
	}
	if !found {
		return nil, "", newFoxErrf(ErrConfig, "", "JSONPath %q not found in loaded data files", pathExpr)
	}
	return val, assertionFieldKey(pathExpr), nil
}

func (s *varScope) evalDisplayString(input string, red *Redactor) (string, error) {
	if !strings.Contains(input, "$") {
		if red != nil && !red.IsOff() {
			return red.redactKeyValLabels(input), nil
		}
		return input, nil
	}
	trimmed := strings.TrimSpace(input)
	if (strings.HasPrefix(trimmed, "$.") || strings.HasPrefix(trimmed, "$[")) && !strings.HasPrefix(trimmed, "$$") {
		val, leafKey, err := s.evalBareJSONPathWithKey(trimmed)
		if err != nil {
			return "", err
		}
		str := formatScalar(val)
		if !red.IsOff() {
			if red.IsSensitiveKey(leafKey) {
				str = red.MaskValue(str)
			} else {
				str = red.redactKeyValLabels(red.ScrubText(str))
			}
		}
		return str, nil
	}
	tokens := scanExprTokens(input)
	if len(tokens) == 0 {
		if red != nil && !red.IsOff() {
			return red.redactKeyValLabels(input), nil
		}
		return input, nil
	}
	var b strings.Builder
	last := 0
	for _, tok := range tokens {
		b.WriteString(input[last:tok.start])
		if tok.isLiteral {
			b.WriteString(tok.literal)
		} else {
			val, keyHint, err := s.evalSingleExprWithKey(tok.inner)
			if err != nil {
				return "", err
			}
			str := formatScalar(val)
			if red != nil && !red.IsOff() {
				if keyHint != "" && red.IsSensitiveKey(keyHint) {
					str = red.MaskValue(str)
				} else {
					str = red.ScrubText(str)
				}
			}
			b.WriteString(str)
		}
		last = tok.end
	}
	b.WriteString(input[last:])
	out := b.String()
	if red != nil && !red.IsOff() {
		out = red.redactKeyValLabels(out)
	}
	return out, nil
}

type exprToken struct {
	start     int
	end       int
	inner     string
	isLiteral bool
	literal   string
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentCont(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

// scanExprTokens scans input for `$$` literal `$` escapes, balanced `${...}`
// expressions (supporting nested `${...}` inside function arguments), and bare
// `$identifier` tokens.
func scanExprTokens(input string) []exprToken {
	if !strings.Contains(input, "$") {
		return nil
	}
	var tokens []exprToken
	n := len(input)
	for i := 0; i < n-1; i++ {
		if input[i] != '$' {
			continue
		}
		next := input[i+1]
		if next == '$' {
			tokens = append(tokens, exprToken{
				start:     i,
				end:       i + 2,
				isLiteral: true,
				literal:   "$",
			})
			i++
			continue
		}
		if next == '{' {
			depth := 1
			var quote byte
			escaped := false
			closedAt := -1
			for j := i + 2; j < n; j++ {
				c := input[j]
				if escaped {
					escaped = false
					continue
				}
				if quote != 0 {
					if c == '\\' {
						escaped = true
					} else if c == quote {
						quote = 0
					}
					continue
				}
				if c == '"' || c == '\'' {
					quote = c
					continue
				}
				if c == '{' {
					depth++
				} else if c == '}' {
					depth--
					if depth == 0 {
						closedAt = j
						break
					}
				}
			}
			if closedAt > i+1 {
				tokens = append(tokens, exprToken{
					start: i,
					end:   closedAt + 1,
					inner: strings.TrimSpace(input[i+2 : closedAt]),
				})
				i = closedAt
			}
			continue
		}
		if isIdentStart(next) {
			j := i + 2
			for j < n && isIdentCont(input[j]) {
				j++
			}
			tokens = append(tokens, exprToken{
				start: i,
				end:   j,
				inner: input[i+1 : j],
			})
			i = j - 1
		}
	}
	return tokens
}

func (s *varScope) evalStringTyped(input string) (any, error) {
	if !strings.Contains(input, "$") {
		return input, nil
	}
	trimmed := strings.TrimSpace(input)
	if (strings.HasPrefix(trimmed, "$.") || strings.HasPrefix(trimmed, "$[")) && !strings.HasPrefix(trimmed, "$$") {
		val, _, err := s.evalBareJSONPathWithKey(trimmed)
		return val, err
	}
	tokens := scanExprTokens(input)
	if len(tokens) == 0 {
		return input, nil
	}
	// Whole-value reference: preserve exact Go/JSON type.
	if len(tokens) == 1 && tokens[0].start == 0 && tokens[0].end == len(input) {
		if tokens[0].isLiteral {
			return tokens[0].literal, nil
		}
		return s.evalSingleExpr(tokens[0].inner)
	}
	var b strings.Builder
	last := 0
	for _, tok := range tokens {
		b.WriteString(input[last:tok.start])
		if tok.isLiteral {
			b.WriteString(tok.literal)
		} else {
			val, err := s.evalSingleExpr(tok.inner)
			if err != nil {
				return nil, err
			}
			b.WriteString(formatScalar(val))
		}
		last = tok.end
	}
	b.WriteString(input[last:])
	return b.String(), nil
}

func (s *varScope) evalSingleExpr(expr string) (any, error) {
	val, _, err := s.evalSingleExprWithKey(expr)
	return val, err
}

func (s *varScope) evalSingleExprWithKey(expr string) (any, string, error) {
	expr = strings.TrimSpace(expr)
	// 1. ${ENV(NAME)}
	if inner, ok := parseFuncCall(expr, "ENV"); ok {
		envKey := strings.TrimSpace(inner)
		if strings.Contains(envKey, "$") {
			ev, err := s.evalString(envKey)
			if err != nil {
				return nil, "", err
			}
			envKey = strings.TrimSpace(ev)
		}
		val, found := s.lookupEnv(envKey)
		if !found {
			return nil, "", newFoxErrf(ErrConfig, "", "environment variable %q not set", envKey)
		}
		return val, envKey, nil
	}
	// 1b. ${PLATFORM(NAME)} explicitly reads platform-injected variable bypassing step/session overrides.
	if inner, ok := parseFuncCall(expr, "PLATFORM"); ok {
		platKey := strings.TrimSpace(inner)
		if strings.Contains(platKey, "$") {
			ev, err := s.evalString(platKey)
			if err != nil {
				return nil, "", err
			}
			platKey = strings.TrimSpace(ev)
		}
		val, found := s.platform[platKey]
		if !found {
			return nil, "", newFoxErrf(ErrConfig, "", "platform variable %q not set", platKey)
		}
		return val, platKey, nil
	}
	// 2. ${JSON($.path)} / ${JSON(file.json, $.path)} / ${DATA($.path)}
	if inner, ok := parseFuncCall(expr, "JSON"); ok {
		return s.evalJSONExprWithKey(inner)
	}
	if inner, ok := parseFuncCall(expr, "DATA"); ok {
		return s.evalJSONExprWithKey(inner)
	}
	// 3. Built-in / custom dynamic functions: ${timestamp()}, ${md5($a, $b)}, etc.
	if val, matched, err := evalTemplateFuncWithScope(expr, s); matched {
		return val, "", err
	}
	// 4. Variable lookup: step > session > platform > config
	if s.isPreflightVarIndeterminate(expr) {
		return nil, "", errWhenDeferredPreflight
	}
	if val, found := s.lookupVar(expr); found {
		return val, expr, nil
	}
	// 5. Fallback: if expr starts with "$." or "$[" treat as JSONPath on loaded data files.
	if strings.HasPrefix(expr, "$.") || strings.HasPrefix(expr, "$[") {
		pathExpr := expr
		if rest := expr[2:]; strings.Contains(rest, "$") {
			if evRest, err := s.evalString(rest); err == nil {
				pathExpr = expr[:2] + evRest
			}
		}
		val, found, err := s.lookupJSONPath("", pathExpr)
		if err != nil {
			return nil, "", err
		}
		if found {
			return val, assertionFieldKey(pathExpr), nil
		}
	}
	return nil, "", s.undefinedVarError(expr)
}

func (s *varScope) isPreflightVarIndeterminate(name string) bool {
	if s == nil || !s.inPreflight || name == "" {
		return false
	}
	if s.preflightStaticStepVars != nil && s.preflightStaticStepVars[name] {
		return false
	}
	if s.preflightAllSessionTainted {
		return true
	}
	return s.preflightTaintedVars != nil && s.preflightTaintedVars[name]
}

func (s *varScope) undefinedVarError(name string) error {
	seen := make(map[string]bool)
	for _, m := range []map[string]any{s.step, s.session, s.platform, s.config} {
		for k := range m {
			seen[k] = true
		}
	}
	if s.runID != "" {
		seen["FOX_RUN_ID"] = true
	}
	type cand struct {
		key  string
		dist int
	}
	var cands []cand
	for k := range seen {
		d := levenshteinDistance(name, k)
		if d > 0 && d <= 2 {
			cands = append(cands, cand{key: k, dist: d})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].dist != cands[j].dist {
			return cands[i].dist < cands[j].dist
		}
		return cands[i].key < cands[j].key
	})
	if len(cands) > 3 {
		cands = cands[:3]
	}
	if len(cands) > 0 {
		names := make([]string, len(cands))
		for i, c := range cands {
			names[i] = c.key
		}
		return newFoxErrf(ErrConfig, "", "undefined variable %q (checked scopes: step, session, platform, config; did you mean: %s?)", name, strings.Join(names, ", "))
	}
	return newFoxErrf(ErrConfig, "", "undefined variable %q (checked scopes: step, session, platform, config)", name)
}

func levenshteinDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	if la-lb > 3 || lb-la > 3 {
		return 4
	}
	prev := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	cur := make([]int, lb+1)
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			del := prev[j] + 1
			ins := cur[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			cur[j] = m
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

func (s *varScope) evalJSONExprWithKey(inner string) (any, string, error) {
	parts := splitFuncArgs(inner)
	var fileOverride, path string
	if len(parts) == 2 {
		fileOverride = strings.Trim(strings.TrimSpace(parts[0]), `"'`)
		path = strings.Trim(strings.TrimSpace(parts[1]), `"'`)
	} else if len(parts) == 1 {
		path = strings.Trim(strings.TrimSpace(parts[0]), `"'`)
	} else {
		return nil, "", fmt.Errorf("JSON(...) expects 1 or 2 arguments, got %d", len(parts))
	}
	if strings.Contains(fileOverride, "$") {
		ev, err := s.evalString(fileOverride)
		if err != nil {
			return nil, "", err
		}
		fileOverride = ev
	}
	if strings.HasPrefix(path, "$.") || strings.HasPrefix(path, "$[") {
		if rest := path[2:]; strings.Contains(rest, "$") {
			ev, err := s.evalString(rest)
			if err != nil {
				return nil, "", err
			}
			path = path[:2] + ev
		}
	} else if strings.Contains(path, "$") {
		ev, err := s.evalString(path)
		if err != nil {
			return nil, "", err
		}
		path = ev
	}
	pathClean := strings.Trim(strings.TrimSpace(path), `"'`)
	val, found, err := s.lookupJSONPath(fileOverride, pathClean)
	if err != nil {
		return nil, "", err
	}
	if !found {
		return nil, "", fmt.Errorf("json path %q not found", pathClean)
	}
	return val, assertionFieldKey(pathClean), nil
}

func parseFuncCall(expr, fn string) (string, bool) {
	prefix := fn + "("
	if strings.HasPrefix(expr, prefix) && strings.HasSuffix(expr, ")") {
		return expr[len(prefix) : len(expr)-1], true
	}
	return "", false
}

// jsonPathToGJSON converts standard JSONPath ($.a.b[0].c, $['a.b'].c) or
// HttpRunner JMESPath-style response aliases (body.data.token when
// allowBodyAlias is true and path does not start with '$') into gjson syntax.
func jsonPathToGJSON(path string, allowBodyAlias bool) string {
	p := strings.TrimSpace(path)
	if p == "$" || p == "" || (allowBodyAlias && p == "body") {
		return "@this"
	}
	hasDollar := strings.HasPrefix(p, "$")
	if !hasDollar && allowBodyAlias && strings.HasPrefix(p, "body.") {
		p = strings.TrimPrefix(p, "body.")
	}
	if strings.HasPrefix(p, "$.") {
		p = p[2:]
	} else if strings.HasPrefix(p, "$") {
		p = p[1:]
	}
	if !strings.Contains(p, "[") {
		p = strings.TrimPrefix(p, ".")
		if p == "" {
			return "@this"
		}
		return p
	}

	var b strings.Builder
	n := len(p)
	for i := 0; i < n; {
		if p[i] == '[' {
			if i+1 < n && (p[i+1] == '\'' || p[i+1] == '"') {
				quote := p[i+1]
				var key strings.Builder
				j := i + 2
				closed := false
				for j < n {
					c := p[j]
					if c == '\\' && j+1 < n {
						key.WriteByte(p[j+1])
						j += 2
						continue
					}
					if c == quote {
						j++
						if j < n && p[j] == ']' {
							closed = true
							j++
						}
						break
					}
					key.WriteByte(c)
					j++
				}
				if closed {
					if b.Len() > 0 && b.String()[b.Len()-1] != '.' {
						b.WriteByte('.')
					}
					b.WriteString(escapeGJSONKey(key.String()))
					i = j
					if i < n && p[i] == '.' {
						b.WriteByte('.')
						i++
					}
					continue
				}
			}
			// Numeric index [0], [12], ...
			j := i + 1
			for j < n && p[j] >= '0' && p[j] <= '9' {
				j++
			}
			if j > i+1 && j < n && p[j] == ']' {
				if b.Len() > 0 && b.String()[b.Len()-1] != '.' {
					b.WriteByte('.')
				}
				b.WriteString(p[i+1 : j])
				i = j + 1
				if i < n && p[i] == '.' {
					b.WriteByte('.')
					i++
				}
				continue
			}
		}
		if p[i] == '.' && b.Len() == 0 {
			i++
			continue
		}
		b.WriteByte(p[i])
		i++
	}
	out := strings.TrimPrefix(b.String(), ".")
	if out == "" {
		return "@this"
	}
	return out
}

func escapeGJSONKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch c {
		case '\\', '.', '*', '?', '#', '|', '@':
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

func decodeGJSONResult(res gjson.Result) (any, error) {
	if !res.Exists() {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(res.Raw)))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return res.Value(), nil
	}
	return out, nil
}

func formatScalar(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case string:
		return val
	case json.Number:
		return val.String()
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return fmt.Sprint(val)
	default:
		rv := reflect.ValueOf(v)
		if rv.IsValid() {
			switch rv.Kind() {
			case reflect.Map, reflect.Slice, reflect.Array, reflect.Struct, reflect.Pointer:
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(v); err == nil {
					return strings.TrimSuffix(buf.String(), "\n")
				}
				return fmt.Sprintf("<unserializable %T>", v)
			}
		}
		return fmt.Sprint(val)
	}
}

var dotEnvCache sync.Map

// loadDotEnvFilesCached loads and caches optional .env and .env.<envName> from
// baseDir (and ancestors up to go.mod, bounded by allowedRoot when non-empty).
// Never fails if absent.
func loadDotEnvFilesCached(baseDir, envName, allowedRoot string) map[string]string {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		absBase = baseDir
	}
	cacheKey := absBase + "\x00" + envName + "\x00" + allowedRoot
	if cached, ok := dotEnvCache.Load(cacheKey); ok {
		return cached.(map[string]string)
	}
	out := make(map[string]string)
	dirs := candidateEnvDirsFrom(absBase, allowedRoot)
	names := []string{".env"}
	if envName != "" {
		names = append(names, ".env."+envName)
	}
	// Load from repo root down to baseDir so nearer files win.
	for i := len(dirs) - 1; i >= 0; i-- {
		for _, name := range names {
			path := filepath.Join(dirs[i], name)
			if allowedRoot == "" || enforceWorkspaceBoundary(allowedRoot, path) == nil {
				parseDotEnvFile(allowedRoot, path, out)
			}
		}
	}
	dotEnvCache.Store(cacheKey, out)
	return out
}

func candidateEnvDirsFrom(startDir, allowedRoot string) []string {
	if startDir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return nil
		}
		startDir = cwd
	}
	var dirs []string
	cur := startDir
	for i := 0; i < 8; i++ {
		if allowedRoot != "" && enforceWorkspaceBoundary(allowedRoot, cur) != nil {
			break
		}
		dirs = append(dirs, cur)
		if fileExistsBounded(filepath.Join(cur, "go.mod"), allowedRoot) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return dirs
}

func parseDotEnvFile(allowedRoot, path string, dst map[string]string) {
	f, err := openInWorkspace(allowedRoot, path, os.O_RDONLY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			dst[k] = v
		}
	}
}
