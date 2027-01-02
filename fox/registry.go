package fox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"testing"
)

// FailurePolicy controls whether RunSuite continues after a case fails.
type FailurePolicy string

const (
	// FailurePolicyContinue executes all remaining cases in the suite even after a failure.
	FailurePolicyContinue FailurePolicy = "continue"
	// FailurePolicyStopOnFail stops the suite immediately after the first failed case.
	FailurePolicyStopOnFail FailurePolicy = "stop_on_fail"
)

// CaseEntry describes a registered TestCase factory for batch CLI and platform execution.
type CaseEntry struct {
	ID         string
	Name       string
	Tags       []string
	Envs       []string
	WorkDir    string
	File       string
	Factory    func() ITestCase
	FactoryE   func() (ITestCase, error)
	FactoryCtx func(context.Context) (ITestCase, error)
}

// Instantiate safely constructs the TestCase for this CaseEntry, returning any
// FactoryE/FactoryCtx error or recovered factory panic as a typed FoxError instead of crashing.
func (e CaseEntry) Instantiate() (tc ITestCase, err error) {
	return e.InstantiateContextWithBoundary(context.Background(), "")
}

// InstantiateWithBoundary constructs the TestCase while enforcing workspace file
// boundary containment (allowedRoot) when loading declarative YAML/JSON cases.
func (e CaseEntry) InstantiateWithBoundary(allowedRoot string) (tc ITestCase, err error) {
	return e.InstantiateContextWithBoundary(context.Background(), allowedRoot)
}

// InstantiateContextWithBoundary constructs the TestCase with a cancellation-aware
// context (passed to FactoryCtx when provided) and workspace boundary enforcement.
func (e CaseEntry) InstantiateContextWithBoundary(ctx context.Context, allowedRoot string) (tc ITestCase, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() {
		if p := recover(); p != nil {
			tc = nil
			err = newFoxErrf(ErrInternal, "", "panic in case factory %q: %v\n%s", e.ID, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	switch {
	case e.File != "" && allowedRoot != "":
		tc, err = LoadTestCaseFileWithBoundary(e.File, allowedRoot)
		if err != nil {
			return nil, wrapFoxErr(ErrConfig, "", err)
		}
	case e.FactoryCtx != nil:
		tc, err = e.FactoryCtx(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, classifyContextErr(ctx)
			}
			return nil, wrapFoxErr(ErrConfig, "", err)
		}
	case e.FactoryE != nil:
		tc, err = e.FactoryE()
		if err != nil {
			return nil, wrapFoxErr(ErrConfig, "", err)
		}
	case e.Factory != nil:
		tc = e.Factory()
	case e.File != "":
		tc, err = LoadTestCaseFile(e.File)
		if err != nil {
			return nil, wrapFoxErr(ErrConfig, "", err)
		}
	default:
		return nil, newFoxErrf(ErrConfig, "", "case entry %q has nil Factory and FactoryE", e.ID)
	}
	if tc == nil {
		return nil, newFoxErrf(ErrConfig, "", "case entry %q factory returned nil TestCase", e.ID)
	}
	return tc, nil
}

func truncateStackBytes(stack []byte, maxBytes int) string {
	if len(stack) <= maxBytes {
		return strings.TrimSpace(string(stack))
	}
	return strings.TrimSpace(string(stack[:maxBytes])) + "\n...[stack truncated]"
}

// Suite holds a concurrency-safe collection of CaseEntries.
type Suite struct {
	mu      sync.RWMutex
	entries map[string]CaseEntry
}

// NewSuite creates a new empty CaseEntry registry.
func NewSuite() *Suite {
	return &Suite{entries: make(map[string]CaseEntry)}
}

// Register adds a CaseEntry to the suite, returning an error if ID is empty,
// Factory/FactoryE are both nil, or an entry with the same ID already exists.
func (s *Suite) Register(entry CaseEntry) error {
	return s.register(entry, false)
}

// Replace adds or explicitly overwrites an existing CaseEntry with the same ID.
func (s *Suite) Replace(entry CaseEntry) error {
	return s.register(entry, true)
}

func (s *Suite) register(entry CaseEntry, allowReplace bool) error {
	if entry.ID == "" {
		return fmt.Errorf("fox case entry requires non-empty ID")
	}
	if entry.Factory == nil && entry.FactoryE == nil && entry.FactoryCtx == nil && strings.TrimSpace(entry.File) == "" {
		return fmt.Errorf("fox case entry %q requires non-nil Factory or FactoryE", entry.ID)
	}
	if entry.Name == "" {
		entry.Name = entry.ID
	}
	cp := CaseEntry{
		ID:         entry.ID,
		Name:       entry.Name,
		Tags:       append([]string(nil), entry.Tags...),
		Envs:       append([]string(nil), entry.Envs...),
		WorkDir:    filepath.Clean(entry.WorkDir),
		File:       strings.TrimSpace(entry.File),
		Factory:    entry.Factory,
		FactoryE:   entry.FactoryE,
		FactoryCtx: entry.FactoryCtx,
	}
	if entry.WorkDir == "" {
		cp.WorkDir = ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !allowReplace {
		if _, exists := s.entries[cp.ID]; exists {
			return fmt.Errorf("duplicate case ID %q", cp.ID)
		}
	}
	s.entries[cp.ID] = cp
	return nil
}

// List returns all registered CaseEntries sorted deterministically by ID.
func (s *Suite) List() []CaseEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keys := make([]string, 0, len(s.entries))
	for k := range s.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]CaseEntry, 0, len(keys))
	for _, k := range keys {
		out = append(out, s.entries[k])
	}
	return out
}

// FilterOptions selects a subset of registered CaseEntries.
type FilterOptions struct {
	IDs         []string // exact case IDs (empty = all)
	Tags        []string // match any of these tags (empty = all)
	NamePattern string   // optional Go regexp matched against ID or Name
}

// Filter returns registered entries matching opts, sorted deterministically by ID.
// If opts.IDs specifies an unknown ID, an explicit error is returned.
func (s *Suite) Filter(opts FilterOptions) ([]CaseEntry, error) {
	all := s.List()
	var idSet map[string]bool
	if len(opts.IDs) > 0 {
		idSet = make(map[string]bool, len(opts.IDs))
		for _, id := range opts.IDs {
			id = strings.TrimSpace(id)
			if id != "" {
				idSet[id] = true
			}
		}
		s.mu.RLock()
		for id := range idSet {
			if _, exists := s.entries[id]; !exists {
				s.mu.RUnlock()
				return nil, fmt.Errorf("unknown case id %q", id)
			}
		}
		s.mu.RUnlock()
	}
	tagClauses, globalExcludes := parseTagFilterExpressions(opts.Tags)
	var re *regexp.Regexp
	if opts.NamePattern != "" {
		var err error
		re, err = regexp.Compile(opts.NamePattern)
		if err != nil {
			return nil, fmt.Errorf("invalid filter regex %q: %w", opts.NamePattern, err)
		}
	}

	var matched []CaseEntry
	for _, e := range all {
		if len(idSet) > 0 && !idSet[e.ID] {
			continue
		}
		if (len(tagClauses) > 0 || len(globalExcludes) > 0) && !matchesTagExpressions(e.Tags, tagClauses, globalExcludes) {
			continue
		}
		if re != nil && !re.MatchString(e.ID) && !re.MatchString(e.Name) {
			continue
		}
		matched = append(matched, e)
	}
	return matched, nil
}

type tagFilterClause struct {
	mustHave    []string
	mustNotHave []string
}

func parseTagFilterExpressions(rawTags []string) ([]tagFilterClause, map[string]bool) {
	var clauses []tagFilterClause
	globalExcludes := make(map[string]bool)
	for _, rawItem := range rawTags {
		for _, raw := range strings.Split(rawItem, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			parts := strings.Split(raw, "+")
			if len(parts) == 1 && strings.HasPrefix(parts[0], "!") {
				ex := strings.TrimSpace(strings.TrimPrefix(parts[0], "!"))
				if ex != "" {
					globalExcludes[ex] = true
				}
				continue
			}
			var clause tagFilterClause
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p == "" {
					continue
				}
				if strings.HasPrefix(p, "!") {
					neg := strings.TrimSpace(strings.TrimPrefix(p, "!"))
					if neg != "" {
						clause.mustNotHave = append(clause.mustNotHave, neg)
					}
				} else {
					clause.mustHave = append(clause.mustHave, p)
				}
			}
			if len(clause.mustHave) > 0 || len(clause.mustNotHave) > 0 {
				clauses = append(clauses, clause)
			}
		}
	}
	return clauses, globalExcludes
}

func matchesTagExpressions(entryTags []string, clauses []tagFilterClause, globalExcludes map[string]bool) bool {
	has := make(map[string]bool, len(entryTags))
	for _, t := range entryTags {
		has[t] = true
	}
	for ex := range globalExcludes {
		if has[ex] {
			return false
		}
	}
	if len(clauses) == 0 {
		return true
	}
	for _, cl := range clauses {
		ok := true
		for _, req := range cl.mustHave {
			if !has[req] {
				ok = false
				break
			}
		}
		if ok {
			for _, neg := range cl.mustNotHave {
				if has[neg] {
					ok = false
					break
				}
			}
		}
		if ok {
			return true
		}
	}
	return false
}

var (
	defaultSuite      = NewSuite()
	subCaseMu         sync.RWMutex
	defaultSubCase    = make(map[string]func() (ITestCase, error))
	envPolicyMu       sync.RWMutex
	protectedEnvSet   = make(map[string]bool)
	envPolicyExplicit bool
)

// RegisterEnvPolicy registers protected environment names (e.g. "pro") that
// require explicit confirmation via FOX_CONFIRM_ENV or --confirm-env.
func RegisterEnvPolicy(protectedEnvs ...string) {
	envPolicyMu.Lock()
	envPolicyExplicit = len(protectedEnvs) > 0
	protectedEnvSet = make(map[string]bool, len(protectedEnvs))
	for _, e := range protectedEnvs {
		t := strings.ToLower(strings.TrimSpace(e))
		if t != "" {
			protectedEnvSet[t] = true
		}
	}
	envPolicyMu.Unlock()
}

// IsProtectedEnv reports whether env requires explicit confirmation before execution.
func IsProtectedEnv(env string) bool {
	t := strings.ToLower(strings.TrimSpace(env))
	if t == "" {
		return false
	}
	envPolicyMu.RLock()
	ok := protectedEnvSet[t]
	envPolicyMu.RUnlock()
	return ok || t == "pro" || t == "prod"
}

func isProtectedEnvForDir(env, baseDir string) bool {
	prot, err := checkProtectedEnvForDir(env, baseDir)
	return err != nil || prot
}

func checkProtectedEnvForDir(env, baseDir string) (bool, error) {
	return envPolicyForDirBounded(env, baseDir, "", false)
}

func checkProtectedEnvForDirBounded(env, baseDir, allowedRoot string) (bool, error) {
	return envPolicyForDirBounded(env, baseDir, allowedRoot, false)
}

var envIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// ValidateEnvGate validates a collection target before callers use it in filesystem paths.
func ValidateEnvGate(env, confirmEnv, workDir string) (string, error) {
	canonical := strings.ToLower(strings.TrimSpace(env))
	protected, err := envPolicyForDir(canonical, workDir, true)
	if err != nil {
		return "", err
	}
	if protected && !strings.EqualFold(strings.TrimSpace(confirmEnv), canonical) {
		return "", newFoxErrf(ErrGate, "", "environment %q is protected; pass --confirm-env %s", canonical, canonical)
	}
	return canonical, nil
}

func envPolicyForDir(env, baseDir string, requireListed bool) (bool, error) {
	return envPolicyForDirBounded(env, baseDir, "", requireListed)
}

func envPolicyForDirBounded(env, baseDir, allowedRoot string, requireListed bool) (bool, error) {
	t := strings.ToLower(strings.TrimSpace(env))
	if !envIDPattern.MatchString(t) {
		return false, newFoxErrf(ErrGate, "", "invalid environment identifier %q", env)
	}
	registered := IsProtectedEnv(t)
	if baseDir == "" {
		baseDir = "."
	}
	absStart, err := filepath.Abs(baseDir)
	if err != nil {
		return false, newFoxErrf(ErrGate, "", "resolve environment policy directory: %w", err)
	}
	var absAllowed string
	if strings.TrimSpace(allowedRoot) != "" {
		absAllowed, err = filepath.Abs(allowedRoot)
		if err != nil {
			return false, newFoxErrf(ErrGate, "", "resolve environment policy workspace boundary: %w", err)
		}
		if bErr := enforceWorkspaceBoundary(absAllowed, absStart); bErr != nil {
			return false, newFoxErrf(ErrGate, "", "%v", bErr)
		}
	}
	discovered := make(map[string]bool)
	loadEnvsFile := func(envsFile string) error {
		if absAllowed != "" {
			if bErr := enforceWorkspaceBoundary(absAllowed, envsFile); bErr != nil {
				return newFoxErrf(ErrGate, "", "env policy %q blocked by workspace boundary: %w", envsFile, bErr)
			}
		}
		raw, readErr := readFileInWorkspace(absAllowed, envsFile)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				return nil
			}
			info, statErr := os.Stat(envsFile)
			if statErr == nil && info.IsDir() {
				return newFoxErrf(ErrGate, "", "env policy %q is a directory, expected JSON file", envsFile)
			}
			return newFoxErrf(ErrGate, "", "read env policy %q: %w", envsFile, readErr)
		}
		var parsed struct {
			DefaultEnvs   []string `json:"defaultEnvs"`
			ProtectedEnvs []string `json:"protectedEnvs"`
		}
		if jsonErr := json.Unmarshal(raw, &parsed); jsonErr != nil {
			return newFoxErrf(ErrGate, "", "parse env policy %q: %w", envsFile, jsonErr)
		}
		if requireListed && len(parsed.DefaultEnvs) > 0 {
			allowed, _ := envAllowed(t, nil, parsed.DefaultEnvs)
			if !allowed {
				return newFoxErrf(ErrGate, "", "environment %q is not listed in %s", t, envsFile)
			}
		}
		for _, pe := range parsed.ProtectedEnvs {
			if pt := strings.ToLower(strings.TrimSpace(pe)); pt != "" {
				discovered[pt] = true
			}
		}
		return nil
	}
	cur := absStart
	for {
		if absAllowed != "" && enforceWorkspaceBoundary(absAllowed, cur) != nil {
			break
		}
		if err := loadEnvsFile(filepath.Join(cur, "envs.json")); err != nil {
			return false, err
		}
		if fileExistsBounded(filepath.Join(cur, "go.mod"), absAllowed) {
			tcEnvs := filepath.Join(cur, "testcase", "envs.json")
			if err := loadEnvsFile(tcEnvs); err != nil {
				return false, err
			}
			break
		}
		if absAllowed != "" && filepath.Clean(cur) == filepath.Clean(absAllowed) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return registered || discovered[t], nil
}

// RegisterCase registers a CaseEntry into the default global suite for CLI discovery.
// Panics if an entry with the same ID is already registered.
func RegisterCase(entry CaseEntry) {
	if err := defaultSuite.Register(entry); err != nil {
		panic(err)
	}
}

// ReplaceCase registers or replaces a CaseEntry in the default global suite.
func ReplaceCase(entry CaseEntry) {
	if err := defaultSuite.Replace(entry); err != nil {
		panic(err)
	}
}

// RegisterSubCase registers a reusable AsSubCase() factory by ID so declarative
// YAML/JSON cases can invoke Go or YAML sub-cases via `testcase: <ID>` without
// adding them to top-level DefaultSuite().List(). Panics on duplicate ID.
func RegisterSubCase(id string, factory func() ITestCase) {
	if factory == nil {
		return
	}
	RegisterSubCaseE(id, func() (ITestCase, error) {
		return factory(), nil
	})
}

// RegisterSubCaseE registers an error-returning sub-case factory by ID. Panics on duplicate ID.
func RegisterSubCaseE(id string, factory func() (ITestCase, error)) {
	registerSubCaseInternal(id, factory, false)
}

// ReplaceSubCase registers or replaces a reusable sub-case factory by ID.
func ReplaceSubCase(id string, factory func() ITestCase) {
	if factory == nil {
		return
	}
	ReplaceSubCaseE(id, func() (ITestCase, error) {
		return factory(), nil
	})
}

// ReplaceSubCaseE registers or replaces an error-returning sub-case factory by ID.
func ReplaceSubCaseE(id string, factory func() (ITestCase, error)) {
	registerSubCaseInternal(id, factory, true)
}

func registerSubCaseInternal(id string, factory func() (ITestCase, error), allowReplace bool) {
	id = strings.TrimSpace(id)
	if id == "" || factory == nil {
		return
	}
	subCaseMu.Lock()
	defer subCaseMu.Unlock()
	if !allowReplace {
		if _, exists := defaultSubCase[id]; exists {
			panic(fmt.Sprintf("duplicate sub-case ID %q", id))
		}
	}
	defaultSubCase[id] = factory
}

// LookupSubCaseE resolves a registered sub-case factory by ID, recovering any
// panic inside the factory and returning an error instead of crashing.
func LookupSubCaseE(id string) (func() (ITestCase, error), bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false
	}
	subCaseMu.RLock()
	fn, ok := defaultSubCase[id]
	subCaseMu.RUnlock()
	if ok {
		return func() (tc ITestCase, err error) {
			defer func() {
				if p := recover(); p != nil {
					tc = nil
					err = newFoxErrf(ErrInternal, "", "panic in sub-case factory %q: %v\n%s", id, p, truncateStackBytes(debug.Stack(), 2048))
				}
			}()
			return fn()
		}, true
	}
	defaultSuite.mu.RLock()
	entry, ok := defaultSuite.entries[id]
	defaultSuite.mu.RUnlock()
	if ok && (entry.Factory != nil || entry.FactoryE != nil) {
		return func() (ITestCase, error) {
			return entry.Instantiate()
		}, true
	}
	return nil, false
}

// LookupSubCase resolves a registered sub-case factory by ID, falling back to
// DefaultSuite() if a top-level case is referenced.
func LookupSubCase(id string) (func() ITestCase, bool) {
	fnE, ok := LookupSubCaseE(id)
	if !ok {
		return nil, false
	}
	return func() ITestCase {
		tc, err := fnE()
		if err != nil {
			panic(err)
		}
		return tc
	}, true
}

// DefaultSuite returns the global CaseEntry registry.
func DefaultSuite() *Suite {
	return defaultSuite
}

// RunSuiteT executes all CaseEntries matching opts in DefaultSuite() as
// individual `go test` subtests (honoring the Way B FOX_ENV safety guard).
func RunSuiteT(t *testing.T, opts FilterOptions) {
	defaultSuite.RunT(t, opts)
}

// RunT executes all CaseEntries matching opts in s as individual `go test` subtests.
func (s *Suite) RunT(t *testing.T, opts FilterOptions) {
	t.Helper()
	// Check Way B FOX_ENV guard upfront so missing FOX_ENV cleanly skips the suite test.
	probe := NewRunner(t)
	if _, skipped, err := probe.checkEnvGuards(); skipped || err != nil {
		if err != nil {
			t.Fatalf("%v", err)
		}
		return
	}
	entries, err := s.Filter(opts)
	if err != nil {
		t.Fatalf("filter suite cases: %v", err)
	}
	for _, entry := range entries {
		eCopy := entry
		t.Run(eCopy.ID, func(subT *testing.T) {
			subRunner := NewRunner(subT)
			if err := subRunner.RunSuite([]CaseEntry{eCopy}); err != nil {
				subT.Fatalf("case %q failed: %v", eCopy.ID, err)
			}
			if rep := subRunner.LastReport(); rep != nil && len(rep.Cases) == 1 && rep.Cases[0].State == "skipped" {
				subT.Skip(nonEmptyOr(rep.Cases[0].SkipReason, "skipped by case env filter"))
			}
		})
	}
}
