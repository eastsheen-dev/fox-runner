// Package catalog statically scans Go DSL and declarative YAML/JSON test case
// directories to generate fox.entrypoints.json manifests and zz_register_gen.go
// auto-registration files without linking go/ast into business test binaries.
package catalog

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/internal/catalogbridge"
	foxtag "github.com/eastsheen-dev/fox-runner/fox/tag"
)

const (
	entrypointsSchemaID = "fox.entrypoints/v1"
	builtinFoxTagDir    = "__builtin_fox_tag__"
)

var authorIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// EntrypointsManifest matches the exact fox.entrypoints/v1 schema
// accepted by downstream manifest consumers (exactly 9 keys per interface).
type EntrypointsManifest struct {
	SchemaID        string                `json:"schemaId"`
	Interfaces      []EntrypointInterface `json:"interfaces"`
	ProtectedEnvs   []string              `json:"-"`
	FoxImportPath   string                `json:"-"`
	FuncPackages    []string              `json:"-"`
	RootPackageName string                `json:"-"`
	RootHasMainPkg  bool                  `json:"-"`
}

// Route describes an HTTP call found inside a case, including cleanup steps.
type Route struct {
	Method string
	Path   string
}

// EntrypointInterface declares one discoverable fox TestCase entrypoint.
// Serialized JSON fields strictly match the canonical 9-field manifest key whitelist.
// Non-serialized metadata (Tags, SubCase, PkgRelDir) drives automatic zz_register_gen.go generation.
type EntrypointInterface struct {
	InterfaceID       string             `json:"interfaceId"`
	Name              string             `json:"name"`
	Method            string             `json:"method"`
	URLPath           string             `json:"url_path"`
	ScriptEntry       EntrypointScript   `json:"scriptEntry"`
	InvocationProfile string             `json:"invocationProfile"`
	Environments      []string           `json:"environments"`
	Inputs            []EntrypointInput  `json:"inputs"`
	Outputs           []EntrypointOutput `json:"outputs"`

	Routes          []Route  `json:"-"`
	Tags            []string `json:"-"`
	SubCase         bool     `json:"-"`
	PkgRelDir       string   `json:"-"`
	DeclarativePath string   `json:"-"`
}

// EntrypointScript points to the Go source file (relative, non-_test.go) and symbol.
type EntrypointScript struct {
	Path     string `json:"path"`
	Function string `json:"function"`
}

// EntrypointInput describes an external variable consumed by a case.
type EntrypointInput struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Required  bool   `json:"required"`
	Sensitive bool   `json:"sensitive"`
}

// EntrypointOutput describes a response extraction exported by a case.
type EntrypointOutput struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Selector  string `json:"selector"`
	Sensitive bool   `json:"sensitive"`
}

// EnvsConfig is loaded from `<root>/envs.json` when present to centrally declare
// default environments and optional per-package-prefix overrides without
// hardcoding WithEnvs in every business package's common.go.
type EnvsConfig struct {
	DefaultEnvs   []string            `json:"defaultEnvs"`
	Overrides     map[string][]string `json:"overrides,omitempty"`
	ProtectedEnvs []string            `json:"protectedEnvs,omitempty"`
}

func loadEnvsConfig(rootDir string) (*EnvsConfig, error) {
	cfgPath := filepath.Join(rootDir, "envs.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %q: %w", cfgPath, err)
	}
	var cfg EnvsConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %q: %w", cfgPath, err)
	}
	return &cfg, nil
}

func (c *EnvsConfig) envsFor(pkgRelDir string) []string {
	if c == nil {
		return nil
	}
	pkgRelDir = strings.Trim(filepath.ToSlash(pkgRelDir), "/")
	// Longest prefix match so nested folders (e.g. shop/app/orders) inherit shop/app overrides.
	bestLen := -1
	var best []string
	for rawPrefix, envs := range c.Overrides {
		prefix := strings.Trim(filepath.ToSlash(strings.TrimSpace(rawPrefix)), "/")
		if prefix == "" {
			continue
		}
		if pkgRelDir == prefix || strings.HasPrefix(pkgRelDir, prefix+"/") {
			if len(prefix) > bestLen {
				bestLen = len(prefix)
				best = envs
			}
		}
	}
	if bestLen >= 0 {
		return normalizeEnvs(best)
	}
	return normalizeEnvs(c.DefaultEnvs)
}

// CatalogOptions configures static AST scanning of fox case directories.
type CatalogOptions struct {
	DefaultEnvs   []string // optional override; if empty, reads <root>/envs.json then falls back to ["sit"]
	ModulePath    string   // optional target testcase Go module path
	FoxImportPath string   // optional fox framework package import path (e.g. "github.com/<org>/fox-runner/fox"); auto-detected when empty
}

func dirHasGoFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			return true
		}
	}
	return false
}

// ScanEntrypoints statically parses Go files under rootDir (never executing
// author code or init()) and discovers all exported `func Name() *fox.TestCase`
// / `func Name() fox.ITestCase` functions that define HTTP steps.
func ScanEntrypoints(rootDir string, opts CatalogOptions) (*EntrypointsManifest, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve root dir %q: %w", rootDir, err)
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("catalog root %q is not an existing directory", rootDir)
	}
	modPath := strings.TrimSpace(opts.ModulePath)
	if modPath == "" {
		if detectedMod, _, mErr := ResolveModuleAndRel(absRoot, ""); mErr == nil {
			modPath = detectedMod
		}
	}
	cliDefaultEnvs := normalizeEnvs(opts.DefaultEnvs)
	envsCfg, err := loadEnvsConfig(absRoot)
	if err != nil {
		return nil, err
	}

	fset := token.NewFileSet()
	type parsedFile struct {
		dir       string
		pkgRelDir string
		relSlash  string
		file      *ast.File
	}
	type declFileInfo struct {
		absPath   string
		relSlash  string
		pkgRelDir string
	}
	var files []parsedFile
	var declFiles []declFileInfo
	pkgFiles := make(map[string][]*ast.File)
	pkgConsts := make(map[string]map[string]string)
	pkgHelpers := make(map[string]map[string]configHelperDefaults)
	pkgStepHelpers := make(map[string]map[string]stepHelperDefaults)
	dirByRel := make(map[string]string)
	var rootPkgName string
	var rootHasMainPkg bool

	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if p != absRoot {
				if strings.HasPrefix(base, ".") || base == "testdata" || base == "vendor" {
					return filepath.SkipDir
				}
				if (base == "config" || base == "data" || base == "cases" || base == "reports" || base == "fox-reports") && !dirHasGoFiles(p) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		rel, err := filepath.Rel(absRoot, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		pkgRelDir := filepath.ToSlash(filepath.Dir(rel))
		if pkgRelDir == "." {
			pkgRelDir = ""
		}

		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yaml" || ext == ".yml" || ext == ".json" {
			if relSlash == "envs.json" || relSlash == "fox.entrypoints.json" {
				return nil
			}
			isCase, err := fox.IsDeclarativeCaseFile(p)
			if err != nil {
				return fmt.Errorf("inspect %s: %w", relSlash, err)
			}
			if isCase {
				declFiles = append(declFiles, declFileInfo{absPath: p, relSlash: relSlash, pkgRelDir: pkgRelDir})
			}
			return nil
		}
		if ext != ".go" || strings.HasSuffix(d.Name(), "_test.go") || strings.HasPrefix(d.Name(), "zz_") {
			return nil
		}

		file, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %s: %w", relSlash, err)
		}
		if file.Name != nil && file.Name.Name == "main" {
			// Executable `package main` directories (such as `cmd/fox` under `--root .`)
			// cannot be imported by zz_register_gen.go; skip scanning subpackage commands
			// and record rootHasMainPkg if `--root` itself owns a main file.
			if pkgRelDir == "" {
				rootHasMainPkg = true
			}
			return nil
		}
		dir := filepath.Dir(p)
		if pkgRelDir != "" {
			dirByRel[pkgRelDir] = dir
		} else if rootPkgName == "" && file.Name != nil && file.Name.Name != "" {
			rootPkgName = file.Name.Name
		}
		pkgFiles[dir] = append(pkgFiles[dir], file)
		files = append(files, parsedFile{dir: dir, pkgRelDir: pkgRelDir, relSlash: relSlash, file: file})
		return nil
	})
	if err != nil {
		return nil, err
	}

	var astFiles []*ast.File
	for _, pf := range files {
		astFiles = append(astFiles, pf.file)
	}
	foxImportPath := detectFoxImportPath(absRoot, modPath, opts.FoxImportPath, astFiles)

	pkgConsts[builtinFoxTagDir] = foxtag.BuiltinConsts()
	collectAllPackageConsts(pkgFiles, dirByRel, foxImportPath, pkgConsts)

	funcPkgSet := make(map[string]bool)

	// Second pass: collect per-package helper *fox.Config constructors, step builders, and RegisterFunc* packages.
	for _, pf := range files {
		foxAliases := findFoxImportAliases(pf.file, modPath, foxImportPath)
		if len(foxAliases) == 0 {
			continue
		}
		if fileRegistersCustomFuncs(pf.file, foxAliases) {
			funcPkgSet[pf.pkgRelDir] = true
		}
		impDirs := resolveLocalImportDirs(pf.file, dirByRel, foxImportPath)
		if pkgHelpers[pf.dir] == nil {
			pkgHelpers[pf.dir] = make(map[string]configHelperDefaults)
		}
		collectConfigHelpers(pf.file, foxAliases, pkgConsts[pf.dir], impDirs, pkgConsts, pkgHelpers[pf.dir])
		if pkgStepHelpers[pf.dir] == nil {
			pkgStepHelpers[pf.dir] = make(map[string]stepHelperDefaults)
		}
		collectStepHelpers(pf.file, foxAliases, pkgConsts[pf.dir], impDirs, pkgConsts, pkgStepHelpers[pf.dir])
	}
	for _, stepMap := range pkgStepHelpers {
		resolveTransitiveStepHelpers(stepMap)
	}

	var interfaces []EntrypointInterface
	seenIDs := make(map[string]string)
	for _, pf := range files {
		foxAliases := findFoxImportAliases(pf.file, modPath, foxImportPath)
		if len(foxAliases) == 0 {
			continue
		}
		consts := pkgConsts[pf.dir]
		helpers := pkgHelpers[pf.dir]
		stepHelpers := pkgStepHelpers[pf.dir]
		importedDirs := resolveLocalImportDirs(pf.file, dirByRel, foxImportPath)
		pkgDefaultEnvs := cliDefaultEnvs
		if len(pkgDefaultEnvs) == 0 {
			pkgDefaultEnvs = envsCfg.envsFor(pf.pkgRelDir)
		}
		if len(pkgDefaultEnvs) == 0 {
			pkgDefaultEnvs = []string{"sit"}
		}
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil || !fn.Name.IsExported() {
				continue
			}
			if !returnsFoxTestCase(fn, foxAliases) {
				continue
			}
			item, err := extractInterfaceFromFunc(fset, pf.file, fn, pf.relSlash, foxAliases, consts, helpers, stepHelpers, importedDirs, pkgConsts, pkgHelpers, pkgStepHelpers, pkgDefaultEnvs)
			if err != nil {
				return nil, err
			}
			if prev, dup := seenIDs[item.InterfaceID]; dup {
				return nil, fmt.Errorf("duplicate interfaceId %q in %s and %s", item.InterfaceID, prev, pf.relSlash)
			}
			seenIDs[item.InterfaceID] = pf.relSlash
			interfaces = append(interfaces, item)
		}
	}

	byID := make(map[string]EntrypointInterface, len(interfaces))
	for _, it := range interfaces {
		byID[it.InterfaceID] = it
	}

	for _, df := range declFiles {
		pkgDefaultEnvs := cliDefaultEnvs
		if len(pkgDefaultEnvs) == 0 {
			pkgDefaultEnvs = envsCfg.envsFor(df.pkgRelDir)
		}
		if len(pkgDefaultEnvs) == 0 {
			pkgDefaultEnvs = []string{"sit"}
		}
		item, ok, err := extractInterfaceFromDeclarativeFile(df.absPath, df.relSlash, df.pkgRelDir, pkgDefaultEnvs, byID)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", df.relSlash, err)
		}
		if !ok {
			continue
		}
		if prev, dup := seenIDs[item.InterfaceID]; dup {
			return nil, fmt.Errorf("duplicate interfaceId %q in %s and %s", item.InterfaceID, prev, df.relSlash)
		}
		seenIDs[item.InterfaceID] = df.relSlash
		byID[item.InterfaceID] = item
		interfaces = append(interfaces, item)
	}

	sort.Slice(interfaces, func(i, j int) bool {
		return interfaces[i].InterfaceID < interfaces[j].InterfaceID
	})
	// Deduplicate declarative Case_* wrapper names after deterministic sorting so
	// fox.entrypoints.json and zz_register_gen.go always expose identical symbols.
	seenWrappers := make(map[string]bool)
	for i := range interfaces {
		if interfaces[i].DeclarativePath == "" {
			continue
		}
		wrapperSym := interfaces[i].ScriptEntry.Function
		if wrapperSym == "" || seenWrappers[wrapperSym] {
			wrapperSym = "Case_" + pkgAliasFor(interfaces[i].InterfaceID)
			base := wrapperSym
			for idx := 2; seenWrappers[wrapperSym]; idx++ {
				wrapperSym = fmt.Sprintf("%s_%d", base, idx)
			}
		}
		seenWrappers[wrapperSym] = true
		interfaces[i].ScriptEntry.Function = wrapperSym
	}
	if interfaces == nil {
		interfaces = []EntrypointInterface{}
	}
	var protectedEnvs []string
	if envsCfg != nil && len(envsCfg.ProtectedEnvs) > 0 {
		protectedEnvs = normalizeEnvs(envsCfg.ProtectedEnvs)
	}
	var funcPkgs []string
	for p := range funcPkgSet {
		funcPkgs = append(funcPkgs, p)
	}
	sort.Strings(funcPkgs)

	return &EntrypointsManifest{
		SchemaID:        entrypointsSchemaID,
		Interfaces:      interfaces,
		ProtectedEnvs:   protectedEnvs,
		FoxImportPath:   foxImportPath,
		FuncPackages:    funcPkgs,
		RootPackageName: rootPkgName,
		RootHasMainPkg:  rootHasMainPkg,
	}, nil
}

// MarshalCanonical serializes the manifest as deterministic formatted JSON.
func (m *EntrypointsManifest) MarshalCanonical() ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("nil entrypoints manifest")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteEntrypoints writes the canonical fox.entrypoints.json to outPath.
func (m *EntrypointsManifest) WriteEntrypoints(outPath string) error {
	raw, err := m.MarshalCanonical()
	if err != nil {
		return err
	}
	return writeFileAtomic(outPath, raw, 0600)
}

func writeFileAtomic(outPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".fox-sync-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// CheckEntrypoints compares the scanned manifest against an existing file on
// disk and returns an error if any drift is detected.
func (m *EntrypointsManifest) CheckEntrypoints(existingPath string) error {
	want, err := m.MarshalCanonical()
	if err != nil {
		return err
	}
	got, err := os.ReadFile(existingPath)
	if err != nil {
		return fmt.Errorf("read existing entrypoints %q: %w", existingPath, err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		return fmt.Errorf("entrypoints drift detected in %q (run `fox catalog sync` to update)", existingPath)
	}
	return nil
}

// MarshalRegisterGo generates canonical Go source (zz_register_gen.go) in the
// package matching rootRel (e.g. package testcase, or the root module directory
// when rootRel is "." / "") that automatically registers all non-SubCase entries
// into fox.DefaultSuite() and blank-imports any custom function packages.
func (m *EntrypointsManifest) MarshalRegisterGo(modulePath, rootRel string) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("nil entrypoints manifest")
	}
	modulePath = strings.TrimRight(strings.TrimSpace(modulePath), "/")
	cleanRoot := strings.Trim(filepath.ToSlash(strings.TrimSpace(rootRel)), "/")
	if cleanRoot == "." {
		cleanRoot = ""
	}
	if modulePath == "" {
		return nil, fmt.Errorf("MarshalRegisterGo requires non-empty modulePath")
	}
	if m.RootHasMainPkg {
		return nil, fmt.Errorf("cannot generate zz_register_gen.go in a directory containing `package main` files; place test cases under a library directory such as `testcase/`")
	}

	foxImport := strings.TrimRight(strings.TrimSpace(m.FoxImportPath), "/")
	if foxImport == "" {
		foxImport = modulePath + "/fox"
	}

	joinRel := func(parts ...string) string {
		var nonEmpty []string
		for _, p := range parts {
			t := strings.Trim(filepath.ToSlash(strings.TrimSpace(p)), "/")
			if t != "" && t != "." {
				nonEmpty = append(nonEmpty, t)
			}
		}
		return strings.Join(nonEmpty, "/")
	}

	type regItem struct {
		entry      EntrypointInterface
		pkgAlias   string
		workDir    string
		loadPath   string
		wrapperSym string
	}
	var goSubItems []regItem
	var declSubItems []regItem
	var topItems []regItem
	importByAlias := map[string]string{
		"fox": "__reserved_fox_engine__",
	}
	var aliases []string
	seenImport := make(map[string]string)
	seenWrappers := make(map[string]bool)

	ensureImport := func(relDir string) (string, bool) {
		if relDir == "" || relDir == "." {
			return "", false
		}
		impPath := joinRel(modulePath, cleanRoot, relDir)
		alias, exists := seenImport[impPath]
		if !exists {
			alias = pkgAliasFor(relDir)
			base := alias
			for idx := 2; importByAlias[alias] != ""; idx++ {
				alias = fmt.Sprintf("%s_%d", base, idx)
			}
			seenImport[impPath] = alias
			importByAlias[alias] = impPath
			aliases = append(aliases, alias)
		}
		return alias, true
	}

	for _, it := range m.Interfaces {
		relDir := strings.Trim(it.PkgRelDir, "/")
		workDir := joinRel(cleanRoot, relDir)
		if workDir == "" {
			workDir = "."
		}

		if it.DeclarativePath != "" {
			wrapperSym := it.ScriptEntry.Function
			if wrapperSym == "" || seenWrappers[wrapperSym] {
				wrapperSym = "Case_" + pkgAliasFor(it.InterfaceID)
				base := wrapperSym
				for idx := 2; seenWrappers[wrapperSym]; idx++ {
					wrapperSym = fmt.Sprintf("%s_%d", base, idx)
				}
			}
			seenWrappers[wrapperSym] = true
			item := regItem{
				entry:      it,
				workDir:    workDir,
				loadPath:   joinRel(cleanRoot, it.DeclarativePath),
				wrapperSym: wrapperSym,
			}
			if it.SubCase {
				declSubItems = append(declSubItems, item)
			} else {
				topItems = append(topItems, item)
			}
			continue
		}

		alias, _ := ensureImport(relDir)
		item := regItem{
			entry:    it,
			pkgAlias: alias,
			workDir:  workDir,
		}
		if it.SubCase {
			goSubItems = append(goSubItems, item)
		} else {
			topItems = append(topItems, item)
		}
	}
	sort.Strings(aliases)

	var blankImports []string
	seenBlank := make(map[string]bool)
	for _, fp := range m.FuncPackages {
		relDir := strings.Trim(fp, "/")
		if relDir == "" || relDir == "." {
			continue
		}
		impPath := joinRel(modulePath, cleanRoot, relDir)
		if seenImport[impPath] == "" && !seenBlank[impPath] {
			seenBlank[impPath] = true
			blankImports = append(blankImports, impPath)
		}
	}
	sort.Strings(blankImports)

	pkgName := m.RootPackageName
	if pkgName == "" {
		if cleanRoot != "" {
			pkgName = pkgAliasFor(filepath.Base(cleanRoot))
		} else {
			pkgName = pkgAliasFor(path.Base(stripMajorVersionSuffix(modulePath)))
		}
	}

	var buf bytes.Buffer
	buf.WriteString("// Code generated by `fox catalog sync`; DO NOT EDIT.\n\n")
	fmt.Fprintf(&buf, "package %s\n\n", pkgName)
	hasInitItems := len(goSubItems)+len(declSubItems)+len(topItems)+len(m.ProtectedEnvs) > 0
	if hasInitItems || len(blankImports) > 0 {
		buf.WriteString("import (\n")
		if hasInitItems {
			if path.Base(foxImport) == "fox" {
				fmt.Fprintf(&buf, "\t%q\n", foxImport)
			} else {
				fmt.Fprintf(&buf, "\tfox %q\n", foxImport)
			}
		}
		for _, alias := range aliases {
			fmt.Fprintf(&buf, "\t%s %q\n", alias, importByAlias[alias])
		}
		for _, bImp := range blankImports {
			fmt.Fprintf(&buf, "\t_ %q\n", bImp)
		}
		buf.WriteString(")\n\n")
	}
	if hasInitItems {
		buf.WriteString("func init() {\n")
		if len(m.ProtectedEnvs) > 0 {
			quoted := make([]string, len(m.ProtectedEnvs))
			for i, pe := range m.ProtectedEnvs {
				quoted[i] = strconv.Quote(pe)
			}
			fmt.Fprintf(&buf, "\tfox.RegisterEnvPolicy(%s)\n", strings.Join(quoted, ", "))
		}
		for _, item := range goSubItems {
			e := item.entry
			if item.pkgAlias == "" {
				fmt.Fprintf(&buf, "\tfox.RegisterSubCase(%q, func() fox.ITestCase { return %s() })\n", e.InterfaceID, e.ScriptEntry.Function)
			} else {
				fmt.Fprintf(&buf, "\tfox.RegisterSubCase(%q, func() fox.ITestCase { return %s.%s() })\n", e.InterfaceID, item.pkgAlias, e.ScriptEntry.Function)
			}
		}
		for _, item := range declSubItems {
			e := item.entry
			fmt.Fprintf(&buf, "\tfox.RegisterSubCaseE(%q, func() (fox.ITestCase, error) { return fox.LoadTestCaseFile(%q) })\n", e.InterfaceID, item.loadPath)
		}
		for _, item := range topItems {
			e := item.entry
			fmt.Fprintf(&buf, "\tfox.RegisterCase(fox.CaseEntry{\n")
			fmt.Fprintf(&buf, "\t\tID:      %q,\n", e.InterfaceID)
			fmt.Fprintf(&buf, "\t\tName:    %q,\n", e.Name)
			fmt.Fprintf(&buf, "\t\tTags:    %s,\n", goStringSliceLiteral(e.Tags))
			fmt.Fprintf(&buf, "\t\tEnvs:    %s,\n", goStringSliceLiteral(e.Environments))
			fmt.Fprintf(&buf, "\t\tWorkDir: %q,\n", item.workDir)
			if item.loadPath != "" {
				fmt.Fprintf(&buf, "\t\tFile:     %q,\n", item.loadPath)
				fmt.Fprintf(&buf, "\t\tFactoryE: func() (fox.ITestCase, error) { return fox.LoadTestCaseFile(%q) },\n", item.loadPath)
			} else if item.pkgAlias == "" {
				fmt.Fprintf(&buf, "\t\tFactory: func() fox.ITestCase { return %s() },\n", e.ScriptEntry.Function)
			} else {
				fmt.Fprintf(&buf, "\t\tFactory: func() fox.ITestCase { return %s.%s() },\n", item.pkgAlias, e.ScriptEntry.Function)
			}
			fmt.Fprintf(&buf, "\t})\n")
		}
		buf.WriteString("}\n")

		for _, item := range append(append([]regItem(nil), declSubItems...), topItems...) {
			if item.loadPath == "" {
				continue
			}
			fmt.Fprintf(&buf, "\n// %s loads declarative case %s for CLI & catalog discovery.\n", item.wrapperSym, item.loadPath)
			fmt.Fprintf(&buf, "func %s() *fox.TestCase {\n", item.wrapperSym)
			fmt.Fprintf(&buf, "\treturn fox.MustLoadTestCaseFile(%q)\n", item.loadPath)
			fmt.Fprintf(&buf, "}\n")
		}
	}

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format generated register go: %w\n%s", err, buf.String())
	}
	return formatted, nil
}

// WriteRegisterGo writes zz_register_gen.go to outPath.
func (m *EntrypointsManifest) WriteRegisterGo(outPath, modulePath, rootRel string) error {
	raw, err := m.MarshalRegisterGo(modulePath, rootRel)
	if err != nil {
		return err
	}
	return writeFileAtomic(outPath, raw, 0600)
}

// CheckRegisterGo verifies existingPath matches the generated zz_register_gen.go.
func (m *EntrypointsManifest) CheckRegisterGo(existingPath, modulePath, rootRel string) error {
	want, err := m.MarshalRegisterGo(modulePath, rootRel)
	if err != nil {
		return err
	}
	got, err := os.ReadFile(existingPath)
	if err != nil {
		return fmt.Errorf("read existing register file %q: %w", existingPath, err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		return fmt.Errorf("register file drift detected in %q (run `fox catalog sync` to update)", existingPath)
	}
	return nil
}

func pkgAliasFor(relDir string) string {
	s := catalogbridge.SafeIDRe.ReplaceAllString(relDir, "_")
	s = strings.ReplaceAll(s, ".", "_")
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.Trim(s, "_")
	if s == "" || (s[0] >= '0' && s[0] <= '9') || token.Lookup(s).IsKeyword() || s == "fox" || s == "init" {
		s = "pkg_" + s
	}
	return s
}

var majorVerSuffixRe = regexp.MustCompile(`^v[2-9][0-9]*$`)

func stripMajorVersionSuffix(modPath string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(modPath), "/")
	base := path.Base(trimmed)
	if majorVerSuffixRe.MatchString(base) {
		dir := path.Dir(trimmed)
		if dir != "." && dir != "/" && dir != "" {
			return dir
		}
	}
	return trimmed
}

func goStringSliceLiteral(vals []string) string {
	if len(vals) == 0 {
		return "nil"
	}
	quoted := make([]string, len(vals))
	for i, v := range vals {
		quoted[i] = strconv.Quote(v)
	}
	return "[]string{" + strings.Join(quoted, ", ") + "}"
}

type configHelperDefaults struct {
	tags          []string
	envs          []string
	subCase       bool
	exportVars    []string
	requireVars   []string
	optionalVars  []string
	sensitiveVars []string
}

func collectConfigHelpers(
	file *ast.File,
	foxAliases map[string]bool,
	consts map[string]string,
	importedDirs map[string]string,
	allConsts map[string]map[string]string,
	dst map[string]configHelperDefaults,
) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil || !returnsFoxConfig(fn, foxAliases) {
			continue
		}
		fnConsts := buildFuncEffectiveConsts(fn, consts, importedDirs, allConsts)
		var d configHelperDefaults
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "WithTags":
				for _, arg := range call.Args {
					if s, ok := resolveStringExprFull(arg, fnConsts, importedDirs, allConsts); ok && s != "" {
						d.tags = append(d.tags, s)
					}
				}
			case "WithEnvs", "WithEnv":
				for _, arg := range call.Args {
					if s, ok := resolveStringExprFull(arg, fnConsts, importedDirs, allConsts); ok && s != "" {
						d.envs = append(d.envs, s)
					}
				}
			case "AsSubCase":
				d.subCase = true
			case "ExportVars":
				for _, arg := range call.Args {
					if s, ok := resolveStringExprFull(arg, fnConsts, importedDirs, allConsts); ok && s != "" {
						d.exportVars = append(d.exportVars, s)
					}
				}
			case "RequireVars":
				for _, arg := range call.Args {
					if s, ok := resolveStringExprFull(arg, fnConsts, importedDirs, allConsts); ok && s != "" {
						d.requireVars = append(d.requireVars, s)
					}
				}
			case "OptionalVars":
				if len(call.Args) >= 1 {
					tmp := make(map[string]bool)
					collectMapLitKeys(call.Args[0], tmp)
					for k := range tmp {
						d.optionalVars = append(d.optionalVars, k)
					}
				}
			case "SensitiveVars":
				for _, arg := range call.Args {
					if s, ok := resolveStringExprFull(arg, fnConsts, importedDirs, allConsts); ok && s != "" {
						d.sensitiveVars = append(d.sensitiveVars, s)
					}
				}
			}
			return true
		})
		dst[fn.Name.Name] = d
	}
}

func returnsFoxConfig(fn *ast.FuncDecl, foxAliases map[string]bool) bool {
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
		return false
	}
	expr := fn.Type.Results.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok && foxAliases["."] {
		return ident.Name == "Config"
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && foxAliases[ident.Name] && sel.Sel.Name == "Config"
}

type stepHelperDefaults struct {
	exportedVars []string
	calls        []string
}

func collectStepHelpers(
	file *ast.File,
	foxAliases map[string]bool,
	consts map[string]string,
	importedDirs map[string]string,
	allConsts map[string]map[string]string,
	dst map[string]stepHelperDefaults,
) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil || !returnsFoxStep(fn, foxAliases) {
			continue
		}
		fnConsts := buildFuncEffectiveConsts(fn, consts, importedDirs, allConsts)
		var d stepHelperDefaults
		seenExports := make(map[string]bool)
		seenCalls := make(map[string]bool)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name != fn.Name.Name && !seenCalls[id.Name] {
				seenCalls[id.Name] = true
				d.calls = append(d.calls, id.Name)
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Export":
				for _, arg := range call.Args {
					if s, ok := resolveStringExprFull(arg, fnConsts, importedDirs, allConsts); ok && s != "" && !seenExports[s] {
						seenExports[s] = true
						d.exportedVars = append(d.exportedVars, s)
					}
				}
			case "WithJSONPath", "WithJmesPath", "WithOptionalJSONPath":
				if len(call.Args) >= 2 {
					if s, ok := resolveStringExprFull(call.Args[1], fnConsts, importedDirs, allConsts); ok && s != "" && !seenExports[s] {
						seenExports[s] = true
						d.exportedVars = append(d.exportedVars, s)
					}
				}
			case "WithVar":
				if chainContainsExtract(sel.X) && len(call.Args) >= 2 {
					if s, ok := resolveStringExprFull(call.Args[0], fnConsts, importedDirs, allConsts); ok && s != "" && !seenExports[s] {
						seenExports[s] = true
						d.exportedVars = append(d.exportedVars, s)
					}
				}
			case "WithStatusCode", "WithAIScore", "WithAIDecision", "WithAIReason":
				if chainContainsExtract(sel.X) && len(call.Args) >= 1 {
					if s, ok := resolveStringExprFull(call.Args[0], fnConsts, importedDirs, allConsts); ok && s != "" && !seenExports[s] {
						seenExports[s] = true
						d.exportedVars = append(d.exportedVars, s)
					}
				}
			case "SetSessionVar":
				if len(call.Args) >= 1 {
					if s, ok := resolveStringExprFull(call.Args[0], fnConsts, importedDirs, allConsts); ok && s != "" && !seenExports[s] {
						seenExports[s] = true
						d.exportedVars = append(d.exportedVars, s)
					}
				}
			}
			return true
		})
		dst[fn.Name.Name] = d
	}
}

func resolveTransitiveStepHelpers(stepMap map[string]stepHelperDefaults) {
	changed := true
	for changed {
		changed = false
		for name, d := range stepMap {
			seen := make(map[string]bool, len(d.exportedVars))
			for _, v := range d.exportedVars {
				seen[v] = true
			}
			for _, callee := range d.calls {
				if sub, ok := stepMap[callee]; ok {
					for _, v := range sub.exportedVars {
						if !seen[v] {
							seen[v] = true
							d.exportedVars = append(d.exportedVars, v)
							changed = true
						}
					}
				}
			}
			if changed {
				stepMap[name] = d
			}
		}
	}
}

func returnsFoxStep(fn *ast.FuncDecl, foxAliases map[string]bool) bool {
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
		return false
	}
	expr := fn.Type.Results.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	isStepTypeName := func(name string) bool {
		switch name {
		case "IStep", "RefCaseStep", "RequestStep", "StepBuilder", "ExtractBuilder", "ValidateBuilder", "DynamicStep":
			return true
		default:
			return false
		}
	}
	if ident, ok := expr.(*ast.Ident); ok && foxAliases["."] {
		return isStepTypeName(ident.Name)
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && foxAliases[ident.Name] && isStepTypeName(sel.Sel.Name)
}

func findFoxImportAliases(file *ast.File, modPath, foxImportPath string) map[string]bool {
	aliases := make(map[string]bool)
	modTrim := strings.TrimRight(strings.TrimSpace(modPath), "/")
	foxTrim := strings.TrimRight(strings.TrimSpace(foxImportPath), "/")
	for _, imp := range file.Imports {
		val, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		matched := val == "github.com/eastsheen-dev/fox-runner/fox" ||
			(foxTrim != "" && val == foxTrim) ||
			(modTrim != "" && val == modTrim+"/fox")
		if !matched && strings.HasSuffix(val, "/fox") {
			// Accept external "<any-framework-module>/fox" imports without colliding with a local subpackage under modTrim.
			if modTrim == "" || val == modTrim+"/fox" || !strings.HasPrefix(val, modTrim+"/") {
				matched = true
			}
		}
		if !matched {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" {
				continue
			}
			aliases[imp.Name.Name] = true
		} else {
			aliases["fox"] = true
		}
	}
	return aliases
}

func fileRegistersCustomFuncs(file *ast.File, foxAliases map[string]bool) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if foxAliases["."] && (fn.Name == "RegisterFunc" || fn.Name == "RegisterFuncV2") {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if pkgIdent, ok := fn.X.(*ast.Ident); ok && foxAliases[pkgIdent.Name] {
				if fn.Sel.Name == "RegisterFunc" || fn.Sel.Name == "RegisterFuncV2" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func detectFoxImportPath(absRoot, modPath, explicitFoxImport string, files []*ast.File) string {
	if trimmed := strings.TrimRight(strings.TrimSpace(explicitFoxImport), "/"); trimmed != "" {
		return trimmed
	}
	modTrim := strings.TrimRight(strings.TrimSpace(modPath), "/")

	// 1. Prefer the actual ".../fox" import path observed in scanned .go files.
	counts := make(map[string]int)
	for _, f := range files {
		for _, imp := range f.Imports {
			val, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if val == "github.com/eastsheen-dev/fox-runner/fox" ||
				(modTrim != "" && val == modTrim+"/fox") ||
				(strings.HasSuffix(val, "/fox") && (modTrim == "" || !strings.HasPrefix(val, modTrim+"/"))) {
				counts[val]++
			}
		}
	}
	bestPath := ""
	bestCnt := 0
	for p, c := range counts {
		if c > bestCnt || (c == bestCnt && (bestPath == "" || p < bestPath)) {
			bestPath = p
			bestCnt = c
		}
	}
	if bestPath != "" {
		return bestPath
	}

	// 2. Inspect enclosing go.mod for a required fox-runner / fox-sdk module, or an in-repo ./fox directory.
	if goModPath, goModDir, ok := findEnclosingGoMod(absRoot); ok {
		if reqFox := parseGoModFoxDependency(goModPath); reqFox != "" {
			return reqFox
		}
		if modTrim != "" {
			if st, err := os.Stat(filepath.Join(goModDir, "fox")); err == nil && st.IsDir() {
				return modTrim + "/fox"
			}
		}
	}

	// 3. Inspect runtime build info (checking required dependencies first so running via
	// the business repo's cmd/fox never mistakes the business module for fox-runner).
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range bi.Deps {
			if dep == nil || dep.Path == "" || dep.Path == modTrim {
				continue
			}
			replacePath := ""
			if dep.Replace != nil {
				replacePath = filepath.ToSlash(dep.Replace.Path)
			}
			if isFoxFrameworkModuleName(dep.Path) || isFoxFrameworkModuleName(replacePath) {
				// Go import statements always use the required module path (dep.Path), never dep.Replace.Path.
				return strings.TrimRight(dep.Path, "/") + "/fox"
			}
		}
		if bi.Main.Path != "" && bi.Main.Path != "command-line-arguments" && bi.Main.Path != modTrim && isFoxFrameworkModuleName(bi.Main.Path) {
			return strings.TrimRight(bi.Main.Path, "/") + "/fox"
		}
	}

	if modTrim != "" {
		return modTrim + "/fox"
	}
	return "github.com/eastsheen-dev/fox-runner/fox"
}

func isFoxFrameworkModuleName(mod string) bool {
	base := path.Base(stripMajorVersionSuffix(mod))
	return base == "fox-runner" || base == "fox-sdk"
}

func findEnclosingGoMod(startDir string) (goModPath string, goModDir string, ok bool) {
	dir := startDir
	for {
		cand := filepath.Join(dir, "go.mod")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", "", false
		}
		dir = parent
	}
}

func parseGoModFoxDependency(goModPath string) string {
	raw, err := os.ReadFile(goModPath)
	if err != nil {
		return ""
	}
	var candidates []string
	replacements := make(map[string]string)
	activeBlock := ""

	recordReplace := func(spec string) {
		lhs, rhs, ok := strings.Cut(spec, "=>")
		if !ok {
			return
		}
		lhsFields := strings.Fields(lhs)
		rhsFields := strings.Fields(rhs)
		if len(lhsFields) == 0 || len(rhsFields) == 0 {
			return
		}
		oldMod := strings.Trim(lhsFields[0], `"`)
		newMod := filepath.ToSlash(strings.Trim(rhsFields[0], `"`))
		replacements[oldMod] = newMod
	}

	recordCandidate := func(spec string) {
		fields := strings.Fields(spec)
		if len(fields) == 0 {
			return
		}
		mod := strings.Trim(fields[0], `"`)
		if mod != "" {
			candidates = append(candidates, mod)
		}
	}

	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(strings.SplitN(rawLine, "//", 2)[0])
		if line == "" {
			continue
		}
		if activeBlock != "" {
			if line == ")" || strings.HasPrefix(line, ")") {
				activeBlock = ""
				continue
			}
			switch activeBlock {
			case "require", "tool":
				recordCandidate(line)
			case "replace":
				recordReplace(line)
			}
			continue
		}

		// Handle block openers with or without whitespace before '(', e.g. `require (` or `require(`.
		if openIdx := strings.IndexByte(line, '('); openIdx > 0 {
			kw := strings.TrimSpace(line[:openIdx])
			switch kw {
			case "require", "tool", "replace", "exclude", "retract":
				rest := strings.TrimSpace(line[openIdx+1:])
				if strings.HasSuffix(rest, ")") {
					inner := strings.TrimSpace(strings.TrimSuffix(rest, ")"))
					if inner != "" {
						if kw == "require" || kw == "tool" {
							recordCandidate(inner)
						} else if kw == "replace" {
							recordReplace(inner)
						}
					}
				} else {
					activeBlock = kw
				}
				continue
			}
		}

		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kw := fields[0]
		rest := strings.TrimSpace(line[len(kw):])
		switch kw {
		case "require", "tool":
			recordCandidate(rest)
		case "replace":
			recordReplace(rest)
		}
	}

	for _, mod := range candidates {
		if strings.HasSuffix(mod, "/cmd/foxcatalog") {
			baseMod := strings.TrimSuffix(mod, "/cmd/foxcatalog")
			return strings.TrimRight(baseMod, "/") + "/fox"
		}
		// replacements[mod] is used ONLY to recognize custom-named modules replaced by
		// ../fox-runner or a fork; Go source imports MUST keep the required module path `mod`.
		rep := replacements[mod]
		if isFoxFrameworkModuleName(mod) || isFoxFrameworkModuleName(rep) {
			return strings.TrimRight(mod, "/") + "/fox"
		}
	}
	return ""
}

func returnsFoxTestCase(fn *ast.FuncDecl, foxAliases map[string]bool) bool {
	if fn.Type.Params != nil && len(fn.Type.Params.List) != 0 {
		return false
	}
	if fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
		return false
	}
	expr := fn.Type.Results.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok && foxAliases["."] {
		return ident.Name == "TestCase" || ident.Name == "ITestCase"
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok || !foxAliases[ident.Name] {
		return false
	}
	return sel.Sel.Name == "TestCase" || sel.Sel.Name == "ITestCase"
}

func resolveLocalImportDirs(file *ast.File, dirByRel map[string]string, foxImportPath string) map[string]string {
	out := make(map[string]string)
	foxTrim := strings.TrimRight(strings.TrimSpace(foxImportPath), "/")
	for _, imp := range file.Imports {
		val, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := path.Base(val)
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		}
		if val == "github.com/eastsheen-dev/fox-runner/fox/tag" ||
			(foxTrim != "" && val == foxTrim+"/tag") ||
			strings.HasSuffix(val, "/fox/tag") {
			out[alias] = builtinFoxTagDir
			continue
		}
		bestLen := -1
		bestDir := ""
		for rel, absDir := range dirByRel {
			if val == rel || strings.HasSuffix(val, "/"+rel) {
				if len(rel) > bestLen {
					bestLen = len(rel)
					bestDir = absDir
				}
			}
		}
		if bestLen >= 0 {
			out[alias] = bestDir
		}
	}
	return out
}

var foxURLDirectiveRe = regexp.MustCompile(`(?i)^//\s*fox:url\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)`)

func parseFoxURLDirective(file *ast.File, fn *ast.FuncDecl) (string, string, bool) {
	checkGroup := func(cg *ast.CommentGroup) (string, string, bool) {
		if cg == nil {
			return "", "", false
		}
		for _, c := range cg.List {
			m := foxURLDirectiveRe.FindStringSubmatch(strings.TrimSpace(c.Text))
			if len(m) == 3 {
				return strings.ToUpper(m[1]), normalizeURLPath(m[2]), true
			}
		}
		return "", "", false
	}
	if m, u, ok := checkGroup(fn.Doc); ok {
		return m, u, true
	}
	if file != nil {
		for _, cg := range file.Comments {
			if cg.Pos() >= fn.Pos() && cg.End() <= fn.End() {
				if m, u, ok := checkGroup(cg); ok {
					return m, u, true
				}
			}
		}
	}
	return "", "", false
}

func extractInterfaceFromFunc(
	fset *token.FileSet,
	file *ast.File,
	fn *ast.FuncDecl,
	relPath string,
	foxAliases map[string]bool,
	consts map[string]string,
	helpers map[string]configHelperDefaults,
	stepHelpers map[string]stepHelperDefaults,
	importedDirs map[string]string,
	allConsts map[string]map[string]string,
	allHelpers map[string]map[string]configHelperDefaults,
	allStepHelpers map[string]map[string]stepHelperDefaults,
	defaultEnvs []string,
) (EntrypointInterface, error) {
	localConsts := buildFuncEffectiveConsts(fn, consts, importedDirs, allConsts)
	var srcFilePath string
	if fset != nil && fn.Pos().IsValid() {
		srcFilePath = fset.Position(fn.Pos()).Filename
	}

	resolveStr := func(expr ast.Expr) (string, bool) {
		return resolveStringExprFull(expr, localConsts, importedDirs, allConsts)
	}

	var (
		explicitID           string
		caseName             string
		routes               []Route
		method               string
		urlPath              string
		pendingEmptyAIMethod string
		unresolvedHTTPPos    token.Pos
		helperEnvs           []string
		envs                 []string
		tags                 []string
		subCase              bool
		localVars            = make(map[string]bool)
		subExportedVars      = make(map[string]bool)
		configExportSet      = make(map[string]bool)
		requireVarSet        = make(map[string]bool)
		optionalVarSet       = make(map[string]bool)
		sensitiveVarSet      = make(map[string]bool)
		extractedVars        = make(map[string]bool)
		referenced           = make(map[string]bool)
		outputs              []EntrypointOutput
		seenOutputs          = make(map[string]bool)
	)

	if dirMethod, dirURL, hasDir := parseFoxURLDirective(file, fn); hasDir {
		method = dirMethod
		urlPath = dirURL
	}

	applyHelper := func(h configHelperDefaults) {
		tags = append(tags, h.tags...)
		helperEnvs = append(helperEnvs, h.envs...)
		if h.subCase {
			subCase = true
		}
		for _, k := range h.exportVars {
			configExportSet[k] = true
		}
		for _, k := range h.requireVars {
			requireVarSet[k] = true
		}
		for _, k := range h.optionalVars {
			optionalVarSet[k] = true
		}
		for _, k := range h.sensitiveVars {
			sensitiveVarSet[k] = true
		}
	}

	var walk func(n ast.Node) bool
	walk = func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			if ident, ok := node.Fun.(*ast.Ident); ok {
				if foxAliases["."] {
					switch ident.Name {
					case "VarEquals", "VarNotEquals", "VarIn", "VarNotEmpty", "VarEmpty":
						if len(node.Args) >= 1 {
							if vName, ok := resolveStr(node.Args[0]); ok {
								recordBareWhenVarRef(vName, referenced)
							}
						}
					}
				}
				if sh, isStepHelper := stepHelpers[ident.Name]; isStepHelper {
					for _, v := range sh.exportedVars {
						subExportedVars[v] = true
					}
				}
				if h, isHelper := helpers[ident.Name]; isHelper {
					applyHelper(h)
					if len(node.Args) >= 1 && caseName == "" {
						if s, ok := resolveStr(node.Args[0]); ok && s != "" {
							caseName = s
						}
					}
				} else if ident.Name == "NewConfig" && foxAliases["."] && len(node.Args) >= 1 && caseName == "" {
					if s, ok := resolveStr(node.Args[0]); ok && s != "" {
						caseName = s
					}
				} else if strings.HasSuffix(ident.Name, "Config") && len(node.Args) >= 1 && caseName == "" {
					if s, ok := resolveStr(node.Args[0]); ok && s != "" {
						caseName = s
					}
				}
			}
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkgIdent, ok := sel.X.(*ast.Ident); ok && !foxAliases[pkgIdent.Name] {
				if dir, exists := importedDirs[pkgIdent.Name]; exists {
					if sh, isStepHelper := allStepHelpers[dir][sel.Sel.Name]; isStepHelper {
						for _, v := range sh.exportedVars {
							subExportedVars[v] = true
						}
					}
					if h, isHelper := allHelpers[dir][sel.Sel.Name]; isHelper {
						applyHelper(h)
						if len(node.Args) >= 1 && caseName == "" {
							if s, ok := resolveStr(node.Args[0]); ok && s != "" {
								caseName = s
							}
						}
					}
				}
			}
			callName := sel.Sel.Name
			if callName == "CallRefCase" {
				// Walk node.Fun (e.g. fox.NewStep("...").WithVariables(...)) without
				// walking inline CallRefCase(&fox.TestCase{...}) arguments so sub-case
				// Config/Steps never clobber the parent entrypoint's metadata.
				ast.Inspect(node.Fun, walk)
				return false
			}
			// Walk receiver chain and arguments in runtime evaluation order before
			// applying the outer method call so chained setters (e.g. WithEnvs) override
			// in true left-to-right order.
			ast.Inspect(node.Fun, walk)
			for _, arg := range node.Args {
				ast.Inspect(arg, walk)
			}
			switch callName {
			case "NewConfig":
				if ident, ok := sel.X.(*ast.Ident); ok && foxAliases[ident.Name] && len(node.Args) >= 1 {
					if s, ok := resolveStr(node.Args[0]); ok && caseName == "" {
						caseName = s
					}
				}
			case "WithID":
				if len(node.Args) >= 1 {
					if s, ok := resolveStr(node.Args[0]); ok && s != "" {
						explicitID = s
					}
				}
			case "WithTags":
				for _, arg := range node.Args {
					if s, ok := resolveStr(arg); ok && s != "" {
						tags = append(tags, s)
					}
				}
			case "WithEnv", "WithEnvs":
				var nextEnvs []string
				for _, arg := range node.Args {
					if s, ok := resolveStr(arg); ok && s != "" {
						nextEnvs = append(nextEnvs, s)
					}
				}
				if len(nextEnvs) > 0 {
					envs = nextEnvs
				}
			case "AsSubCase":
				subCase = true
			case "ExportVars":
				for _, arg := range node.Args {
					if s, ok := resolveStr(arg); ok && s != "" {
						configExportSet[s] = true
					}
				}
			case "RequireVars":
				for _, arg := range node.Args {
					if s, ok := resolveStr(arg); ok && s != "" {
						requireVarSet[s] = true
					}
				}
			case "OptionalVars":
				if len(node.Args) >= 1 {
					collectMapLitKeys(node.Args[0], optionalVarSet)
				}
			case "SensitiveVars":
				for _, arg := range node.Args {
					if s, ok := resolveStr(arg); ok && s != "" {
						sensitiveVarSet[s] = true
					}
				}
			case "UseAI":
				if method == "" && pendingEmptyAIMethod != "" && chainContainsMethod(sel.X, pendingEmptyAIMethod) {
					method = pendingEmptyAIMethod
					urlPath = "/v1/chat/completions"
				}
			case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
				if len(node.Args) == 0 {
					break
				}
				raw, resolved := resolveStr(node.Args[0])
				if resolved && strings.TrimSpace(raw) != "" {
					route := Route{Method: callName, Path: normalizeURLPath(raw)}
					routes = append(routes, route)
					if method == "" {
						method, urlPath = route.Method, route.Path
					}
				} else if resolved && chainContainsMethod(sel.X, "UseAI") {
					routes = append(routes, Route{Method: callName, Path: "/v1/chat/completions"})
					if method == "" {
						method, urlPath = callName, "/v1/chat/completions"
					}
				} else if method == "" {
					if resolved {
						pendingEmptyAIMethod = callName
					}
					if !unresolvedHTTPPos.IsValid() {
						unresolvedHTTPPos = node.Pos()
					}
				}
			case "WithVariables":
				if len(node.Args) >= 1 {
					collectMapLitKeys(node.Args[0], localVars)
				}
			case "WithParameters":
				if len(node.Args) >= 1 {
					collectParameterKeysAST(node.Args[0], localVars, srcFilePath, resolveStr, 0)
				}
			case "Export":
				for _, arg := range node.Args {
					if s, ok := resolveStr(arg); ok && s != "" {
						subExportedVars[s] = true
					}
				}
			case "WithJSONPath", "WithJmesPath", "WithOptionalJSONPath":
				if len(node.Args) >= 2 {
					rawPath, ok1 := resolveStr(node.Args[0])
					varName, ok2 := resolveStr(node.Args[1])
					if ok1 && ok2 && varName != "" {
						extractedVars[varName] = true
						if !seenOutputs[varName] && authorIdentRe.MatchString(varName) {
							seenOutputs[varName] = true
							outputs = append(outputs, EntrypointOutput{
								Name:      varName,
								Type:      "string",
								Selector:  normalizeOutputSelector(rawPath),
								Sensitive: isSensitiveName(varName),
							})
						}
					}
				}
			case "WithVar":
				if chainContainsExtract(sel.X) && len(node.Args) >= 2 {
					if varName, ok := resolveStr(node.Args[0]); ok && varName != "" {
						extractedVars[varName] = true
					}
				}
			case "SetSessionVar":
				if len(node.Args) >= 1 {
					if varName, ok := resolveStr(node.Args[0]); ok && varName != "" {
						extractedVars[varName] = true
					}
				}
			case "VarEquals", "VarNotEquals", "VarIn", "VarNotEmpty", "VarEmpty":
				if pkgIdent, ok := sel.X.(*ast.Ident); ok && foxAliases[pkgIdent.Name] && len(node.Args) >= 1 {
					if vName, ok := resolveStr(node.Args[0]); ok {
						recordBareWhenVarRef(vName, referenced)
					}
				}
			case "WithHeader", "WithCookie":
				if chainContainsExtract(sel.X) && len(node.Args) >= 2 {
					if varName, ok := resolveStr(node.Args[1]); ok && varName != "" {
						extractedVars[varName] = true
					}
				}
			case "WithStatusCode", "WithAIScore", "WithAIDecision", "WithAIReason":
				if chainContainsExtract(sel.X) && len(node.Args) >= 1 {
					if varName, ok := resolveStr(node.Args[0]); ok && varName != "" {
						extractedVars[varName] = true
					}
				}
			}
			return false
		case *ast.KeyValueExpr:
			if ident, ok := node.Key.(*ast.Ident); ok {
				switch ident.Name {
				case "InitialDelayVar":
					if iv, ok := resolveStr(node.Value); ok {
						iv = strings.TrimSpace(iv)
						if strings.Contains(iv, "$") {
							for _, ref := range extractBareVarRefs(iv) {
								referenced[ref] = true
							}
						} else if authorIdentRe.MatchString(iv) {
							referenced[iv] = true
						}
					}
				case "Premise", "Criteria", "Question", "Actual", "Expected", "Context", "Model":
					if sv, ok := resolveStr(node.Value); ok && strings.Contains(sv, "$") {
						for _, ref := range extractBareVarRefs(sv) {
							referenced[ref] = true
						}
					}
				}
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				if s, err := strconv.Unquote(node.Value); err == nil && strings.Contains(s, "$") {
					for _, ref := range extractBareVarRefs(s) {
						referenced[ref] = true
					}
				}
			}
		}
		return true
	}
	ast.Inspect(fn.Body, walk)

	if method == "" || urlPath == "" {
		errPos := fn.Pos()
		if unresolvedHTTPPos.IsValid() {
			errPos = unresolvedHTTPPos
		}
		line := 1
		if fset != nil && errPos.IsValid() {
			line = fset.Position(errPos).Line
		}
		return EntrypointInterface{}, fmt.Errorf("catalog: %s:%d: cannot statically resolve HTTP method/URL in %s (use a string/const expression or add //fox:url <METHOD> <path>)", relPath, line, fn.Name.Name)
	}
	if caseName == "" {
		caseName = fn.Name.Name
	}
	interfaceID := deriveInterfaceID(caseName, fn.Name.Name)
	if explicitID != "" && authorIdentRe.MatchString(explicitID) {
		interfaceID = explicitID
	}

	finalEnvs := normalizeEnvs(envs)
	if len(finalEnvs) == 0 {
		finalEnvs = normalizeEnvs(helperEnvs)
	}
	if len(finalEnvs) == 0 {
		finalEnvs = append([]string(nil), defaultEnvs...)
	}
	finalTags := normalizeEnvs(tags)

	inputs := buildCatalogInputs(referenced, localVars, subExportedVars, extractedVars, requireVarSet, optionalVarSet, sensitiveVarSet)
	outputs = finalizeCatalogOutputs(outputs, configExportSet, sensitiveVarSet)

	pkgRelDir := filepath.ToSlash(filepath.Dir(relPath))
	if pkgRelDir == "." {
		pkgRelDir = ""
	}

	return EntrypointInterface{
		InterfaceID:       interfaceID,
		Name:              caseName,
		Method:            method,
		URLPath:           urlPath,
		Routes:            routes,
		ScriptEntry:       EntrypointScript{Path: relPath, Function: fn.Name.Name},
		InvocationProfile: "interface-chain-v1",
		Environments:      finalEnvs,
		Inputs:            inputs,
		Outputs:           outputs,
		Tags:              finalTags,
		SubCase:           subCase,
		PkgRelDir:         pkgRelDir,
	}, nil
}

func buildCatalogInputs(
	referenced, localVars, subExportedVars, extractedVars, requireVarSet, optionalVarSet, sensitiveVarSet map[string]bool,
) []EntrypointInput {
	inputReq := make(map[string]bool)
	for req := range requireVarSet {
		if authorIdentRe.MatchString(req) {
			inputReq[req] = true
		}
	}
	for opt := range optionalVarSet {
		if authorIdentRe.MatchString(opt) && !requireVarSet[opt] {
			inputReq[opt] = false
		}
	}
	for ref := range referenced {
		if isBuiltinStepMetaVar(ref) || localVars[ref] || subExportedVars[ref] || extractedVars[ref] {
			continue
		}
		if _, already := inputReq[ref]; already {
			continue
		}
		if authorIdentRe.MatchString(ref) {
			inputReq[ref] = true
		}
	}
	names := make([]string, 0, len(inputReq))
	for k := range inputReq {
		names = append(names, k)
	}
	sort.Strings(names)
	inputs := make([]EntrypointInput, 0, len(names))
	for _, name := range names {
		inputs = append(inputs, EntrypointInput{
			Name:      name,
			Type:      "string",
			Required:  inputReq[name],
			Sensitive: sensitiveVarSet[name] || isSensitiveName(name),
		})
	}
	return inputs
}

func finalizeCatalogOutputs(
	outputs []EntrypointOutput,
	configExportSet, sensitiveVarSet map[string]bool,
) []EntrypointOutput {
	var filtered []EntrypointOutput
	for _, out := range outputs {
		if len(configExportSet) > 0 && !configExportSet[out.Name] {
			continue
		}
		if sensitiveVarSet[out.Name] {
			out.Sensitive = true
		}
		filtered = append(filtered, out)
	}
	if filtered == nil {
		filtered = []EntrypointOutput{}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].Name < filtered[j].Name })
	return filtered
}

func collectAllPackageConsts(
	pkgFiles map[string][]*ast.File,
	dirByRel map[string]string,
	foxImportPath string,
	allConsts map[string]map[string]string,
) {
	type pendingConst struct {
		dir          string
		name         string
		expr         ast.Expr
		importedDirs map[string]string
	}
	var pending []pendingConst
	for dir, files := range pkgFiles {
		if allConsts[dir] == nil {
			allConsts[dir] = make(map[string]string)
		}
		for _, f := range files {
			impDirs := resolveLocalImportDirs(f, dirByRel, foxImportPath)
			for _, decl := range f.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if i < len(vs.Values) {
							pending = append(pending, pendingConst{
								dir:          dir,
								name:         name.Name,
								expr:         vs.Values[i],
								importedDirs: impDirs,
							})
						}
					}
				}
			}
		}
	}
	for pass := 0; pass < 8 && len(pending) > 0; pass++ {
		var next []pendingConst
		progressed := false
		for _, pc := range pending {
			if s, ok := resolveStringExprFull(pc.expr, allConsts[pc.dir], pc.importedDirs, allConsts); ok {
				allConsts[pc.dir][pc.name] = s
				progressed = true
			} else {
				next = append(next, pc)
			}
		}
		if !progressed {
			break
		}
		pending = next
	}
}

func buildFuncEffectiveConsts(
	fn *ast.FuncDecl,
	pkgConsts map[string]string,
	importedDirs map[string]string,
	allConsts map[string]map[string]string,
) map[string]string {
	shadowed := make(map[string]bool)
	assignCounts := make(map[string]int)
	assignExprs := make(map[string]ast.Expr)

	recordParamList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, name := range f.Names {
				if name != nil && name.Name != "" && name.Name != "_" {
					shadowed[name.Name] = true
					assignCounts[name.Name]++
				}
			}
		}
	}
	if fn != nil && fn.Type != nil {
		recordParamList(fn.Type.Params)
		recordParamList(fn.Type.Results)
	}

	if fn != nil && fn.Body != nil {
		// Record top-level candidate string initializers first, then scan the full
		// body (excluding nested FuncLit closures) so any reassignment or nested
		// local declaration properly shadows outer package constants.
		topBlock := fn.Body
		var scanNode func(n ast.Node, isTopStmt bool)
		scanNode = func(n ast.Node, isTopStmt bool) {
			if n == nil {
				return
			}
			if _, isClosure := n.(*ast.FuncLit); isClosure {
				return
			}
			switch st := n.(type) {
			case *ast.DeclStmt:
				if gen, ok := st.Decl.(*ast.GenDecl); ok && (gen.Tok == token.CONST || gen.Tok == token.VAR) {
					for _, spec := range gen.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, name := range vs.Names {
							if name == nil || name.Name == "" || name.Name == "_" {
								continue
							}
							shadowed[name.Name] = true
							assignCounts[name.Name]++
							if isTopStmt && i < len(vs.Values) {
								assignExprs[name.Name] = vs.Values[i]
							}
						}
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range st.Lhs {
					ident, ok := lhs.(*ast.Ident)
					if !ok || ident.Name == "" || ident.Name == "_" {
						continue
					}
					if st.Tok == token.DEFINE {
						shadowed[ident.Name] = true
					}
					assignCounts[ident.Name]++
					if isTopStmt && st.Tok == token.DEFINE && i < len(st.Rhs) {
						assignExprs[ident.Name] = st.Rhs[i]
					}
				}
			case *ast.IncDecStmt:
				if ident, ok := st.X.(*ast.Ident); ok && ident.Name != "" {
					assignCounts[ident.Name]++
				}
			case *ast.RangeStmt:
				for _, expr := range []ast.Expr{st.Key, st.Value} {
					if ident, ok := expr.(*ast.Ident); ok && ident.Name != "" && ident.Name != "_" {
						if st.Tok == token.DEFINE {
							shadowed[ident.Name] = true
						}
						assignCounts[ident.Name]++
					}
				}
			}
			ast.Inspect(n, func(child ast.Node) bool {
				if child == nil || child == n {
					return true
				}
				if _, isClosure := child.(*ast.FuncLit); isClosure {
					return false
				}
				switch child.(type) {
				case *ast.DeclStmt, *ast.AssignStmt, *ast.IncDecStmt, *ast.RangeStmt:
					scanNode(child, false)
					return false
				}
				return true
			})
		}
		for _, stmt := range topBlock.List {
			scanNode(stmt, true)
		}
	}

	effective := make(map[string]string, len(pkgConsts)+len(assignExprs))
	for k, v := range pkgConsts {
		if !shadowed[k] {
			effective[k] = v
		}
	}
	for pass := 0; pass < 4; pass++ {
		progressed := false
		for name, expr := range assignExprs {
			if assignCounts[name] != 1 {
				continue
			}
			if _, done := effective[name]; done {
				continue
			}
			if s, ok := resolveStringExprFull(expr, effective, importedDirs, allConsts); ok {
				effective[name] = s
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return effective
}

func resolveStringExpr(expr ast.Expr, consts map[string]string) (string, bool) {
	return resolveStringExprFull(expr, consts, nil, nil)
}

func resolveStringExprFull(
	expr ast.Expr,
	consts map[string]string,
	importedDirs map[string]string,
	allConsts map[string]map[string]string,
) (string, bool) {
	switch node := expr.(type) {
	case *ast.BasicLit:
		if node.Kind == token.STRING {
			s, err := strconv.Unquote(node.Value)
			return s, err == nil
		}
	case *ast.Ident:
		if consts != nil {
			if s, found := consts[node.Name]; found {
				return s, true
			}
		}
	case *ast.ParenExpr:
		return resolveStringExprFull(node.X, consts, importedDirs, allConsts)
	case *ast.BinaryExpr:
		if node.Op == token.ADD {
			l, okL := resolveStringExprFull(node.X, consts, importedDirs, allConsts)
			r, okR := resolveStringExprFull(node.Y, consts, importedDirs, allConsts)
			if okL && okR {
				return l + r, true
			}
		}
	case *ast.SelectorExpr:
		if pkgIdent, ok := node.X.(*ast.Ident); ok && importedDirs != nil && allConsts != nil {
			if dir, exists := importedDirs[pkgIdent.Name]; exists {
				if s, found := allConsts[dir][node.Sel.Name]; found {
					return s, true
				}
			}
		}
	case *ast.CallExpr:
		if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
			if pkgIdent, ok := sel.X.(*ast.Ident); ok {
				switch {
				case pkgIdent.Name == "path" && sel.Sel.Name == "Join" && len(node.Args) > 0:
					parts := make([]string, len(node.Args))
					for i, a := range node.Args {
						s, ok := resolveStringExprFull(a, consts, importedDirs, allConsts)
						if !ok {
							return "", false
						}
						parts[i] = s
					}
					return path.Join(parts...), true
				case pkgIdent.Name == "fmt" && sel.Sel.Name == "Sprintf" && len(node.Args) >= 1:
					formatStr, ok := resolveStringExprFull(node.Args[0], consts, importedDirs, allConsts)
					if !ok {
						return "", false
					}
					args := make([]any, len(node.Args)-1)
					for i, a := range node.Args[1:] {
						if s, ok := resolveStringExprFull(a, consts, importedDirs, allConsts); ok {
							args[i] = s
							continue
						}
						if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.INT {
							if n, err := strconv.ParseInt(lit.Value, 0, 64); err == nil {
								args[i] = n
								continue
							}
						}
						return "", false
					}
					return fmt.Sprintf(formatStr, args...), true
				}
			}
		}
	}
	return "", false
}

func stringLitValue(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return s, true
}

func chainContainsExtract(expr ast.Expr) bool {
	return chainContainsMethod(expr, "Extract")
}

func chainContainsMethod(expr ast.Expr, methodName string) bool {
	cur := expr
	for cur != nil {
		switch node := cur.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == methodName {
					return true
				}
				cur = sel.X
				continue
			}
			return false
		case *ast.SelectorExpr:
			if node.Sel.Name == methodName {
				return true
			}
			cur = node.X
		default:
			return false
		}
	}
	return false
}

func collectMapLitKeys(expr ast.Expr, dst map[string]bool) {
	comp, ok := expr.(*ast.CompositeLit)
	if !ok {
		return
	}
	for _, elt := range comp.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := stringLitValue(kv.Key); ok && k != "" {
			dst[k] = true
		}
	}
}

func collectParameterKeysAST(expr ast.Expr, dst map[string]bool, srcFile string, resolveStr func(ast.Expr) (string, bool), depth int) {
	if expr == nil || depth > 24 {
		return
	}
	resolveArgStr := func(e ast.Expr) (string, bool) {
		if resolveStr != nil {
			if s, ok := resolveStr(e); ok {
				return s, true
			}
		}
		return stringLitValue(e)
	}
	switch node := expr.(type) {
	case *ast.CompositeLit:
		for _, elt := range node.Elts {
			switch item := elt.(type) {
			case *ast.KeyValueExpr:
				k, ok := stringLitValue(item.Key)
				if !ok || k == "" {
					continue
				}
				switch k {
				case "product":
					collectParameterKeysAST(item.Value, dst, srcFile, resolveStr, depth+1)
					continue
				case "csv", "ignore_first_line", "skip_empty", "row_id", "filter_ids", "limit", "eval_expressions":
					continue
				case "variable_names":
					if arr, ok := item.Value.(*ast.CompositeLit); ok {
						for _, aElt := range arr.Elts {
							if col, ok := stringLitValue(aElt); ok {
								if col = strings.TrimSpace(col); col != "" && col != "_" {
									dst[col] = true
								}
							}
						}
					}
					continue
				case "range":
					if rComp, ok := item.Value.(*ast.CompositeLit); ok {
						for _, rElt := range rComp.Elts {
							rKV, ok := rElt.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							rk, _ := stringLitValue(rKV.Key)
							switch rk {
							case "var":
								if vName, ok := stringLitValue(rKV.Value); ok && strings.TrimSpace(vName) != "" {
									dst[strings.TrimSpace(vName)] = true
								}
							case "vars":
								collectMapLitKeys(rKV.Value, dst)
							}
						}
					}
					continue
				}
				if valComp, ok := item.Value.(*ast.CompositeLit); ok && len(valComp.Elts) > 0 {
					if _, isKV := valComp.Elts[0].(*ast.KeyValueExpr); isKV {
						collectMapLitKeys(valComp, dst)
						continue
					}
				}
				for _, col := range strings.Split(k, "-") {
					if col = strings.TrimSpace(col); col != "" {
						dst[col] = true
					}
				}
			case *ast.CompositeLit:
				for _, inner := range item.Elts {
					kv, ok := inner.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := stringLitValue(kv.Key); ok && k != "" {
						dst[k] = true
						continue
					}
					if ident, ok := kv.Key.(*ast.Ident); ok && ident.Name == "Vars" {
						collectMapLitKeys(kv.Value, dst)
					}
				}
			}
		}
	case *ast.CallExpr:
		if hasExplicitVariableNamesInChain(node) {
			collectParameterKeysWithHeaderFlag(node, dst, srcFile, resolveArgStr, true, depth)
		} else {
			collectParameterKeysWithHeaderFlag(node, dst, srcFile, resolveArgStr, false, depth)
		}
	case *ast.Ident:
		if node.Obj == nil || node.Obj.Decl == nil {
			return
		}
		switch decl := node.Obj.Decl.(type) {
		case *ast.AssignStmt:
			for _, rhs := range decl.Rhs {
				collectParameterKeysAST(rhs, dst, srcFile, resolveStr, depth+1)
			}
		case *ast.ValueSpec:
			for _, val := range decl.Values {
				collectParameterKeysAST(val, dst, srcFile, resolveStr, depth+1)
			}
		}
	}
}

func hasExplicitVariableNamesInChain(expr ast.Expr) bool {
	found := false
	var walkChain func(e ast.Expr)
	walkChain = func(e ast.Expr) {
		call, ok := e.(*ast.CallExpr)
		if !ok || found {
			return
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if fn.Name == "VariableNames" {
				found = true
			}
		case *ast.SelectorExpr:
			if fn.Sel.Name == "VariableNames" {
				found = true
				return
			}
			walkChain(fn.X)
		}
	}
	walkChain(expr)
	return found
}

func collectParameterKeysWithHeaderFlag(node *ast.CallExpr, dst map[string]bool, srcFile string, resolveArgStr func(ast.Expr) (string, bool), hasExplicitVarNames bool, depth int) {
	if node == nil || depth > 24 {
		return
	}
	fnName := ""
	switch fn := node.Fun.(type) {
	case *ast.Ident:
		fnName = fn.Name
	case *ast.SelectorExpr:
		fnName = fn.Sel.Name
		if recvCall, ok := fn.X.(*ast.CallExpr); ok {
			collectParameterKeysWithHeaderFlag(recvCall, dst, srcFile, resolveArgStr, hasExplicitVarNames, depth+1)
		} else {
			collectParameterKeysAST(fn.X, dst, srcFile, resolveArgStr, depth+1)
		}
	}
	switch fnName {
	case "ParametersFromMap":
		if len(node.Args) >= 1 {
			if outer, ok := node.Args[0].(*ast.CompositeLit); ok {
				for _, elt := range outer.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						collectMapLitKeys(kv.Value, dst)
					}
				}
			}
		}
	case "ParametersProduct":
		for _, arg := range node.Args {
			if comp, ok := arg.(*ast.CompositeLit); ok {
				for _, elt := range comp.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Name" {
							if k, ok := resolveArgStr(kv.Value); ok && k != "" {
								dst[k] = true
							}
						}
					}
				}
			}
		}
	case "VariableNames", "SkipEmpty":
		for _, arg := range node.Args {
			if col, ok := resolveArgStr(arg); ok {
				if col = strings.TrimSpace(col); col != "" && col != "_" {
					dst[col] = true
				}
			}
		}
	case "RowID", "RangeDataSet", "WithVar":
		if len(node.Args) >= 1 {
			if vName, ok := resolveArgStr(node.Args[0]); ok && strings.TrimSpace(vName) != "" {
				dst[strings.TrimSpace(vName)] = true
			}
		}
	case "CSVDataSet", "ParametersFromCSVFile":
		if !hasExplicitVarNames && len(node.Args) >= 1 {
			if csvRel, ok := resolveArgStr(node.Args[0]); ok {
				collectCSVHeaderColsBestEffort(csvRel, srcFile, dst)
			}
		}
	default:
		for _, arg := range node.Args {
			collectParameterKeysAST(arg, dst, srcFile, resolveArgStr, depth+1)
		}
	}
}

func collectCSVHeaderColsBestEffort(csvRel, srcFile string, dst map[string]bool) {
	p := strings.TrimSpace(csvRel)
	if p == "" || strings.Contains(p, "$") || strings.Contains(p, "{env}") {
		return
	}
	resolved := p
	if catalogbridge.ResolveRelativeSupportFile != nil && srcFile != "" {
		resolved = catalogbridge.ResolveRelativeSupportFile(p, srcFile)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	hdr, err := r.Read()
	if err != nil {
		return
	}
	for _, h := range hdr {
		col := strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF"))
		if col != "" {
			dst[col] = true
		}
	}
}

func extractBareVarRefs(s string) []string {
	return catalogbridge.ExtractBareVarRefs(s)
}

func deriveInterfaceID(caseName, funcName string) string {
	return catalogbridge.DeriveInterfaceID(caseName, funcName)
}

func normalizeURLPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "$.ai_providers.") && strings.HasSuffix(trimmed, ".path") {
		return "/v1/chat/completions"
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "http://") || strings.HasPrefix(strings.ToLower(trimmed), "https://") {
		if u, err := url.Parse(trimmed); err == nil && u.Path != "" {
			trimmed = u.Path
		}
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return trimmed
}

func normalizeOutputSelector(raw string) string {
	p := strings.TrimSpace(raw)
	if strings.HasPrefix(p, "$.") {
		return p
	}
	p = strings.TrimPrefix(p, "body.")
	p = strings.TrimPrefix(p, "$")
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return "$"
	}
	return "$." + p
}

func isSensitiveName(name string) bool {
	return catalogbridge.IsBuiltInSensitiveKey(name)
}

func extractInterfaceFromDeclarativeFile(absPath, relSlash, pkgRelDir string, defaultEnvs []string, knownByID map[string]EntrypointInterface) (EntrypointInterface, bool, error) {
	spec, err := catalogbridge.ParseDeclarativeSpecFile(absPath)
	if err != nil {
		return EntrypointInterface{}, false, err
	}

	var routes []Route
	var method, urlPath string
	localVars := make(map[string]bool)
	subExportedVars := make(map[string]bool)
	configExportSet := make(map[string]bool)
	requireVarSet := make(map[string]bool)
	optionalVarSet := make(map[string]bool)
	sensitiveVarSet := make(map[string]bool)
	extractedVars := make(map[string]bool)
	referenced := make(map[string]bool)
	var outputs []EntrypointOutput
	seenOutputs := make(map[string]bool)

	for k := range spec.Config.Variables {
		localVars[k] = true
	}
	for _, k := range spec.Config.Export {
		if k != "" {
			configExportSet[k] = true
		}
	}
	for _, k := range spec.Config.RequireVars {
		if k != "" {
			requireVarSet[k] = true
		}
	}
	for k := range spec.Config.OptionalVars {
		if k != "" {
			optionalVarSet[k] = true
		}
	}
	for _, k := range spec.Config.Sensitive {
		if k != "" {
			sensitiveVarSet[k] = true
		}
	}
	rawCaseParams := spec.Parameters
	if spec.Config.Parameters != nil {
		if rawCaseParams != nil {
			return EntrypointInterface{}, false, fmt.Errorf("catalog: %s: invalid parameters: cannot specify parameters at both top-level and config.parameters", relSlash)
		}
		rawCaseParams = spec.Config.Parameters
	}
	if rawCaseParams != nil {
		collectValueRefs(rawCaseParams, referenced)
		rows, ok, err := catalogbridge.ResolveDeclarativeParamVar(rawCaseParams, absPath)
		if err != nil {
			return EntrypointInterface{}, false, fmt.Errorf("catalog: %s: invalid parameters: %w", relSlash, err)
		}
		if ok {
			for _, r := range rows {
				for k := range r {
					localVars[k] = true
				}
			}
		}
	}

	collectStringsRefs(spec.Config.BaseURL, referenced)
	collectValueRefs(spec.Config.AIProviders, referenced)
	for _, v := range spec.Config.Headers {
		collectStringsRefs(v, referenced)
	}
	for _, v := range spec.Config.Cookies {
		collectStringsRefs(v, referenced)
	}

	for _, st := range spec.TestSteps {
		for k, v := range st.Variables {
			localVars[k] = true
			collectValueRefs(v, referenced)
		}
		if st.Parameters != nil {
			collectValueRefs(st.Parameters, referenced)
			rows, ok, err := catalogbridge.ResolveDeclarativeParamVar(st.Parameters, absPath)
			if err != nil {
				return EntrypointInterface{}, false, fmt.Errorf("catalog: %s: step %q invalid parameters: %w", relSlash, st.Name, err)
			}
			if ok {
				for _, r := range rows {
					for k := range r {
						localVars[k] = true
					}
				}
			}
		}
		for _, k := range st.Export {
			if k != "" {
				subExportedVars[k] = true
			}
		}
		collectStringsRefs(st.Name, referenced)
		if st.When != nil {
			collectWhenSpecRefs(st.When, referenced)
		}
		if st.Sink != nil {
			collectSinkSpecRefs(st.Sink, referenced)
		}
		if st.Request != nil {
			route := Route{Method: strings.ToUpper(strings.TrimSpace(st.Request.Method)), Path: normalizeURLPath(st.Request.URL)}
			if route.Path == "" && st.UseAI != "" {
				route.Path = "/v1/chat/completions"
			}
			if route.Path != "" {
				routes = append(routes, route)
			}
			if method == "" {
				method, urlPath = route.Method, route.Path
			}
			collectStringsRefs(st.Request.URL, referenced)
			collectValueRefs(st.Request.Headers, referenced)
			for _, v := range st.Request.Cookies {
				collectStringsRefs(v, referenced)
			}
			collectValueRefs(st.Request.Params, referenced)
			collectValueRefs(st.Request.JSON, referenced)
			collectValueRefs(st.Request.JSONFields, referenced)
			if st.Request.AIJSON != nil {
				collectStringsRefs(st.Request.AIJSON.Model, referenced)
				collectStringsRefs(st.Request.AIJSON.Premise, referenced)
				collectStringsRefs(st.Request.AIJSON.Criteria, referenced)
				collectStringsRefs(st.Request.AIJSON.Question, referenced)
				collectStringsRefs(st.Request.AIJSON.Actual, referenced)
				collectStringsRefs(st.Request.AIJSON.Expected, referenced)
				collectStringsRefs(st.Request.AIJSON.Context, referenced)
			}
			collectValueRefs(st.Request.Form, referenced)
			collectValueRefs(st.Request.Upload, referenced)
			collectStringsRefs(st.Request.BodyFile, referenced)
		}
		if st.Loop != nil {
			if strings.TrimSpace(st.Loop.InitialDelayVar) != "" {
				iv := strings.TrimSpace(st.Loop.InitialDelayVar)
				if strings.Contains(iv, "$") {
					collectStringsRefs(iv, referenced)
				} else if authorIdentRe.MatchString(iv) {
					referenced[iv] = true
				}
			}
			if st.Loop.BreakEquals.Set {
				collectValueRefs(st.Loop.BreakEquals.Value, referenced)
			}
			collectValueRefs(st.Loop.BreakIn, referenced)
			if st.Loop.FailEquals.Set {
				collectValueRefs(st.Loop.FailEquals.Value, referenced)
			}
			collectValueRefs(st.Loop.FailIn, referenced)
		}
		for rawVarName, expr := range st.Extract {
			varName := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rawVarName), "?"))
			if varName == "" {
				continue
			}
			extractedVars[varName] = true
			trimmedExpr := strings.TrimSpace(expr)
			if strings.HasPrefix(trimmedExpr, "var:") {
				collectStringsRefs(strings.TrimPrefix(trimmedExpr, "var:"), referenced)
				continue
			}
			if trimmedExpr == "status_code" ||
				trimmedExpr == "ai_score" || trimmedExpr == "ai_decision" || trimmedExpr == "ai_reason" ||
				strings.HasPrefix(trimmedExpr, "header:") || strings.HasPrefix(trimmedExpr, "headers.") ||
				strings.HasPrefix(trimmedExpr, "cookie:") || strings.HasPrefix(trimmedExpr, "cookies.") {
				continue
			}
			if !seenOutputs[varName] && authorIdentRe.MatchString(varName) {
				seenOutputs[varName] = true
				outputs = append(outputs, EntrypointOutput{
					Name:      varName,
					Type:      "string",
					Selector:  normalizeOutputSelector(expr),
					Sensitive: isSensitiveName(varName),
				})
			}
		}
		for _, rule := range st.Validate {
			collectValueRefs(rule, referenced)
		}
	}

	if method == "" || urlPath == "" {
		method, urlPath = resolveDeclarativeSubCaseMethodURL(spec, absPath, knownByID, map[string]bool{absPath: true})
	}
	if method == "" || urlPath == "" {
		return EntrypointInterface{}, false, fmt.Errorf("catalog: %s: cannot statically resolve HTTP method/URL from teststeps", relSlash)
	}

	baseName := strings.TrimSuffix(filepath.Base(absPath), filepath.Ext(absPath))
	caseName := strings.TrimSpace(spec.Config.Name)
	interfaceID := strings.TrimSpace(spec.Config.ID)
	if interfaceID == "" && caseName != "" {
		interfaceID = deriveInterfaceID(caseName, baseName)
	}
	if interfaceID == "" {
		interfaceID = catalogbridge.SanitizeSafeID(baseName, "declarative_case")
	}
	if caseName == "" {
		caseName = interfaceID
	}

	finalEnvs := normalizeEnvs(spec.Config.Envs)
	if len(finalEnvs) == 0 {
		finalEnvs = append([]string(nil), defaultEnvs...)
	}
	finalTags := normalizeEnvs(spec.Config.Tags)

	inputs := buildCatalogInputs(referenced, localVars, subExportedVars, extractedVars, requireVarSet, optionalVarSet, sensitiveVarSet)
	outputs = finalizeCatalogOutputs(outputs, configExportSet, sensitiveVarSet)

	wrapperFunc := "Case_" + pkgAliasFor(interfaceID)

	return EntrypointInterface{
		InterfaceID:       interfaceID,
		Name:              caseName,
		Method:            method,
		URLPath:           urlPath,
		Routes:            routes,
		ScriptEntry:       EntrypointScript{Path: "zz_register_gen.go", Function: wrapperFunc},
		InvocationProfile: "interface-chain-v1",
		Environments:      finalEnvs,
		Inputs:            inputs,
		Outputs:           outputs,
		Tags:              finalTags,
		SubCase:           spec.Config.SubCase,
		PkgRelDir:         pkgRelDir,
		DeclarativePath:   relSlash,
	}, true, nil
}

func isBuiltinStepMetaVar(name string) bool {
	switch name {
	case "_step_status", "_step_error", "_step_duration_ms", "_step_name":
		return true
	default:
		return false
	}
}

func recordBareWhenVarRef(raw string, dst map[string]bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return
	}
	if strings.Contains(v, "$") {
		collectStringsRefs(v, dst)
		return
	}
	if authorIdentRe.MatchString(v) {
		dst[v] = true
	}
}

func collectWhenSpecRefs(w *catalogbridge.WhenSpec, dst map[string]bool) {
	if w == nil {
		return
	}
	if len(w.Eq) > 0 {
		if s, ok := w.Eq[0].(string); ok {
			recordBareWhenVarRef(s, dst)
		}
		for _, item := range w.Eq[1:] {
			collectValueRefs(item, dst)
		}
	}
	if len(w.Ne) > 0 {
		if s, ok := w.Ne[0].(string); ok {
			recordBareWhenVarRef(s, dst)
		}
		for _, item := range w.Ne[1:] {
			collectValueRefs(item, dst)
		}
	}
	if len(w.In) > 0 {
		if s, ok := w.In[0].(string); ok {
			recordBareWhenVarRef(s, dst)
		}
		for _, item := range w.In[1:] {
			collectValueRefs(item, dst)
		}
	}
	if w.NotEmpty != "" {
		recordBareWhenVarRef(w.NotEmpty, dst)
	}
	if w.Empty != "" {
		recordBareWhenVarRef(w.Empty, dst)
	}
	for i := range w.And {
		collectWhenSpecRefs(&w.And[i], dst)
	}
	for i := range w.Or {
		collectWhenSpecRefs(&w.Or[i], dst)
	}
	if w.Not != nil {
		collectWhenSpecRefs(w.Not, dst)
	}
}

func collectSinkSpecRefs(sk *catalogbridge.SinkSpec, dst map[string]bool) {
	if sk == nil {
		return
	}
	collectStringsRefs(sk.Path, dst)
	for _, col := range sk.Columns {
		collectStringsRefs(col.Expr, dst)
	}
	for _, f := range sk.Fields {
		collectStringsRefs(f, dst)
	}
	collectStringsRefs(sk.Line, dst)
}

func collectStringsRefs(s string, dst map[string]bool) {
	if !strings.Contains(s, "$") {
		return
	}
	for _, ref := range extractBareVarRefs(s) {
		dst[ref] = true
	}
}

func collectValueRefs(v any, dst map[string]bool) {
	switch val := v.(type) {
	case string:
		collectStringsRefs(val, dst)
	case map[string]any:
		for _, item := range val {
			collectValueRefs(item, dst)
		}
	case map[string]string:
		for _, item := range val {
			collectStringsRefs(item, dst)
		}
	case []any:
		for _, item := range val {
			collectValueRefs(item, dst)
		}
	}
}

func normalizeEnvs(envs []string) []string {
	return catalogbridge.NormalizeEnvs(envs)
}

func resolveDeclarativeSubCaseMethodURL(spec *catalogbridge.CaseSpec, sourcePath string, knownByID map[string]EntrypointInterface, visited map[string]bool) (string, string) {
	if spec == nil {
		return "", ""
	}
	for _, st := range spec.TestSteps {
		if st.Request != nil {
			m := strings.ToUpper(strings.TrimSpace(st.Request.Method))
			u := normalizeURLPath(st.Request.URL)
			if u == "" && strings.TrimSpace(st.UseAI) != "" {
				u = "/v1/chat/completions"
			}
			if m != "" && u != "" {
				return m, u
			}
		}
		ref := strings.TrimSpace(st.TestCase)
		if ref == "" {
			continue
		}
		ext := strings.ToLower(filepath.Ext(ref))
		if ext == ".yaml" || ext == ".yml" || ext == ".json" {
			refPath := catalogbridge.ResolveRelativeSupportFile(ref, sourcePath)
			absRef, err := filepath.Abs(refPath)
			if err != nil || visited[absRef] {
				continue
			}
			visited[absRef] = true
			subSpec, err := catalogbridge.ParseDeclarativeSpecFile(absRef)
			if err == nil {
				if m, u := resolveDeclarativeSubCaseMethodURL(subSpec, absRef, knownByID, visited); m != "" && u != "" {
					return m, u
				}
			}
			continue
		}
		if known, ok := knownByID[ref]; ok && known.Method != "" && known.URLPath != "" {
			return known.Method, known.URLPath
		}
	}
	return "", ""
}
