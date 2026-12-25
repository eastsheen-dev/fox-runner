package catalog_test

import (
	"bytes"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

// TestSplitRepoCrossModuleCatalogAndCustomFuncAutoImport simulates a standalone
// external business repository (`github.com/example-org/shop-testcases`) that
// imports `github.com/example-org/fox-runner/fox` and `.../fox/tag` like a
// third-party library (gjson-style), defines custom functions via `fox.RegisterFunc*`,
// and runs `foxcatalog sync --init-cli`.
func TestSplitRepoCrossModuleCatalogAndCustomFuncAutoImport(t *testing.T) {
	ws := t.TempDir()

	// 1. Simulated external business repo go.mod (distinct module from fox-runner!)
	goMod := `module github.com/example-org/shop-testcases

go 1.24

require (
	github.com/example-org/fox-runner v1.0.0
	github.com/tidwall/gjson v1.20.4
)

tool github.com/example-org/fox-runner/cmd/foxcatalog
`
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}

	tcRoot := filepath.Join(ws, "testcase")
	for _, sub := range []string{"tag", "funcs", filepath.Join("shop", "app"), filepath.Join("shop", "app", "user")} {
		if err := os.MkdirAll(filepath.Join(tcRoot, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tcRoot, "envs.json"), []byte(`{"defaultEnvs":["sit","pro"],"protectedEnvs":["pro"]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Business tag package re-exporting external fox/tag constants + domain tags
	bizTagSrc := `package tag

import foxtag "github.com/example-org/fox-runner/fox/tag"

const (
	Smoke      = foxtag.Smoke
	Regression = foxtag.Regression
	P0         = foxtag.P0
	Positive   = foxtag.Positive
	Readonly   = foxtag.Readonly

	Shop = "shop"
	App  = "app"
	User = "user"
)
`
	if err := os.WriteFile(filepath.Join(tcRoot, "tag", "tags.go"), []byte(bizTagSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Dedicated custom function package (NO TestCase constructors inside!)
	funcsSrc := `package funcs

import "github.com/example-org/fox-runner/fox"

func init() {
	fox.RegisterFunc("shop_sign", func(args ...string) (any, error) {
		return "signed", nil
	})
}
`
	if err := os.WriteFile(filepath.Join(tcRoot, "funcs", "sign.go"), []byte(funcsSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 4. End-level common.go + business case importing external fox-runner/fox & fox-runner/fox/tag directly
	commonSrc := `package app

import (
	"github.com/example-org/fox-runner/fox"
	biztag "github.com/example-org/shop-testcases/testcase/tag"
)

func NewConfig(name string) *fox.Config {
	return fox.NewConfig(name).WithTags(biztag.Shop, biztag.App)
}
`
	if err := os.WriteFile(filepath.Join(tcRoot, "shop", "app", "common.go"), []byte(commonSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	caseSrc := `package user

import (
	"github.com/example-org/fox-runner/fox"
	foxtag "github.com/example-org/fox-runner/fox/tag"
	app "github.com/example-org/shop-testcases/testcase/shop/app"
	biztag "github.com/example-org/shop-testcases/testcase/tag"
)

func NewGetProfileCase() *fox.TestCase {
	return &fox.TestCase{
		Config: app.NewConfig("获取用户资料").
			WithID("SHOP_app_get_profile").
			WithTags(foxtag.Smoke, biztag.Regression, foxtag.P0, biztag.Positive, foxtag.Readonly, biztag.User),
		TestSteps: []fox.IStep{
			fox.NewStep("get_profile").
				POST("/shop/app/get_profile").
				WithHeader("X-Sign", "${shop_sign($token)}"),
		},
	}
}
`
	if err := os.WriteFile(filepath.Join(tcRoot, "shop", "app", "user", "profile.go"), []byte(caseSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	outJSON := filepath.Join(tcRoot, "fox.entrypoints.json")
	outReg := filepath.Join(tcRoot, "zz_register_gen.go")
	outCLI := filepath.Join(ws, "cmd", "fox", "main.go")

	var stdout, stderr bytes.Buffer
	code := catalog.CatalogMain([]string{
		"sync",
		"--root", tcRoot,
		"--out", outJSON,
		"--register-out", outReg,
		"--init-cli",
		"--cli-out", outCLI,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CatalogMain sync failed (code=%d): stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}

	// Verify scanned manifest folded BOTH direct external fox/tag constants AND re-exported business tags,
	// and detected `$token` inside `${shop_sign($token)}` without mistaking `shop_sign` for an input variable!
	manifest, err := catalog.ScanEntrypoints(tcRoot, catalog.CatalogOptions{})
	if err != nil {
		t.Fatalf("ScanEntrypoints: %v", err)
	}
	if manifest.FoxImportPath != "github.com/example-org/fox-runner/fox" {
		t.Fatalf("expected auto-detected FoxImportPath github.com/example-org/fox-runner/fox, got %q", manifest.FoxImportPath)
	}
	if len(manifest.Interfaces) != 1 {
		t.Fatalf("expected 1 interface, got %d", len(manifest.Interfaces))
	}
	gotTags := manifest.Interfaces[0].Tags
	wantTags := []string{"app", "p0", "positive", "readonly", "regression", "shop", "smoke", "user"}
	if !slices.Equal(gotTags, wantTags) {
		t.Fatalf("folded tags mismatch: got %v, want %v", gotTags, wantTags)
	}
	if len(manifest.Interfaces[0].Inputs) != 1 || manifest.Interfaces[0].Inputs[0].Name != "token" {
		t.Fatalf("expected single input 'token' extracted from ${shop_sign($token)}, got %+v", manifest.Interfaces[0].Inputs)
	}

	// Verify generated zz_register_gen.go imports external fox-runner/fox, business case package, AND blank-imports testcase/funcs!
	regRaw, err := os.ReadFile(outReg)
	if err != nil {
		t.Fatal(err)
	}
	regText := string(regRaw)
	for _, mustContain := range []string{
		`"github.com/example-org/fox-runner/fox"`,
		`shop_app_user "github.com/example-org/shop-testcases/testcase/shop/app/user"`,
		`_ "github.com/example-org/shop-testcases/testcase/funcs"`,
	} {
		if !strings.Contains(regText, mustContain) {
			t.Fatalf("zz_register_gen.go missing %s:\n%s", mustContain, regText)
		}
	}
	if strings.Contains(regText, `"github.com/example-org/shop-testcases/fox"`) {
		t.Fatalf("zz_register_gen.go falsely imported target module's /fox:\n%s", regText)
	}

	// Verify --check passes cleanly
	stdout.Reset()
	stderr.Reset()
	if code := catalog.CatalogMain([]string{"sync", "--root", tcRoot, "--out", outJSON, "--register-out", outReg, "--check"}, &stdout, &stderr); code != 0 {
		t.Fatalf("CatalogMain --check failed: stderr=%s", stderr.String())
	}

	// Verify --init-cli generated cmd/fox/main.go and does NOT overwrite user customizations on subsequent runs
	cliRaw, err := os.ReadFile(outCLI)
	if err != nil {
		t.Fatal(err)
	}
	cliText := string(cliRaw)
	for _, mustContain := range []string{
		`"github.com/example-org/fox-runner/fox/foxcli"`,
		`_ "github.com/example-org/shop-testcases/testcase"`,
		`foxcli.Main()`,
	} {
		if !strings.Contains(cliText, mustContain) {
			t.Fatalf("generated cmd/fox/main.go missing %s:\n%s", mustContain, cliText)
		}
	}

	customCLI := cliText + "\n// user customization preserved\n"
	if err := os.WriteFile(outCLI, []byte(customCLI), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := catalog.CatalogMain([]string{"sync", "--root", tcRoot, "--out", outJSON, "--register-out", outReg, "--init-cli", "--cli-out", outCLI}, &stdout, &stderr); code != 0 {
		t.Fatalf("second sync with --init-cli failed: %s", stderr.String())
	}
	afterCLI, _ := os.ReadFile(outCLI)
	if string(afterCLI) != customCLI {
		t.Fatalf("--init-cli overwrote existing customized main.go")
	}
}

// TestSplitRepoFlatRootLayout verifies that a dedicated testcase repo can also place
// business packages and YAML cases directly at the repository root (`--root .`).
func TestSplitRepoFlatRootLayout(t *testing.T) {
	ws := t.TempDir()
	goMod := "module github.com/example-org/ha-testcases\n\ngo 1.24\n\nrequire github.com/example-org/fox-runner v1.0.0\n"
	_ = os.WriteFile(filepath.Join(ws, "go.mod"), []byte(goMod), 0o644)
	_ = os.MkdirAll(filepath.Join(ws, "admin"), 0o755)
	_ = os.MkdirAll(filepath.Join(ws, "funcs"), 0o755)

	_ = os.WriteFile(filepath.Join(ws, "funcs", "fn.go"), []byte(`package funcs
import "github.com/example-org/fox-runner/fox"
func init() { fox.RegisterFunc("ha_nonce", func(args ...string) (any, error) { return "n1", nil }) }
`), 0o644)

	_ = os.WriteFile(filepath.Join(ws, "admin", "ping.yaml"), []byte(`config:
  id: HA_admin_ping
  name: 后台心跳检测
teststeps:
  - name: ping
    request:
      method: GET
      url: /ha/admin/ping
`), 0o644)

	manifest, err := catalog.ScanEntrypoints(ws, catalog.CatalogOptions{})
	if err != nil {
		t.Fatalf("ScanEntrypoints on flat root: %v", err)
	}
	if manifest.FoxImportPath != "github.com/example-org/fox-runner/fox" {
		t.Fatalf("expected go.mod require detection of fox-runner/fox on YAML-only cases, got %q", manifest.FoxImportPath)
	}
	modPath, rootRel, err := catalog.ResolveModuleAndRel(ws, "")
	if err != nil {
		t.Fatal(err)
	}
	regBytes, err := manifest.MarshalRegisterGo(modPath, rootRel)
	if err != nil {
		t.Fatalf("MarshalRegisterGo on flat root (rootRel=%q): %v", rootRel, err)
	}
	regStr := string(regBytes)
	for _, want := range []string{
		`package ha_testcases`,
		`"github.com/example-org/fox-runner/fox"`,
		`_ "github.com/example-org/ha-testcases/funcs"`,
		`"admin"`,
		`fox.LoadTestCaseFile("admin/ping.yaml")`,
	} {
		if !strings.Contains(regStr, want) {
			t.Fatalf("flat root zz_register_gen.go missing %s:\n%s", want, regStr)
		}
	}
}

// TestFrameworkPackagesHaveZeroTestcaseImports enforces the architectural boundary
// that no file under `fox/**` or `cmd/foxcatalog/**` ever imports `.../testcase...`,
// and that the core `fox` runtime package carries zero `go/ast` or `go/parser` dependencies.
func TestFrameworkPackagesHaveZeroTestcaseImports(t *testing.T) {
	fset := token.NewFileSet()
	for _, root := range []string{"..", "../../cmd/foxcatalog"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			isCoreFox := filepath.Clean(filepath.Dir(p)) == ".." && !strings.HasSuffix(d.Name(), "_test.go")
			for _, imp := range f.Imports {
				val := strings.Trim(imp.Path.Value, `"`)
				if strings.Contains(val, "/testcase") {
					t.Errorf("framework file %s has forbidden reverse import %q", p, val)
				}
				if isCoreFox && (strings.HasPrefix(val, "go/") || strings.Contains(val, "/fox/catalog")) {
					t.Errorf("core runtime file %s must not import compiler/AST or catalog package %q", p, val)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

func TestSplitRepoV2MajorSuffixAndFlatRootEdgeCases(t *testing.T) {
	ws := t.TempDir()
	goMod := `module	github.com/example-org/ha-testcases/v2

go 1.24

exclude (
	github.com/example-org/fox-runner/v2 v2.0.0-bad
)

require (
	github.com/example-org/fox-runner/v2 v2.1.0
)

replace (
	github.com/example-org/fox-runner/v2 => github.com/fork-org/fox-runner/v2 v2.1.1
)
`
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}

	// Flat-root directories that could collide or pollute scanning:
	// - cmd/fox/main.go (package main -> must be skipped)
	// - reports/ (generated report artifacts -> must be skipped)
	// - default/ (Go reserved keyword directory -> alias must not be `default`)
	// - fox/ (directory named `fox` -> alias must not shadow framework `fox` import)
	for _, sub := range []string{filepath.Join("cmd", "fox"), "reports", "default", "fox"} {
		if err := os.MkdirAll(filepath.Join(ws, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(ws, "cmd", "fox", "main.go"), []byte("package main\nfunc main() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ws, "reports", "noise.json"), []byte(`{"config":{"id":"NOISE_REPORT"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(ws, "default", "case.go"), []byte(`package defaultpkg

import "github.com/example-org/fox-runner/v2/fox"

func NewDefaultCase() *fox.TestCase {
	return &fox.TestCase{
		Config:    fox.NewConfig("默认目录用例").WithID("HA_default_case"),
		TestSteps: []fox.IStep{fox.NewStep("ping").GET("/ha/default/ping")},
	}
}
`), 0o644)
	_ = os.WriteFile(filepath.Join(ws, "fox", "case.go"), []byte(`package bizfox

import "github.com/example-org/fox-runner/v2/fox"

func NewFoxNamedDirCase() *fox.TestCase {
	return &fox.TestCase{
		Config:    fox.NewConfig("同名目录用例").WithID("HA_foxdir_case"),
		TestSteps: []fox.IStep{fox.NewStep("ping").GET("/ha/foxdir/ping")},
	}
}
`), 0o644)

	var stdout, stderr bytes.Buffer
	// Reject --init-cli combined with --check or --stdout
	if code := catalog.CatalogMain([]string{"sync", "--root", ws, "--init-cli", "--check"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 for --init-cli --check, got %d", code)
	}
	stdout.Reset()
	stderr.Reset()

	// Run sync with ONLY --root (verifies default --out resolves under ws, not "./testcase/...")
	if code := catalog.CatalogMain([]string{"sync", "--root", ws}, &stdout, &stderr); code != 0 {
		t.Fatalf("CatalogMain flat-root v2 sync failed (code=%d): %s", code, stderr.String())
	}

	if _, err := os.Stat(filepath.Join(ws, "fox.entrypoints.json")); err != nil {
		t.Fatalf("expected default --out under --root (%s): %v", ws, err)
	}
	regRaw, err := os.ReadFile(filepath.Join(ws, "zz_register_gen.go"))
	if err != nil {
		t.Fatal(err)
	}
	regStr := string(regRaw)

	// Generated zz_register_gen.go MUST parse as valid Go AST (proves no `default` keyword or `fox` alias collision!)
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "zz_register_gen.go", regRaw, parser.AllErrors); err != nil {
		t.Fatalf("generated zz_register_gen.go has invalid Go syntax:\n%v\n---\n%s", err, regStr)
	}
	for _, want := range []string{
		`package ha_testcases`,
		`"github.com/example-org/fox-runner/v2/fox"`,
		`"github.com/example-org/ha-testcases/v2/default"`,
		`"github.com/example-org/ha-testcases/v2/fox"`,
	} {
		if !strings.Contains(regStr, want) {
			t.Fatalf("v2 flat-root zz_register_gen.go missing %s:\n%s", want, regStr)
		}
	}
	if strings.Contains(regStr, "NOISE_REPORT") {
		t.Fatalf("reports/ directory should have been skipped:\n%s", regStr)
	}

	// Verify YAML-only repo with `replace custom/sdk => github.com/fork-org/fox-runner/v2 v2.1.1`
	// preserves `custom/sdk/fox` as the Go import path (never the replace RHS module path).
	yamlWS := t.TempDir()
	yamlGoMod := `module github.com/example-org/yaml-only

go 1.24

require github.com/corp-internal/automation-core/v2 v2.0.0

replace github.com/corp-internal/automation-core/v2 => github.com/fork-org/fox-runner/v2 v2.1.1
`
	if err := os.WriteFile(filepath.Join(yamlWS, "go.mod"), []byte(yamlGoMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(yamlWS, "ping.yaml"), []byte("config:\n  id: YAML_ping\n  name: Ping\nteststeps:\n  - name: p\n    request:\n      method: GET\n      url: /ping\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	yamlManifest, err := catalog.ScanEntrypoints(yamlWS, catalog.CatalogOptions{})
	if err != nil {
		t.Fatalf("ScanEntrypoints yamlWS: %v", err)
	}
	if yamlManifest.FoxImportPath != "github.com/corp-internal/automation-core/v2/fox" {
		t.Fatalf("expected required LHS import path github.com/corp-internal/automation-core/v2/fox, got %q", yamlManifest.FoxImportPath)
	}
}
