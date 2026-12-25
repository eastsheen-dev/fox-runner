package catalog_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

// TestV010_CatalogLocalVariableShadowing verifies that local variable/const
// declarations and function parameters properly shadow package-level constants
// during static AST scanning rather than being reverse-shadowed by package consts.
func TestV010_CatalogLocalVariableShadowing(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.invalid/shadow\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tcDir := filepath.Join(ws, "testcase")
	if err := os.MkdirAll(tcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Case 1: local short variable `apiPath := "/v2/local_override"` shadows package `const apiPath = "/v1/pkg_default"`.
	srcOverride := `package testcase

import "github.com/eastsheen-dev/fox-runner/fox"

const apiPath = "/v1/pkg_default"

func NewOverrideCase() *fox.TestCase {
	apiPath := "/v2/local_override"
	return &fox.TestCase{
		Config: fox.NewConfig("override").WithID("case_override"),
		TestSteps: []fox.IStep{
			fox.NewStep("s1").GET(apiPath),
		},
	}
}
`
	if err := os.WriteFile(filepath.Join(tcDir, "override.go"), []byte(srcOverride), 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := catalog.ScanEntrypoints(tcDir, catalog.CatalogOptions{DefaultEnvs: []string{"sit"}})
	if err != nil {
		t.Fatalf("ScanEntrypoints failed: %v", err)
	}
	if len(m.Interfaces) != 1 {
		t.Fatalf("expected 1 interface, got %d", len(m.Interfaces))
	}
	if m.Interfaces[0].URLPath != "/v2/local_override" {
		t.Errorf("local variable was reverse-shadowed by package const: got URLPath=%q, want %q", m.Interfaces[0].URLPath, "/v2/local_override")
	}

	// Case 2: dynamic local reassignment `apiPath := dynPath()` shadowing package `const apiPath`
	// must NOT silently fall back to package const "/v1/pkg_default".
	dynDir := filepath.Join(ws, "dyn")
	if err := os.MkdirAll(dynDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcDynamic := `package dyn

import "github.com/eastsheen-dev/fox-runner/fox"

const apiPath = "/v1/pkg_default"

func dynPath() string { return "/v3/runtime" }

func NewDynamicShadowCase() *fox.TestCase {
	apiPath := dynPath()
	return &fox.TestCase{
		Config: fox.NewConfig("dyn").WithID("case_dyn"),
		TestSteps: []fox.IStep{
			fox.NewStep("s1").GET(apiPath),
		},
	}
}
`
	if err := os.WriteFile(filepath.Join(dynDir, "dyn.go"), []byte(srcDynamic), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.ScanEntrypoints(dynDir, catalog.CatalogOptions{DefaultEnvs: []string{"sit"}}); err == nil {
		t.Errorf("expected error for unresolved dynamic local variable shadowing package const, but got nil (falsely resolved to package const)")
	}
}

// TestV010_CatalogRegisterOutDefaultFollowsRootNotOut verifies that passing
// --out <external-dir>/manifest.json without --register-out writes zz_register_gen.go
// into --root rather than into the external --out artifact directory.
func TestV010_CatalogRegisterOutDefaultFollowsRootNotOut(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.invalid/regdefault\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tcDir := filepath.Join(ws, "testcase")
	if err := os.MkdirAll(tcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := `package testcase

import "github.com/eastsheen-dev/fox-runner/fox"

func NewPingCase() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("ping").WithID("ping_case"),
		TestSteps: []fox.IStep{fox.NewStep("p").GET("/ping")},
	}
}
`
	if err := os.WriteFile(filepath.Join(tcDir, "ping.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	artifactDir := t.TempDir()
	outManifest := filepath.Join(artifactDir, "fox.entrypoints.json")

	var stdout, stderr bytes.Buffer
	code := catalog.CatalogMain([]string{"sync", "--root", tcDir, "--out", outManifest}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("CatalogMain failed (code=%d): %s", code, stderr.String())
	}

	wantRegInRoot := filepath.Join(tcDir, "zz_register_gen.go")
	wrongRegInArtifact := filepath.Join(artifactDir, "zz_register_gen.go")
	if _, err := os.Stat(wrongRegInArtifact); err == nil {
		t.Errorf("zz_register_gen.go was misdirected into --out directory %q", wrongRegInArtifact)
	}
	rawReg, err := os.ReadFile(wantRegInRoot)
	if err != nil {
		t.Fatalf("expected zz_register_gen.go in --root (%q), got err: %v", wantRegInRoot, err)
	}
	if !strings.Contains(string(rawReg), "package testcase") {
		t.Errorf("unexpected zz_register_gen.go content:\n%s", string(rawReg))
	}
}
