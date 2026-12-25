package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

func TestFoxCatalogEntrypoint(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.invalid/cmdtest\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tcDir := filepath.Join(ws, "testcase")
	if err := os.MkdirAll(tcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := `package testcase

import "github.com/eastsheen-dev/fox-runner/fox"

func NewHealthCase() *fox.TestCase {
	return &fox.TestCase{
		Config: fox.NewConfig("health").WithID("cmd_health"),
		TestSteps: []fox.IStep{fox.NewStep("h").GET("/health")},
	}
}
`
	if err := os.WriteFile(filepath.Join(tcDir, "health.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"sync", "--root", tcDir, "--stdout"}, &out, &errBuf); code != 0 {
		t.Fatalf("run sync --stdout failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"cmd_health"`) {
		t.Fatalf("unexpected manifest output: %s", out.String())
	}
	if code := catalog.CatalogMain(nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected usage exit code 2, got %d", code)
	}
}
