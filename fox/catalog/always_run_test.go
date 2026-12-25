package catalog_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

func TestAlwaysRunSyncCheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.invalid/testcase\n\ngo 1.24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	src := `package testcase
import "github.com/eastsheen-dev/fox-runner/fox"
func NewCleanup() *fox.TestCase {
 return &fox.TestCase{
 Config:fox.NewConfig("Cleanup").WithID("cleanup").AsSubCase(),
 TestSteps:[]fox.IStep{fox.NewStep("reset").AlwaysRun().DELETE("/reset").Validate().AssertEqual("status_code",200).AlwaysRun()},
 }
}`
	if err := os.WriteFile(filepath.Join(dir, "cleanup.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"sync", "--root", dir}
	var log bytes.Buffer
	if catalog.CatalogMain(args, &log, &log) != 0 || catalog.CatalogMain(append(args, "--check"), &log, &log) != 0 {
		t.Fatal(log.String())
	}
	m, err := catalog.ScanEntrypoints(dir, catalog.CatalogOptions{})
	if err != nil || len(m.Interfaces) != 1 || !m.Interfaces[0].SubCase || m.Interfaces[0].URLPath != "/reset" || m.Interfaces[0].Method != "DELETE" {
		t.Fatal("bad cleanup entrypoint")
	}
}
