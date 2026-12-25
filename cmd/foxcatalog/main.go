// Command foxcatalog statically scans a testcase directory (without importing or
// executing it) and generates or verifies fox.entrypoints.json,
// zz_register_gen.go and, with --init-cli, a cmd/fox/main.go scaffold.
//
//	go run github.com/eastsheen-dev/fox-runner/cmd/foxcatalog sync --init-cli
package main

import (
	"io"
	"os"

	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

func run(args []string, stdout, stderr io.Writer) int {
	return catalog.CatalogMain(args, stdout, stderr)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
