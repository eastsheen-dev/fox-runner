// Command foxgen produces offline, sanitized test-design artifacts.
package main

import (
	"os"

	"github.com/eastsheen-dev/fox-runner/fox/har2ir"
)

func main() { os.Exit(har2ir.Main(os.Args[1:], os.Stdout, os.Stderr)) }
