# `fox/catalog` — Static Entrypoint Scanner & Auto-Register Generator

Package `catalog` (`github.com/eastsheen-dev/fox-runner/fox/catalog`) statically scans Go DSL and declarative YAML/JSON test case directories to generate `fox.entrypoints.json` manifests and `zz_register_gen.go` auto-registration files.

Isolating AST analysis in `fox/catalog` keeps the core `fox` runtime package free of `go/ast`, `go/parser`, `go/format`, and `go/token` compiler dependencies when compiling `go test` business test binaries.

## Key APIs

- `ScanEntrypoints(rootDir string, opts CatalogOptions) (*EntrypointsManifest, error)` — statically scan a `testcase/` directory tree without executing business code.
- `CatalogMain(args []string, stdout, stderr io.Writer) int` — CLI driver shared by `cmd/foxcatalog` and `fox catalog sync`.
- `GenerateCLIMainGo(targetModPath, rootRel, foxImportPath string) ([]byte, error)` — scaffold `cmd/fox/main.go` for external business repositories.
- `ResolveModuleAndRel(rootDir, moduleOverride string) (string, string, error)` — resolve the enclosing Go module path and relative root directory.
