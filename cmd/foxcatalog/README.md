# `cmd/foxcatalog` — Standalone Catalog & Auto-Register Generator

`cmd/foxcatalog` is the zero-`testcase`-import CLI entrypoint for statically scanning `testcase/` and generating or verifying `testcase/fox.entrypoints.json` and `testcase/zz_register_gen.go`.

Because `cmd/foxcatalog` depends only on `fox/catalog` (and never imports `_ "example.com/shop-testcases/testcase"`), it can always regenerate `zz_register_gen.go` even after renaming, moving, or deleting business packages under `testcase/`.

## Usage

```bash
# Sync manifest and auto-registration Go file
go run ./cmd/foxcatalog sync

# CI drift check
go run ./cmd/foxcatalog sync --check

# Print canonical entrypoints JSON to stdout without writing files
go run ./cmd/foxcatalog sync --stdout
```

> Note: `go run ./cmd/fox catalog sync` remains available as a compatible alias for `catalog.CatalogMain`.
