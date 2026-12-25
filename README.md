# Fox Runner (`github.com/eastsheen-dev/fox-runner`)

[![CI](https://github.com/eastsheen-dev/fox-runner/actions/workflows/ci.yml/badge.svg)](https://github.com/eastsheen-dev/fox-runner/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/eastsheen-dev/fox-runner.svg)](https://pkg.go.dev/github.com/eastsheen-dev/fox-runner)
[![Go Report Card](https://goreportcard.com/badge/github.com/eastsheen-dev/fox-runner)](https://goreportcard.com/report/github.com/eastsheen-dev/fox-runner)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Standalone, zero-business-coupling Go API automation framework modeled after HttpRunner v5's Go DSL (`hrp` -> `fox`), restricted strictly to the Go standard library, `github.com/tidwall/gjson`, and `gopkg.in/yaml.v3`.

## 30-Second Quick Start

```bash
go get github.com/eastsheen-dev/fox-runner@latest
```

```go
package api_test

import (
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
)

func TestEcho(t *testing.T) {
	tc := &fox.TestCase{
		Config: fox.NewConfig("echo").SetBaseURL("https://httpbin.org"),
		TestSteps: []fox.IStep{
			fox.NewStep("get").GET("/get").
				WithParams(map[string]any{"q": "fox"}).
				Validate().
				AssertEqual("status_code", 200, "HTTP 200").
				AssertEqual("$.args.q", "fox", "query echoed"),
		},
	}
	if err := fox.NewRunner(t).Run(tc); err != nil {
		t.Fatal(err)
	}
}
```

```bash
FOX_ENV=demo FOX_REPORT_DIR=reports go test -v ./...   # writes HTML / JSON / JUnit reports to reports/
```

## Structure

| Directory | Purpose |
| --- | --- |
| `fox/` | Core HttpRunner v5-style API automation engine (`fox`, `fox/catalog`, `fox/tag`, `fox/foxcli`, `fox/foxeval`, `fox/har2ir`) with multi-source variables, `CallRefCase`, `DynamicSteps`, `WithParameters`, JSON/HTML/JUnit/`fox.safe-report/v1` reports, and graded redaction |
| `cmd/foxcatalog/` | Standalone AST static scanner & code generator (`fox.entrypoints.json`, `zz_register_gen.go`, and `--init-cli`) for external testcase repositories |
| `cmd/foxgen/` | Sanitized HAR -> YAML/CSV test draft converter CLI |
| `examples/` | Ready-to-run Go DSL & YAML examples against public online test APIs (`https://httpbin.org`) |
| `docs/` | Framework DSL quickstart, declarative case JSON Schema (`fox-case.schema.json`), tagging guide, and CI report guide |

## Try Public Online API Example

```bash
FOX_ENV=demo FOX_REPORT_DIR="$PWD/reports" FOX_JUNIT_OUT="$PWD/reports/junit.xml" \
  go test -v ./examples -run '^TestPublicHTTPBinFlow$'
```

## Usage in Business Testcase Repositories

```bash
go get github.com/eastsheen-dev/fox-runner@v0.1.0

# Scan testcase/ and generate fox.entrypoints.json, zz_register_gen.go, and cmd/fox/main.go
go run github.com/eastsheen-dev/fox-runner/cmd/foxcatalog sync --init-cli
```

Quick links: [`examples/`](examples/README.md) · [`fox/` Engine Guide](fox/README.md) · [`cmd/foxcatalog` CLI](cmd/foxcatalog/README.md) · [`cmd/foxgen` CLI](cmd/foxgen/README.md) · [Tagging Guide](docs/TAG-GUIDE.md) · [CI Report Guide](docs/CI-REPORT.md) · [Declarative Case Schema](docs/fox-case.schema.json)

## Community

- [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

Licensed under the [Apache License 2.0](LICENSE).
