# Public Online API Examples (`examples/`)

English | [简体中文](README.zh-CN.md)

This directory contains ready-to-run **Go DSL** (`public_api_test.go`) and **YAML** (`httpbin_smoke.yaml`) examples targeting the public echo service `https://httpbin.org`.

By default, `fox.NewRunner(t)` enforces the `FOX_ENV` safety guard:
- Standard offline unit test runs (`go test ./...`) **automatically skip** these live network tests (`0` external HTTP requests).
- Setting `FOX_ENV=demo` executes the live requests and emits HTML and JUnit XML reports.

## Run Live Go DSL or YAML Example

```bash
# Run Go DSL example and emit both interactive HTML and fixed-path JUnit XML reports
FOX_ENV=demo \
FOX_REPORT_DIR="$PWD/reports" \
FOX_JUNIT_OUT="$PWD/reports/junit.xml" \
  go test -count=1 -v ./examples -run '^TestPublicHTTPBinFlow$'

# Run declarative YAML example
FOX_ENV=demo \
FOX_REPORT_DIR="$PWD/reports" \
FOX_JUNIT_OUT="$PWD/reports/junit-yaml.xml" \
  go test -count=1 -v ./examples -run '^TestPublicHTTPBinYAMLFlow$'
```
