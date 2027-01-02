# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until `v1.0.0`, minor releases may contain breaking changes.

## [Unreleased]

### Added

- Case-level concurrent suite runs: `Runner.WithConcurrency`, `fox run
  --concurrency`, `FOX_CONCURRENCY`, and a per-environment `concurrency` object
  in `envs.json`. Default stays serial. Steps within a case remain sequential;
  report and journal order match serial runs.
- `serial` case tag (`fox.SerialTag`) that runs a case exclusively during a
  concurrent run.
- Optional `concurrency` field in the fox-report JSON (`RunReport.Concurrency`).
- Response schema drift validation (`fox.response-schema/v1`): `AssertSchemaDrift`,
  `AssertSchemaDriftStrict`, `AssertSchemaDriftInline`, YAML `schema_drift` /
  `schema_match`, `Runner.WithUpdateSchemas` / `fox run --update-schemas` /
  `FOX_UPDATE_SCHEMAS` (atomic baseline writes require Go 1.25+; read-only
  validation supports Go 1.24+), and `foxgen har2ir --emit-schemas`.

## [0.1.0] - 2026-12-25

### Added

- `fox` engine: Go DSL and declarative YAML/JSON cases with multi-source
  variables, `CallRefCase`, `DynamicSteps`, `WithParameters`, `CSVDataSet`,
  `RangeDataSet`, `Loop`, `When`, `SinkTo`, and the optional LLM-as-a-judge.
- Reports: JSON, offline single-file HTML, JUnit XML, `fox.safe-report/v1`, and a
  crash-recoverable `journal.ndjson`, selected with `--report-format`,
  `--junit-out`, `--html-out` and `fox report render`.
- Graded redaction (`off`, `mask`, `strict`, `+pii`).
- `fox/catalog` and `cmd/foxcatalog`: AST static scanner that generates
  `fox.entrypoints.json`, `zz_register_gen.go` and the `cmd/fox` scaffold.
- `fox/foxcli`: embeddable CLI (`list`, `run`, `catalog`, `report`).
- `fox/har2ir` and `cmd/foxgen`: sanitized HAR to YAML/CSV draft converter.
- `fox/foxeval`: dataset-driven LLM evaluation toolkit.

### Security

- Cross-origin redirects forward only an allowlist of headers, so custom
  credential headers can no longer reach third-party hosts.
- Invalid `FOX_REDACT` / `FOX_REPORT_FORMAT` values fail closed (`ErrConfig`, strict redaction).
- In platform mode, workspace file reads (assets, parameters, JSON templates,
  uploads, rubrics, `${file_base64(...)}`, `.env` files, declarative case
  discovery) and `FileSink` writes go through `os.Root`, which closes the
  check-then-open symlink race. A missing workspace root fails closed.
- 301/302/303 redirects that downgrade a request to a body-less GET/HEAD drop
  `Content-Type`, `Content-Encoding`, `Content-Language` and `Content-Location`.

[Unreleased]: https://github.com/eastsheen-dev/fox-runner/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/eastsheen-dev/fox-runner/releases/tag/v0.1.0
