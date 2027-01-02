# `fox` — HttpRunner v5-Style Go API Automation Engine

`fox` is a standalone, zero-coupling API automation engine under `github.com/eastsheen-dev/fox-runner/fox`, modeled after HttpRunner v5's Go DSL (`hrp` -> `fox`) and restricted strictly to the Go standard library, `github.com/tidwall/gjson`, and `gopkg.in/yaml.v3`.

## Cleanup and request diagnostics

A failed step normally stops ordinary steps. Mark cleanup with `.AlwaysRun()` on the step, request, reference, dynamic or validation builder. Cleanup runs in declaration order, respects `When`, and stops on an environment gate or context cancellation/expiry. The first business failure stays primary. With no earlier failure, a failing cleanup fails the case. `ContinueOnError` still permits ordinary steps.

```go
fox.NewStep("remove").When(fox.VarNotEmpty("createdId")).DELETE("/items/$createdId").AlwaysRun()
```

```yaml
- name: remove
  always_run: true
  when: {not_empty: createdId}
  request: {method: DELETE, url: "/items/$createdId"}
```

Unexpanded placeholders in opaque Go containers or raw request fields produce a non-blocking `[unresolved-var]` warning on the console, in `StepReport.Warnings` and in HTML. Use `$$` for an intentional dollar in a template. The guard inspects source literals and leaves extracted data alone. Normal template evaluation still reports missing variables as errors. Raw body bytes are sent unchanged.

Use [foxgen](../cmd/foxgen/README.md) to produce sanitized HAR flows, YAML drafts and CSV slices, or import [har2ir](har2ir/README.md).

## Concurrent suite runs

Batch runs (`RunSuite`, `RunPlatform`, `fox run`) are serial by default. With concurrency enabled, several cases (scenarios) run at once while the steps inside each case stay strictly sequential, so variable passing is unchanged. Report order, journal order and the returned first error match a serial run, and each case's console log is printed as one block when the case finishes.

The worker count is resolved in this order. Valid values are 1–64; invalid values fail with `ErrConfig`.

1. `runner.WithConcurrency(4)` or `fox run --concurrency 4`
2. `FOX_CONCURRENCY=4` (empty or whitespace-only `FOX_CONCURRENCY` is treated as unset)
3. `concurrency` in `envs.json`: the current env's value, else `default`. The nearest file that defines the field decides; when a single suite spans multiple module directories, the minimum effective concurrency across those directories is used (an unconfigured module counts as `1` unless overridden by CLI/API/env).
4. Default `1`

```json
{"protectedEnvs": ["pro"], "concurrency": {"default": 4, "pro": 1}}
```

Tag write cases that share test accounts or devices with `serial` (case-insensitive). The scheduler waits for running cases to finish, runs the serial case alone, then resumes concurrent dispatch. Under stop-on-fail no new case starts after a failure; cases already running finish and are reported. The fox-report JSON `concurrency` field records the worker count; the `fox.safe-report/v1` contract is unchanged.

## Response schema drift validation

`schema_drift` (alias `schema_match`) checks the whole JSON response `$` or any JSONPath subtree (such as `$.data`) against a value-free structural baseline (`fox.response-schema/v1`, recording only field names, normalized JSON types and optionality so it can be committed to Git without sensitive values). Missing required fields, type changes and container changes fail the assertion; unexpected new fields emit a non-blocking `[schema-drift]` warning (deduplicated across array indices and surfaced on the console and in JSON, HTML and JUnit reports), or fail the assertion under `strict: true` / `AssertSchemaDriftStrict`.

```go
fox.NewStep("detail").GET("/devices/$id").
    Validate().
    AssertEqual("$.code", 0).
    AssertSchemaDrift("$", "schemas/device_detail.schema.json", "prevent response schema drift")
```

```yaml
validate:
  - schema_drift: ["$", "schemas/device_detail.schema.json", "prevent response schema drift"]
  - schema_drift: {check: "$.data", file: "schemas/device_data.schema.json", strict: true}
```

Record or refresh baselines on first run or intentional API changes with `fox run --update-schemas` (`WithUpdateSchemas(true)`, `FOX_UPDATE_SCHEMAS=1`; requires Go 1.25+ for `os.Root.Rename` atomic replacement, while read-only drift validation works on Go 1.24+), which merges multi-row and concurrent observations within the run and atomically replaces the baseline inside the workspace `os.Root` boundary only after all extractions, sinks and other assertions on the step succeed (rejected in platform mode). Baselines use static or `{env}` paths (no `$var`) and enforce runtime safety bounds (max depth 64, max 16,384 nodes, max 256 static fields per object, max 2 MiB file size). Dynamic dictionary keys containing emails, phone numbers, entity IDs, high-cardinality maps (>256 keys) or credentials are automatically folded into a wildcard `"values"` schema so baselines and drift diagnostics never leak sensitive keys (mixed objects with both `"fields"` and `"values"` still detect unexpected new static fields, whereas pure wildcard dictionaries with only `"values"` allow arbitrary keys and validate value structure only). You can also generate baselines offline from captures via `foxgen har2ir --emit-draft draft.yaml --emit-schemas schemas/` (Go 1.25+).

## Highlights

- **Arbitrary HTTP/HTTPS Targets & Pooled Transport**: `SetBaseURL` and step URLs accept any valid `http://` or `https://` endpoint without host whitelists, backed by per-run pooled HTTP keep-alive transports (`WithFreshConnection()`, `WithProxy`/`FOX_PROXY`, `FollowRedirects`, and safe retry gating that never replays non-idempotent requests after bytes are written unless `.Idempotent()` is declared).
- **Multi-Source Variables**:
  - Environment variables (`${ENV(VAR)}` + optional `.env` / `.env.<env>` resolved from `WorkDir`)
  - Project JSON files + JSONPath (`WithDataFile("config/{env}/data.json")` + direct `"$.accounts.positive.tel"` or `${JSON($.accounts.positive.tel)}`, including bracket-quoted keys `$['a.b'].c`)
  - Session variables (`$authToken`, `${authToken}`, literal `$$` escape) with whole-value JSON type preservation
  - Built-in & custom dynamic functions (`RegisterFunc` / `RegisterFuncV2` with `FuncContext`): `${timestamp_ms()}`, `${rand_int(1, 1000)}`, `${md5($token, $ts)}`, `${hmac_sha256($secret, $body)}`, `${base64_encode(...)}`, `${file_base64(...)}`, `${url_encode(...)}`, `${path_encode(...)}`
  - Precedence: `Step > Session (Extract/Export/ParameterRow) > Platform (or ${PLATFORM(VAR)}) > Config > JSON file > ENV`
- **Rich Request Bodies, Multi-Value Query Params & Session Cookies**:
  - JSON templates with dot/array-index overrides (`WithJSON`, `WithJSONFile`, `WithJSONField("data.detail_list[0].id", "$id")`)
  - Form & Multipart uploads (`WithForm`, `WithUpload`, `WithUploadFile`, `WithUploadBytes`, `WithBodyFile`) with deterministic field ordering and shell-safe Bash/POSIX cURL rendering
  - Multi-value query slices (`WithParams(map[string]any{"tag": []string{"a", "b"}})`) and automatic per-case `CookieJar` (`WithCookieJar`, `WithCookies`, `Extract().WithCookie`, `cookies.<name>` assertions)
- **Native HTTP `for`-Loop Polling, `If` Branching & Optional Extractions**:
  - `RequestStep.Loop` / YAML `loop:`: model two-stage async APIs (`submit` -> poll `get`) as normal HTTP loops rather than error retries, with early exit via `BreakWhen` (`fox.JSONEquals`, `fox.JSONIn`, `fox.JSONNotEmpty`, `fox.StatusCodeEquals`), fast terminal failure via `FailWhen`, bounded `MaxAttempts` + `TotalTimeout` + per-request `WithTimeout`, and server-driven dynamic wait intervals via `IntervalPath` and `InitialDelayVar`.
  - `Step.When(...)` / YAML `when:`: JMeter `If Controller`-style conditional step execution (`fox.VarEquals`, `VarNotEquals`, `VarIn`, `VarNotEmpty`, `VarEmpty`, `And`, `Or`, `Not`, `WhenFunc`); false predicates skip the step cleanly (`0` HTTP requests) with a redacted `SkipReason`, or omit the untaken branch completely from reports via `.OmitWhenSkipped()` / YAML `omit_when_skipped: true`.
  - Optional & derived extractions: `Extract().WithOptionalJSONPath(path, varName, defaultVal...)`, `Extract().Optional(defaultVal...)`, `Extract().WithVar(varName, expr)`, `HookContext.SetSessionVar(name, val)`, and YAML `extract:` `"varName?"` / `"var:<template>"`.
- **First-Class AI HTTP Judge (`UseAI` + `WithAIJSON` + `AssertAIScore`)**:
  - Model LLM-as-a-Judge semantic & risk-control scoring as a standard HTTP `RequestStep` configured via `ai_providers` in `config/{env}/config.json` (`base_url`, `path`, `model`, `api_key: "${ENV(DEEPSEEK_API_KEY)}"`, `enabled: false` by default) or `Config.WithAIProvider` / `Config.WithAIEnabled`, keeping `api_key` strictly out of business Go/YAML scripts.
  - `UseAI("deepseek").POST("$.ai_providers.deepseek.path").WithAIJSON(fox.AIJudge{Premise, Criteria, Question, Actual, Expected})` (YAML `use_ai: deepseek` + `request.ai_json:`): loads `.md`/`.txt` rubric files or inline criteria, dynamically omits empty `Expected` sections, isolates business headers/cookies from third-party LLM hosts, masks `Authorization: Bearer sk-****` in stored reports/cURL even under `--redact off`, and isolates AI latency from business API `AvgDurationMs` KPIs.
  - Deterministic 4-layer Go scorecard (`Extract().WithAIScore`, `WithAIDecision`, `WithAIReason` + `Validate().AssertAIScore(minScore)` / YAML `ai_score`): clamps sub-metrics (`M1..M4`), enforces hard Veto ceilings (`<= 39`), and silently omits disabled AI steps (`0` HTTP requests, `0` `[SKIP]` rows, default `""` bound to extracted AI variables).
- **JMeter-Style Data-Driven Sources (`CSVDataSet` / `RangeDataSet`) & Thread-Safe `FileSink` (`SinkTo`)**:
  - `fox.CSVDataSet(path)` / YAML `parameters: { csv: ... }`: positional `VariableNames(...)` (supports both headerless perf CSVs and Chinese-header QA tables via `IgnoreFirstLine(true)`), `SkipEmpty(...)`, `RowID(...)`, runtime `FilterIDs("$ids")`, runtime `Limit("$limit")`, and literal cell binding by default so `$` inside CSV text never triggers unintended template errors.
  - `fox.RangeDataSet(varName, start, end)` / YAML `parameters: { range: ... }`: sequential account/phone generator (`Step`, `WithVar`) for load-test data seeding.
  - `Step.SinkTo(...)` / YAML `sink:`: thread-safe `NewCSVFileSink` (`.Columns`, `.Fields`, `.NoHeader`, `.Append`, `.WithBOM`, `.ForExcel`, `.When(SinkOnPass|SinkAlways)`), `NewJSONLFileSink`, and `NewLineFileSink` with built-in meta variables (`$_step_status`, `$_step_error`, `$_step_duration_ms`, `$_step_name`), `0600` permissions, workspace boundary enforcement, and automatic gating in `--platform-mode`.
- **Composable Sub-Cases, Contracts & Data-Driven Matrices**:
  - `CallRefCase(subCase).Export(...)` with optional `RequireVars`, `OptionalVars`, and `Isolated()` contracts
  - `Config.WithParameters(...)` (case-level) and `Step.WithParameters(...)` + `.ContinueOnError()` (step-level with per-row session snapshot isolation, preserving prior session variables like `$token` without repeating login), supporting HttpRunner v5 compact tables (`"col1-col2": [][]any{...}`), row slices (`[]map[string]any`), `RunWithParameters`, `CSVDataSet`, `RangeDataSet`, UTF-8 BOM-safe CSV/JSON files, and Cartesian products (`ParametersProduct` / YAML `parameters.product`)
  - `Suite.Filter` boolean tag expressions (`shop+positive`, `!slow`, `smoke,regression`) and `fox.RunSuiteT(t, opts)` Go subtest bridge
- **Safe `go test` Guard & Protected Environment Gate**:
  - `fox.NewRunner(t)` skips automatically when `FOX_ENV` is unset (`0` HTTP requests); protected environments (`pro`/`prod`, customizable via `RegisterEnvPolicy`) require `--confirm-env` or `FOX_CONFIRM_ENV`.
- **Graded Redaction, Crash-Resilient Journaling & `fox.safe-report/v1`**:
  - Optional redaction (`--redact off|mask|strict`, default `off` locally, automatic `mask` fallback in `platform_approved` mode)
  - Incremental `<base>.journal.ndjson` per-case checkpointing and schema-verified `RunReport.MarshalSafeReportV1` output.
