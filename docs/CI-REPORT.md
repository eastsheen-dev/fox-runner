# CI Execution, Report Export & Archiving (`cmd/fox`)

Fox Runner executes registered Go DSL and declarative YAML/JSON cases through `cmd/fox` and emits unified timestamped artifacts (`*.html`, `*.fox-report.json`, `*.safe-report.json`, `*.junit.xml`, and `*.journal.ndjson`).

> [!NOTE]
> All commands below run in **your testcase repository**, not in the fox-runner repository. `cmd/fox/main.go` is generated there by `go run github.com/eastsheen-dev/fox-runner/cmd/foxcatalog sync --init-cli`.

## 1. CI Verification & Build

```sh
# 1. Verify catalog & registration files have zero drift (no testcase code executed)
go run github.com/eastsheen-dev/fox-runner/cmd/foxcatalog sync --check

# 2. Build reproducible runner binary
go build -trimpath -buildvcs=false -o .fox-work/fox ./cmd/fox

# 3. Execute batch run with masked redaction, global timeout, and machine-readable summary line
./.fox-work/fox run \
  --env sit \
  --tag "shop+positive,!slow" \
  --redact mask \
  --timeout 15m \
  --report-dir reports \
  --summary-json

# 4. Jenkins / CI deterministic JUnit-only output (or select subset via --report-format junit,html)
./.fox-work/fox run \
  --env sit \
  --tag "shop+smoke" \
  --redact mask \
  --report-dir "" \
  --junit-out reports/junit.xml \
  --junit-suite "shop-sit-smoke" \
  --junit-classname "testcase.shop.smoke" \
  --summary-json
```

When running in platform-managed mode (`--tenant-id` supplied), `fox` automatically enforces `automaticRetries=0`, workspace file-boundary containment, and `mask` redaction fallback on `fox.safe-report/v1` outputs:

```sh
./.fox-work/fox run \
  --env sit \
  --run-id "$RUN_ID" \
  --tenant-id "$TENANT_ID" \
  --project-id "$PROJECT_ID" \
  --module-id "$MODULE_ID" \
  --safe-report-out reports/platform-safe-report.json \
  --callback-url "$CALLBACK_URL" \
  --callback-token-file /run/secrets/callback_token \
  --summary-json
```

## 2. Generated Artifacts & Interrupted Run Recovery

Each run writes a correlated artifact set under `--report-dir` (default `reports/<YYYY-MM-DD>/<base>/`, selectable via `--report-format all|junit|html|json|safe|none`), and supports deterministic fixed paths via `--junit-out`, `--html-out`, and `--safe-report-out`:
- `<base>.html`: Standalone interactive collection report (supports `bash` / `pwsh` cURL copy).
- `<base>.fox-report.json`: Complete structured `RunReport` JSON (`complete`, `incompleteReason`, `redactMode`, per-case `state` / `errorKind`).
- `<base>.safe-report.json`: Schema-conformant `fox.safe-report/v1` JSON for platform ingestion.
- `<base>.junit.xml`: Standard JUnit XML (`errors` / `skipped` counts, `<properties>` case metadata, `<system-out>` step/HTTP/assertion timeline, concise ≤120-char failure `message`, and structured failure diagnostic body). Control embedded HTTP payload detail with `--junit-http-detail` (or `FOX_JUNIT_HTTP_DETAIL`):
  - `failure` (default): embeds request headers, structured multipart fields or request body preview, and response body preview (2 KB cap) inside `<failure>` / `<error>` for all failed steps while keeping passed steps compact;
  - `all`: embeds request/response headers and body previews for every step in `<system-out>` as well as `<failure>` / `<error>`;
  - `none`: omits all request/response header and body previews, keeping only method/URL/status summary lines.
  - **Scope vs. Redaction**: `--junit-http-detail` only controls HTTP header and body preview verbosity (`none` still retains request URLs, assertion `Expected`/`Actual`/`Message`, extracted/exported variables, and error diagnostics). Sensitive-data masking is controlled separately by `--redact` (or `FOX_REDACT`); always pair shared CI / Jenkins pipelines with `--redact mask` or `--redact strict`.
- `<base>.journal.ndjson`: Incremental per-case checkpoint journal (`fsync` per case). Even if a CI runner is killed mid-batch, any partial journal can be rendered directly into HTML or JUnit XML:
  ```sh
  ./.fox-work/fox report render --in reports/<YYYY-MM-DD>/<base>/<base>.journal.ndjson
  ./.fox-work/fox report render --in reports/<YYYY-MM-DD>/<base>/<base>.journal.ndjson --format junit --out reports/junit.xml
  ```

## 3. Exit Codes

| Code | Meaning |
|---|---|
| `0` | All selected cases passed (or were cleanly skipped by env filter) and reports/callbacks succeeded. |
| `1` | Business case failure (assertion, extraction, HTTP transport, per-step timeout, or recovered panic), or `catalog sync --check` drift. |
| `2` | Invalid CLI flags, case configuration error, unknown case ID, or empty case selection. |
| `3` | Environment safety gate blocked execution (e.g. protected env `pro`/`prod` without `--confirm-env` / `FOX_CONFIRM_ENV`). |
| `4` | Report file write failure or platform HTTP callback delivery failure after 3 retries. |
| `124` | Global `--timeout` exceeded (completed cases and partial reports flushed before exit). |
| `130` | Interrupted by `SIGINT` / `SIGTERM` (15s graceful flush of completed cases and reports). |

## 4. Redaction & Archiving Guidelines

- Use `--redact mask` (or `--redact strict`) in shared CI pipelines so tokens, passwords, verification codes, cookies, signatures, and mobile numbers are masked before hitting disk.
- Archive `reports/**/*.{html,fox-report.json,safe-report.json,junit.xml}` as **private** CI artifacts with retention limits; never commit `reports/` or `.fox-work/` to Git.
