# foxgen

[简体中文](README.zh-CN.md) · [Go API and IR format](../../fox/har2ir/README.md)

Run from the module root. Both commands work offline. They read local files and never replay captured requests.

## HAR to IR

```sh
go run ./cmd/foxgen har2ir --in capture.har --include-host api.example.test \
  --exclude-host cdn.example.test --split-gap 2m \
  --entrypoints testcase/fox.entrypoints.json --redact strict \
  --out flow.ir.json --emit-draft draft.yaml
```

| Flag | Meaning |
|---|---|
| `--in` | HAR 1.2 or Yakit file. A single positional input also works. |
| `--out` | Use `.json` for JSON. Other extensions, stdout and `-` use YAML. Defaults to stdout. |
| `--include-host`, `--exclude-host` | Comma-separated exact hosts, case-insensitive. Exclusions win. |
| `--split-gap` | Start a new flow after a longer gap. Go duration, default `0` disables splitting. |
| `--entrypoints` | Read a manifest and inspect sibling registrations and case sources. |
| `--testcase-dir` | Scan Go, YAML and JSON cases. Also reads the local manifest if present. |
| `--emit-draft` | Write an optional fox case skeleton in YAML. |
| `--emit-schemas` | Write value-free response schema baselines (`*.schema.json`, requires Go 1.25+) to a directory and wire `schema_drift` assertions into `--emit-draft`. |
| `--redact` | `mask` by default or `strict`. Phone and email protection is on. |
| `--allow-unredacted` | Required with `--redact off` to retain unknown business fields. Credentials and contact data stay protected. |

Review unknowns, file placeholders, data bindings, polling and target hosts before running a draft. Its base URL is `https://example.invalid`. Register referenced SubCases in the loading process first. The tool only scans source and never calls a case factory.

## CSV slice

```sh
go run ./cmd/foxgen csvslice --in cases.csv --keyword login,profile \
  --priority P0,P1 --limit 20 --format md --out slice.md
```

`--in` accepts UTF-8 CSV with or without BOM. Chinese and English headers are recognized. `--keyword` matches any comma-separated substring of the module or title, ignoring case. `--priority` matches any listed priority exactly, ignoring case. Both filters apply together. `--limit` counts matching rows in file order and defaults to `0` for all. `--format` accepts `md` (default) or `json`. Omit `--out` to print to stdout. Review free text before sharing.
