# har2ir

[简体中文](README.zh-CN.md) · [foxgen CLI](../../cmd/foxgen/README.md)

`github.com/eastsheen-dev/fox-runner/fox/har2ir` converts a HAR stream into an offline, sanitized `fox.ir/v1` flow description. Given an open file `src` and an `io.Writer` named `dst`, the following code emits JSON.

```go
ir, err := har2ir.Convert(src, har2ir.Options{IncludeHost: "api.example.test", SplitGap: 2*time.Minute})
if err != nil { return err }
data, err := ir.Encode(true)
if err != nil { return err }
_, err = dst.Write(data)
return err
```

`ir.Encode(false)` returns YAML. `ir.Draft()` creates a reviewable fox case. `har2ir.SliceCSV(src, har2ir.CSVOptions{Keyword: "login", Priority: "P0,P1", Limit: 20, Format: "json"})` returns selected functional cases. All conversions are local.

## Reading a flow

- `total_requests` counts input entries. Drop preflights, static GETs and excluded hosts. Use standard start times, then Yakit IDs or update times. Entries without ordering metadata keep their slots. Convert nanoseconds to `duration_ms`. Adjacent identical requests share one step and `repeated` includes the first submission.
- Each flow has zero-based steps, independent lineage, normalized paths and a response summary. Values from earlier responses and cookies are matched before masking, including Bearer and Base64 forms. `field_hints` distinguish `upstream_response`, `env_data`, `client_dynamic`, `signature_or_opaque`, `constant` and `unknown`. A cookie managed by the jar requires no extract. A write echo can carry `uniqueness_risk`.
- `common_headers` contains fixed shared headers. `coverage_summary` counts unique method/path pairs across flows. The manifest, generated SubCase registrations and static Go/YAML/JSON routes supply coverage. Only the primary route selects a SubCase. Other covered paths list their case IDs. Computed runtime routes may require manual confirmation.
- `Convert` always returns expanded steps. For flows over 64 steps, `Encode` factors hints into `hint_defs` and zero-based `hint_ids`. Unlisted fields are constants. A `step_ref` copies a prior expanded step in the same flow. Apply `set` replacements by JSON Pointer, then use the current list position and `duration_ms`. A null override clears an optional attribute. This preserves distinct submissions without repeating entire descriptions.

## Boundaries

The streaming reader caps ordinary encoded strings at 256 KiB. Oversized request bodies and text responses stop conversion before any output is written. Large opaque binary responses can still be omitted. Multipart file data is streamed and only file metadata is retained. Malformed or truncated forms, more than 1,024 parts, text fields over 256 KiB, or more than 8 MiB of form text abort conversion. These checks also apply when a form is labelled as plain text. File size counts decoded octets. When an exporter already substituted invalid bytes with U+FFFD the original size can only be estimated. Textual Base64 JSON is decoded within the same cap. Response bodies never appear in the output.

Masking is on by default. `strict` removes sensitive values and `off` requires `AllowUnredacted` for unknown business data. Drafts use an inert base URL and placeholder upload paths. Bind environment inputs, review suggested origins and add assertions. Load referenced SubCases through the business project's registration code. No code is executed by the converter.
