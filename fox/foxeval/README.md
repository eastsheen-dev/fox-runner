# `fox/foxeval` — Generic AI Dataset & Risk-Control Scorecard Evaluation Toolkit

English | [简体中文](README.zh-CN.md)

`fox/foxeval` provides business-agnostic building blocks for batch AI / Agent API evaluations across any `fox-runner` consumer repository (restricted strictly to the Go standard library and `github.com/tidwall/gjson`):

- **QA Spreadsheet & JSONL Dataset Loader / Updater**:
  - `LoadDataset` & `FilterRows`: reads manual QA CSV tables (`ID,场景,前置条件,问题内容,预期结果,备注,实际结果`, handling UTF-8 BOM and trailing blank Excel columns) or `.jsonl` datasets, with `--ids` and `--limit` filtering;
  - `WriteUpdatedCSV`: writes `实际结果` and `备注` (plus optional diagnostic columns) either to a separate result CSV or in-place (`--write-back`) while leaving unexecuted rows untouched and neutralizing spreadsheet formula injection (`WriteUTF8BOMCSV`, `SanitizeCSVCell`).
- **Resumable Concurrent Batch Collector**:
  - `CollectDataset` & `LoadRawRecords`: concurrent worker pool with `fox.ValidateEnvGate` protection, incremental `raw_results.jsonl` checkpointing, environment/session mismatch guards, and sensitive credential scrubbing.
- **4-Layer Risk-Control Weighted Scorecard Engine**:
  - `ComputeScorecard` & `ScoreDataset`: deterministic Go scorecard evaluation combining Layer 0 admission/precondition checks (`blocked`), Layer 1 Hard Veto redlines (`VetoScoreCeiling <= 39` -> `fail`), Layer 2 clamped multi-metric summation (`M1..Mn`, never trusting LLM arithmetic), and Layer 3 threshold triage (`pass` / `review` / `fail` + `MinPass` sub-metric floors);
  - OpenAI / DeepSeek compatible `/chat/completions` JSON judge client (`CallChatCompletionsJSON`, `EvaluateWithLLM`);
  - Standalone zero-dependency interactive HTML human-review dashboard (`WriteDashboardHTML`).
