# `fox/foxeval` — 通用 AI 数据集采集与风控式分层评分底座包

[English](README.md) | 简体中文

`fox/foxeval` 是独立于具体业务线的通用 AI / Agent 批量评测工具包，仅依赖 Go 标准库与 `github.com/tidwall/gjson`，供任意业务用例仓复用：

- **测试表格（CSV / JSONL）加载与安全回写**：
  - `LoadDataset` 与 `FilterRows`：原生解析测试团队手工维护的 CSV 用例表（如 `ID,场景,前置条件,问题内容,预期结果,备注,实际结果`，自动兼容 UTF-8 BOM 与 Excel 尾部空列）或 `.jsonl` 语料，支持按 `IDs`（如冒烟集）与 `Limit` 切片过滤；
  - `WriteUpdatedCSV`：将执行后的 `实际结果` 与 `备注` 输出至独立结果表或原表就地回写（`--write-back`），未执行行保持原样不动，并内置 UTF-8 BOM 与电子表格公式注入防护（`WriteUTF8BOMCSV`、`SanitizeCSVCell`）。
- **支持断点续传的并发采集引擎**：
  - `CollectDataset` 与 `LoadRawRecords`：内置 `fox.ValidateEnvGate` 环境门禁、并发 Worker 池、`raw_results.jsonl` 增量断点续传、跨环境/跨账号串档拦截及错误日志敏感凭据自动擦除。
- **风控式四层加权评分卡引擎（4-Layer Scorecard）**：
  - `ComputeScorecard` 与 `ScoreDataset`：参照风控规则引擎设计——L0 接口与前置数据准入（`blocked`）、L1 一票否决红线（触发即封顶 `<= 39` 分并强制 `fail`）、L2 多指标分项限幅与 Go 端确定性求和（默认 `M1=25, M2=45[底线35], M3=15, M4=15`，不信任大模型口算总分）、L3 阈值分流决策（`pass` / `review` / `fail`）；
  - OpenAI / DeepSeek 兼容 `/chat/completions` 结构化 JSON 裁判客户端（`CallChatCompletionsJSON`、`EvaluateWithLLM`）；
  - 单文件零外部依赖的交互式 HTML 人工复核看板生成器（`WriteDashboardHTML`）。
