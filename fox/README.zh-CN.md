# `fox` — 对标 HttpRunner v5 的独立 Go 接口自动化引擎

`fox` 是位于 `github.com/eastsheen-dev/fox-runner/fox` 的独立接口自动化引擎，写法直接对标 HttpRunner v5 Go DSL（`hrp` → `fox`），仅依赖 Go 标准库、`github.com/tidwall/gjson` 与 `gopkg.in/yaml.v3`。

## 清理步骤与请求诊断

步骤失败后默认停止后续普通步骤。可以在步骤、请求、子用例引用、动态步骤或断言构建器上调用 `.AlwaysRun()` 标记清理步骤。清理按声明顺序执行，仍受 `When` 条件约束。环境门禁、上下文取消或到期会停止执行。首次业务失败保留为主错误。如果此前均成功，清理失败会使整个用例失败。`ContinueOnError` 仍允许后续普通步骤继续执行。

```go
fox.NewStep("remove").When(fox.VarNotEmpty("createdId")).DELETE("/items/$createdId").AlwaysRun()
```

```yaml
- name: remove
  always_run: true
  when: {not_empty: createdId}
  request: {method: DELETE, url: "/items/$createdId"}
```

未参与模板求值的 Go 容器或原始请求字段中残留占位符时，控制台、`StepReport.Warnings` 和 HTML 会显示非阻断的 `[unresolved-var]` 警告。模板中的字面美元符号用 `$$` 转义。守卫检查原始字面量，不重复扫描提取值。正常模板求值遇到缺失变量仍会报错，原始请求体字节保持不变。

可使用 [foxgen](../cmd/foxgen/README.zh-CN.md) 生成脱敏 HAR 流程、YAML 草案和 CSV 切片，或直接导入 [har2ir](har2ir/README.zh-CN.md)。

## 并发跑批

批量运行（`RunSuite`、`RunPlatform`、`fox run`）默认串行。开启并发后，多个用例（场景）同时执行；同一用例内的步骤仍严格串行，变量传递不受影响。报告顺序、journal 顺序和返回的首个错误都与串行运行一致；每个用例的控制台日志在其结束时整段输出，不会交错。

并发数按以下优先级取值，范围 1–64，非法值按配置错误（`ErrConfig`）失败：

1. `runner.WithConcurrency(4)` 或 `fox run --concurrency 4`
2. 环境变量 `FOX_CONCURRENCY=4`（未设置或纯空白字符串视为未配置）
3. `envs.json` 中的 `concurrency`：先取当前环境的值，再取 `default`；由离用例目录最近、且定义了该字段的文件决定。跨多个业务模块目录统一跑批时，默认取各目录有效并发度的最小值（未配置 `concurrency` 的目录按 `1` 参与计算，可通过 CLI/API/环境变量显式覆盖）
4. 默认 `1`

```json
{"protectedEnvs": ["pro"], "concurrency": {"default": 4, "pro": 1}}
```

共用测试账号或设备的写操作用例，打上 `serial` 标签（忽略大小写）即可独占执行：调度器先等正在运行的用例全部结束，再单独运行它，之后恢复并发。`stop-on-fail` 下，一旦有用例失败就不再启动新用例，已启动的会跑完并写入报告。fox-report JSON 中的 `concurrency` 字段记录实际并发数；`fox.safe-report/v1` 契约保持不变。

## 响应 Schema 漂移校验

`schema_drift`（别名 `schema_match`）针对完整响应 `$` 或任意 JSONPath 子树（如 `$.data`）对比零业务值的结构基线文件（`fox.response-schema/v1`，只含字段路径、JSON 类型与可选标记，可安全入库 Git）。缺失必填字段、类型改变或容器结构变化直接判断言失败；新增字段默认记录非阻断的 `[schema-drift]` 告警（自动按数组通配路径去重并汇入控制台、JSON、HTML 与 JUnit 报告），严格模式（`strict: true` / `AssertSchemaDriftStrict`）下新增字段同样判失败。

```go
fox.NewStep("detail").GET("/devices/$id").
    Validate().
    AssertEqual("$.code", 0).
    AssertSchemaDrift("$", "schemas/device_detail.schema.json", "响应结构防退化")
```

```yaml
validate:
  - schema_drift: ["$", "schemas/device_detail.schema.json", "响应结构防退化"]
  - schema_drift: {check: "$.data", file: "schemas/device_data.schema.json", strict: true}
```

首次运行或接口有意变更时，使用 `fox run --update-schemas`（或 `WithUpdateSchemas(true)`、`FOX_UPDATE_SCHEMAS=1`；原子写基线需 Go 1.25+ `os.Root.Rename`，Go 1.24 支持只读漂移校验）自动录制或跨参数化行/并发用例合并基线，再通过 `git diff` 审查变更；仅当该步骤提取、落盘器与其他断言全部通过时才在工作区 `os.Root` 边界内原子替换基线文件，多租户平台模式禁止写基线。基线路径仅允许静态路径与 `{env}` 占位符（禁止 `$var`），运行时强制执行资源边界（最大深度 64、最大节点数 16,384、单对象最多 256 个静态字段、文件上限 2 MiB）。对于以邮箱、手机号、实体 ID、高基数字典（>256 键）或凭据作为动态对象键名的字典响应，自动收敛为通配字典值结构（`"values"`），保证基线与漂移告警零敏感原文（同时包含 `"fields"` 与 `"values"` 的混合对象仍会检测新增静态字段；仅包含 `"values"` 的纯通配字典允许任意键名并只校验字典值结构）。也可在导入抓包时通过 `foxgen har2ir --emit-draft draft.yaml --emit-schemas schemas/`（需 Go 1.25+）直接离线生成基线并注入断言。

## 核心能力

- **任意 HTTP/HTTPS 目标地址与连接池复用**：`SetBaseURL` 与 Step 路径支持任意合法 `http://` / `https://` 地址，不做域名白名单限制；内置每次运行级连接池（支持 `WithFreshConnection()`、`WithProxy`/`FOX_PROXY`、`FollowRedirects` 重定向链记录，以及写后非幂等请求禁止自动重放的安全重试门禁，显式 `.Idempotent()` 除外）。
- **多来源变量与凭据**：
  - 环境变量：`${ENV(API_BASE_URL)}`（基于 `WorkDir` 自动加载可选 `.env` / `.env.<env>`）
  - 项目 JSON 文件 + JSONPath：`WithDataFile("config/{env}/data.json")` + 字符串直写 `"$.accounts.positive.tel"`（或 `${JSON($.accounts.positive.tel)}`，支持 `$['a.b'].c` 引号键名）
  - 会话变量：`$authToken` / `${authToken}`（整值引用保留原始数字/布尔/对象 JSON 类型，`$$` 转义字面量 `$`）
  - 内置与自定义动态函数（`RegisterFunc` / `RegisterFuncV2` 上下文感知）：`${timestamp_ms()}`、`${rand_int(1, 1000)}`、`${md5($token, $ts)}`、`${hmac_sha256($secret, $body)}`、`${base64_encode(...)}`、`${file_base64(...)}`、`${url_encode(...)}`、`${path_encode(...)}` 等
  - 优先级：`Step 局部 > Session（Extract/Export/参数化行）> 平台注入（可用 ${PLATFORM(VAR)} 强制读取）> Config > JSON 文件 > ENV`
- **多形态请求体、多值查询参数与会话 Cookie**：
  - JSON 模板与数组下标覆写：`WithJSON`、`WithJSONFile`、`WithJSONField("data.detail_list[0].id", "$id")`
  - 表单与文件/图片上传：`WithForm`、`WithUpload`、`WithUploadFile`（多图）、`WithUploadBytes`（内存构造异常边界文件）、`WithBodyFile`，确定性字段顺序并在 HTML 报告中生成 Bash/POSIX 安全转义 cURL
  - 多值 Query 参数切片（`[]string` / `[]any`）与会话级自动 `CookieJar`（默认开启，子用例共享，批跑隔离）
- **原生 HTTP `for` 循环轮询、`If` 条件分支与可选提取**：
  - `RequestStep.Loop` / YAML `loop:`：将两段式异步接口（`submit` 提交任务 → 循环 `get` 拿结果）作为正常 HTTP `for` 循环建模（区别于网络异常重试），支持 `BreakWhen` 拿到结果即刻跳出循环（`fox.JSONEquals`、`fox.JSONIn`、`fox.JSONNotEmpty`、`fox.StatusCodeEquals`）、`FailWhen` 命中业务失败态提前终止、`MaxAttempts` + `TotalTimeout` + 单请求 `WithTimeout`，以及基于 `IntervalPath` 与 `InitialDelayVar` 的服务端动态等待间隔。
  - `Step.When(...)` / YAML `when:`：对标 JMeter `If Controller` 的步骤条件执行（`fox.VarEquals`、`VarNotEquals`、`VarIn`、`VarNotEmpty`、`VarEmpty`、`And`、`Or`、`Not`、`WhenFunc`），不命中时标记为 `skipped`（发送 `0` 次 HTTP 请求）并记录脱敏后的 `SkipReason`，或配合 `.OmitWhenSkipped()` / YAML `omit_when_skipped: true` 在报告中静默隐藏未命中分支（零 `[SKIP]` 噪音）。
  - 可选提取与派生变量：`Extract().WithOptionalJSONPath(path, varName, defaultVal...)`、`Extract().Optional(defaultVal...)`、`Extract().WithVar(varName, expr)`、`HookContext.SetSessionVar(name, val)` 以及 YAML `extract:` 中的 `"varName?"` / `"var:<template>"`。
- **一等公民 AI HTTP 评测步骤（`UseAI` + `WithAIJSON` + `AssertAIScore`）**：
  - 将 LLM-as-a-Judge 语义与风控评分统一建模为标准 HTTP `RequestStep`，环境侧在 `config/{env}/config.json` 的 `ai_providers`（`enabled: false` 默认关闭、`base_url`、`path`、`model`、`api_key: "${ENV(DEEPSEEK_API_KEY)}"`）或 `Config.WithAIProvider` / `Config.WithAIEnabled` 集中托管地址与密钥，业务脚本零 `api_key` 硬编码。
  - `UseAI("deepseek").POST("$.ai_providers.deepseek.path").WithAIJSON(fox.AIJudge{Premise, Criteria, Question, Actual, Expected})`（YAML `use_ai: deepseek` + `request.ai_json:`）：支持加载外部 `.md`/`.txt` 评分细则文件或内联标准，在 `Expected` 为空时自动切换无参考答案语义评估，严格隔离业务 `Headers`/`CookieJar` 不外发第三方模型域名，报告与 cURL 始终脱敏 `Authorization: Bearer sk-****`，并在 HTML 报告 `AvgDurationMs` KPI 中自动剥离 AI 推理耗时。
  - Go 侧确定性四层风控计分（`Extract().WithAIScore`、`WithAIDecision`、`WithAIReason` + `Validate().AssertAIScore(minScore)` / YAML `ai_score`）：自动裁剪累加 `M1..M4` 分项分、强制红线一票否决封顶（`<= 39`），未开启 AI 评分时静默省略（`0` 请求、`0` `[SKIP]` 行，提取变量自动绑定空串 `""`）。
- **JMeter 风格数据驱动源（`CSVDataSet` / `RangeDataSet`）与并发安全文件落盘器（`FileSink` / `SinkTo`）**：
  - `fox.CSVDataSet(path)` / YAML `parameters: { csv: ... }`：按列位置绑定 `VariableNames(...)`（同时兼容无表头压测账号文件与中文表头测试表 `IgnoreFirstLine(true)`）、`SkipEmpty(...)`、`RowID(...)`、动态 `FilterIDs("$ids")`、动态 `Limit("$limit")`，默认字面量绑定单元格（CSV 文本内含 `$USD50` 或 `$token` 不会触发模板解析报错）。
  - `fox.RangeDataSet(varName, start, end)` / YAML `parameters: { range: ... }`：连续号段/账号生成器（`Step`、`WithVar`），适配压测批量造号场景。
  - `Step.SinkTo(...)` / YAML `sink:`：并发安全的 `NewCSVFileSink`（`.Columns`、`.Fields`、`.NoHeader`、`.Append`、`.WithBOM`、`.ForExcel`、`.When(SinkOnPass|SinkAlways)`）、`NewJSONLFileSink` 与 `NewLineFileSink`，内置 `$_step_status`、`$_step_error`、`$_step_duration_ms`、`$_step_name` 只读元变量，强制 `0600` 权限、工作区路径边界校验并在 `--platform-mode` 下自动拦截任意宿主写文件。
- **子用例契约、布尔标签过滤与参数化矩阵**：
  - `CallRefCase(subCase).Export(...)`，支持可选的 `RequireVars`、`OptionalVars` 默认值保护与 `Isolated()` 作用域隔离
  - 原生支持 `Config.WithParameters(...)`（用例级按行重跑）与 `Step.WithParameters(...)` + `.ContinueOnError()`（步骤级单步循环并按行快照隔离会话导出变量，前置登录仅执行 1 次），兼容 HttpRunner v5 紧凑表（`"col1-col2": [][]any{...}`）、`[]map[string]any`、`RunWithParameters`、`CSVDataSet`、`RangeDataSet`、CSV/JSON 参数文件及笛卡尔积 `ParametersProduct` / YAML `parameters.product`
  - `Suite.Filter` 布尔标签表达式（`shop+positive`、`!slow`、`smoke,regression`）及 `fox.RunSuiteT(t, opts)` 标准子测试桥接
- **方式 B 防误触与受保护环境二次确认**：
  - 直接运行 `go test ./...` 未设 `FOX_ENV` 时自动 `t.Skip`（0 真实请求）；`pro`/`prod` 等受保护环境强制要求 `--confirm-env` 或 `FOX_CONFIRM_ENV` 确认。
- **按需分级脱敏、增量日志与 `safe-report/v1` 平台报告兼容**：
  - 支持 `--redact off|mask|strict`（本地默认 `off` 零损耗，平台模式自动启用 `mask` 兜底）
  - 批跑增量落盘 `<base>.journal.ndjson` 防崩溃丢报告，内置严格对齐 JSON Schema 的 `fox.safe-report/v1` 导出器。
