# CI 执行、报告导出与归档说明（`cmd/fox`）

Fox Runner 在 CI 中统一通过 `cmd/fox` 执行已注册的 Go DSL 与声明式 YAML/JSON 用例，并按统一时间戳产出完整报告集（`*.html`、`*.fox-report.json`、`*.safe-report.json`、`*.junit.xml` 与 `*.journal.ndjson`）。

> [!NOTE]
> 以下命令都在**你的测试用例仓库**中执行，不是在 fox-runner 仓库中执行。`cmd/fox/main.go` 由 `go run github.com/eastsheen-dev/fox-runner/cmd/foxcatalog sync --init-cli` 在用例仓库中生成。

## 1. CI 校验、构建与执行

```sh
# 1. 静态校验清单与自动注册文件无漂移（不执行业务代码）
go run github.com/eastsheen-dev/fox-runner/cmd/foxcatalog sync --check

# 2. 构建可复现运行器二进制
go build -trimpath -buildvcs=false -o .fox-work/fox ./cmd/fox

# 3. 批量执行（开启脱敏、全局超时与单行 JSON 汇总输出）
./.fox-work/fox run \
  --env sit \
  --tag "shop+positive,!slow" \
  --redact mask \
  --timeout 15m \
  --report-dir reports \
  --summary-json

# 4. Jenkins / CI 按需仅输出固定路径 JUnit XML（或组合 --report-format junit,html）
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

在平台托管模式（传入 `--tenant-id`）下，`fox` 自动强制 `automaticRetries=0`、工作区文件边界防越界以及 `fox.safe-report/v1` 报告自动 `mask` 脱敏兜底：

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

## 2. 报告产物与中断恢复

每次运行在 `--report-dir`（默认 `reports/<YYYY-MM-DD>/<base>/`，可通过 `--report-format` 按需选择 `all|junit|html|json|safe|none`）下生成同名前缀产物，亦可通过 `--junit-out` / `--html-out` / `--safe-report-out` 输出至固定路径：
- `<base>.html`：单文件离线交互式集合 HTML 报告（支持 `bash` / `pwsh` 双语法安全 cURL 复制）。
- `<base>.fox-report.json`：完整结构化 `RunReport`（含 `complete`、`incompleteReason`、`redactMode` 及用例级 `state` / `errorKind`）。
- `<base>.safe-report.json`：严格符合宿主 JSON Schema 的 `fox.safe-report/v1` 平台报告。
- `<base>.junit.xml`：标准 JUnit XML（含 `errors` / `skipped` 统计、`<properties>` 用例元数据、`<system-out>` 步骤与接口/断言执行流水、120 字精简失败 `message` 与结构化失败排障正文，便于 Jenkins / GitLab CI / GitHub Actions 解析展示）。可通过 `--junit-http-detail`（或环境变量 `FOX_JUNIT_HTTP_DETAIL`）控制 HTTP 报文展示粒度：
  - `failure`（默认）：在 `<failure>` / `<error>` 中为所有失败步骤附带请求头、结构化 Multipart 字段或请求体预览以及响应体 2 KB 预览，同时保持成功步骤的 `<system-out>` 紧凑；
  - `all`：在 `<failure>` / `<error>` 与 `<system-out>` 的每个步骤下均输出请求/响应头与正文预览（适合仅采集 `junit.xml` 的第三方测试平台）；
  - `none`：省略全部请求/响应头与正文预览，仅保留请求行与断言摘要。
  - **注意职责边界**：`--junit-http-detail` 仅控制 HTTP 请求/响应头与正文预览的展示粒度（即使设为 `none`，报告仍会保留请求 URL、断言 `Expected`/`Actual`/`Message`、提取变量、导出变量及错误诊断）；敏感信息脱敏由 `--redact`（或 `FOX_REDACT`）独立控制，在 Jenkins 等共享 CI 环境中请务必配合 `--redact mask` 或 `--redact strict` 使用。
- `<base>.journal.ndjson`：逐用例 `fsync` 增量检查点日志。即使 CI 容器中途被强杀，也可直接从增量日志恢复渲染 HTML 或 JUnit XML 报告：
  ```sh
  ./.fox-work/fox report render --in reports/<YYYY-MM-DD>/<base>/<base>.journal.ndjson
  ./.fox-work/fox report render --in reports/<YYYY-MM-DD>/<base>/<base>.journal.ndjson --format junit --out reports/junit.xml
  ```

## 3. 退出码约定

| 退出码 | 含义 |
|---|---|
| `0` | 全部选中用例通过（或按环境规则正常跳过），且报告落盘/平台回调成功。 |
| `1` | 业务用例失败（断言、提取、网络传输、单步超时或 panic 捕获），或 `catalog sync --check` 检测到漂移。 |
| `2` | 命令行参数非法、用例配置非法、未知用例 ID 或筛选结果为空。 |
| `3` | 环境安全门禁拦截（例如 `pro`/`prod` 受保护环境未传 `--confirm-env` / `FOX_CONFIRM_ENV`）。 |
| `4` | 报告文件写入失败，或平台 HTTP 回调经 3 次指数退避重试后仍失败。 |
| `124` | 超过 `--timeout` 全局执行时限（已完成用例与部分报告自动刷盘后退出）。 |
| `130` | 收到 `SIGINT` / `SIGTERM` 信号中断（15 秒优雅刷盘已完成用例报告）。 |

## 4. 脱敏与私密归档建议

- 在共享 CI 流水线中建议显式开启 `--redact mask`（或 `--redact strict`），确保凭据、验证码、Token、Cookie、签名与手机号在落盘前完成脱敏。
- 将 `reports/**/*.{html,fox-report.json,safe-report.json,junit.xml}` 作为**私密 CI 产物**设置保留期归档，禁止将 `reports/` 或 `.fox-work/` 提交进 Git 仓库。
