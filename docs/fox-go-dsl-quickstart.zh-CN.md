# Fox Runner Go DSL 快速上手指南

适合第一次使用 `fox` 编写接口自动化用例的开发者与测试工程师。读完后，你应能独立完成一次请求、检查响应、把响应字段传给下一步，并为同一请求增加参数化测试数据。

## 1. 先读懂一个步骤

```go
fox.NewStep("get_profile-回查用户昵称").
    POST("/api/v1/users/profile").
    WithHeader("X-Auth-Token", "$token").
    WithJSON(map[string]any{"data": map[string]any{}}).
    Validate().
    AssertEqual("status_code", 200, "HTTP 成功").
    AssertEqual("$.code", 0, "业务成功").
    AssertEqual("$.data.profile.nick_name", "$nickName", "回查昵称等于本轮保存值").
    AssertResponseTimeLTE(3*time.Second, "查询耗时不超过 3 秒")
```

按顺序读这段代码：

1. **`NewStep(名称)`** 定义一个步骤，名称显示在报告里。写“接口名 + 要证明的业务行为”，方便失败时定位。
2. **`POST(路径)`** 指定请求方法和地址。相对接口路径与用例的 BaseURL 配合。
3. **`WithHeader(头名, 值)`** 设置本次请求的一个 HTTP 头。引擎执行时将 `$token` 替换为当前变量值。
4. **`WithJSON(对象)`** 设置 JSON 请求体。Go 的 `map[string]any` 表示键为字符串、值可以为数字、字符串、数组或对象。
5. **`Validate()`** 进入响应断言。后面每个 `Assert...` 都给当前步骤增加一条验收条件。
6. **`AssertEqual(检查位置, 期望值, 说明)`** 按“实际值、期望值”的顺序写。HTTP 200、业务码为 0、昵称确实被写入分别验证三件事。
7. **`AssertResponseTimeLTE(阈值, 说明)`** 中 LTE 表示“小于或等于”。它检查本次请求报告中的 `response_time_ms`。示例的 3 秒仅用于教学，正式阈值取自接口要求。要限制请求等待时长，用 `WithTimeout`。

以上链式调用只描述步骤。把它放进 `TestCase.TestSteps`，交给 Runner 后才执行。此片段依赖已准备好的 `token` 和 `nickName`；下一节可直接独立运行。

## 2. 跑通第一个用例（离线，无需账号）

把下面代码保存为临时目录里的 `fox_intro.go`，在本仓库根目录运行。例子通过内存 HTTP 客户端模拟服务端，它会检查请求头，并返回固定 JSON。只需阅读或修改 `TestCase` 即可开始练习。

```go
package main

import (
    "fmt"
    "io"
    "net/http"
    "os"
    "strings"
    "time"

    "github.com/eastsheen-dev/fox-runner/fox"
)

type mockTransport struct{}

func (mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
    status := http.StatusOK
    body := `{"code":0,"data":{"name":"小明"}}`
    if req.Method != "GET" || req.URL.Path != "/profile" || req.Header.Get("X-Team") != "qa" {
        status = http.StatusBadRequest
        body = `{"code":400}`
    }
    return &http.Response{StatusCode: status, Request: req,
        Header: http.Header{"Content-Type": {"application/json"}},
        Body: io.NopCloser(strings.NewReader(body))}, nil
}

func main() {
    tc := &fox.TestCase{
        Config: fox.NewConfig("新人练习-查询资料").SetBaseURL("https://mock.invalid"),
        TestSteps: []fox.IStep{
            fox.NewStep("profile-检查姓名").
                GET("/profile").
                WithHeader("X-Team", "qa").
                Validate().
                AssertEqual("status_code", 200, "HTTP 成功").
                AssertEqual("$.code", 0, "业务成功").
                AssertEqual("$.data.name", "小明", "姓名符合预期").
                AssertResponseTimeLTE(time.Second, "响应不超过 1 秒"),
        },
    }
    runner := fox.NewRunner(nil).AllowWithoutEnv().WithReportDir("").
        WithHTTPClient(&http.Client{Transport: mockTransport{}})
    if err := runner.Run(tc); err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
    }
    fmt.Println("练习通过")
}
```

```sh
FOX_ENV="" GOPROXY=off GOTELEMETRY=off go run /tmp/fox_intro.go
```

预期输出包含“练习通过”。把断言里的“小明”改成“小红”，保留模拟响应原值，重新执行。找到失败步骤、说明“姓名符合预期”和实际值，然后恢复断言。此例用 `AllowWithoutEnv()` 配合内存客户端，仅供本地练习。正式业务使用项目的环境门禁。

## 3. 常用函数速查

### 用例与请求

| 函数与写法 | 用途及易错点 |
|---|---|
| `fox.NewConfig("保存资料并回查")` | 设置用例名称。业务工程可在模块 `common.go` 封装公共 `NewConfig(...)` 统一挂载配置文件与数据文件。 |
| `WithID("SHOP_user_profile")`、`WithTags(...)` | ID 供静态清单与 CLI `--case` 识别；标签供 `--tag` 筛选。新增用例使用唯一 ID，标准标签可复用 `fox/tag` 常量。 |
| `WithVariables(map[string]any{...})` | 声明变量。Config 上对整个用例可见；请求步骤上作用于该步骤。 |
| `GET(path)`、`POST(path)`、`PUT(path)`、`DELETE(path)` | 方法按接口定义选择。项目里的查询也可能使用 POST。 |
| `WithParams(map[string]any{"page": 1})` | 设置 URL 查询参数，如 `?page=1`。请求体中的字段放进 `WithJSON` 或 `WithForm`。 |
| `WithHeader("X-Trace", "$trace")` | 设置单个请求头。批量公共头可设在 Config 的 `WithHeaders(map[string]string{...})`。 |
| `WithHeaders(map[string]any{"X-Team":"qa","X-Old":nil})` | 请求步骤增量覆盖或删头，保留其他继承头。也支持 `WithHeaders("$extraHeaders")` 和显式 `WithoutHeaders("X-Old")`。传空字符串表示设为空值，删除请用 nil 或 WithoutHeaders。 |
| `WithJSON(body)` | 适合短报文；字符串加引号，JSON 数字和布尔值直接用 Go 数字、布尔值。 |
| `WithJSONFile("data/request.json").WithJSONField("data.name", "$name")` | 复杂报文复用模板，只覆盖本例变化的字段。覆盖路径写 `data.name`；响应断言使用 `$.data.name`。模板路径按用例工作目录及项目资源约定解析。 |
| `WithForm(fields)`、`WithUploadFile("file", path)` | 分别用于表单和 multipart 文件上传。`"file"` 要与接口要求的表单字段名一致。 |
| `WithTimeout(5*time.Second)` | 限制请求等待时间。可同时设置更严格的耗时断言，例如请求超时 5 秒、业务要求 2 秒。 |

### 提取、断言与变量

| 函数或表达式 | 怎么用 |
|---|---|
| `Extract().WithJSONPath("$.data.token", "token")` | 从本次响应正文取值，成功提交后后续步骤可用 `$token`。第二个参数写变量名 `token`，不加美元符。 |
| `Extract().WithHeader("X-Request-ID", "requestId")` | 从**响应头读取**值存入变量。请求链上的 `WithHeader("X-Request-ID", "$id")` 是向服务端**发送**请求头。看调用位置即可区分。 |
| `Validate().AssertEqual("$.code", 0, "业务成功")` | 检查实际业务码；数字 `0` 和字符串 `"0"` 有不同含义。期望值也可写变量引用。 |
| `AssertExists("$.data.id")`、`AssertNotEmpty("$.data.id")` | 前者表达字段存在，后者表达内容非空。要精确判断字段缺失、空字符串或空数组，按接口协议分别写条件。 |
| `AssertTypeMatch("$.data.token", "string")` | 检查 JSON 类型；常用 `string`、`number`、`boolean`、`array`、`object`。 |
| `AssertLengthEqual("$.data.token", 32)` | 检查长度；可配合类型断言。检查数值大小使用 `AssertGreaterThan`、`AssertLessOrEqual` 等。 |
| `AssertContains(...)`、`AssertRegexMatch(...)` | 分别适合包含关系、字符串格式。验证固定业务码时优先用精确相等。 |
| `AssertCustom(fn)` | 多字段联合校验、从列表中按业务 ID 匹配记录等可用自定义断言。错误说明写清目标 ID、期待字段和实际差异。 |
| `"$token"`、`"$.accounts.positive.tel"` | 前者引用变量；后者在请求或变量配置中从已加载的数据 JSON 取值。同样以 `$.` 开头的路径，在 `AssertEqual` 的第一个参数或 `Extract().WithJSONPath` 里指向**当前响应正文**。 |

### 复用与参数化

| 写法 | 选择时机 |
|---|---|
| `NewStep("前置登录").CallRefCase(NewUserLoginSubCase()).WithVariables(...).Export("token")` | 调用公共登录子用例。调用方传入登录所需变量，拿回 token；下一步可用 `WithHeader("X-Auth-Token", "$token")`。 |
| `AsSubCase().RequireVars("countryCode","phone","otp").ExportVars("token")` | 在子用例 Config 声明用途、必填输入、公开输出。参数名称必须与调用方一致。 |
| `Config.WithParameters(rows)` | 每一行执行整个用例，各自形成用例报告。适合“用不同账号完整执行一遍流程”。 |
| `step.WithParameters(rows).ContinueOnError()` | 当前步骤逐行执行。适合“一次前置准备后验证多个非法输入”。普通断言失败后继续收集其他行结果；失败行仍记为失败。 |
| `SetupHook(fn)`、`TeardownHook(fn)`、`DynamicSteps(fn)` | 分别用于执行前准备、执行后处理、按运行结果生成步骤。普通 HTTP 请求和固定字段检查优先用现有请求与断言函数。 |

**给负向用例加一行。** 在参数化校验脚本中使用 `WithParameters`。多列名按连字符分隔，例如 `caseName-phone-otp`，每行的值按这个顺序对应。步骤名里的 `$caseName` 会展开为该行名称。先检查列数、顺序和类型，再确认该行预期业务码符合接口契约。

## 4. 从练习转为团队业务用例

1. 在 `testcase/<业务线>/<端>/<模块>/` 组织用例。只增加输入组合时优先补参数行；独立业务目标再创建用例工厂。登录、上传等公共能力复用端级子用例（`AsSubCase()`）。
2. 确定成功判据。查询至少覆盖 HTTP、业务码和一个关键字段。更新类接口先取得旧值，提交可区分的新值，用读取接口回查；新增类优先检查返回 ID 与查回记录对应，并配合 `.AlwaysRun()` 做数据清理。
3. 想直接用公开在线 API 体验真实 HTTP 请求与 HTML / JUnit XML 报告生成，可运行仓库自带的 [`examples/`](../examples/README.zh-CN.md)：

   ```sh
   FOX_ENV=demo FOX_REPORT_DIR="$PWD/reports" go test -count=1 -v ./examples -run '^TestPublicHTTPBinFlow$'
   ```

4. 在业务用例仓新增可独立运行的入口后，运行 `go run ./cmd/foxcatalog sync` 更新清单及注册文件，审阅差异；用 `go run ./cmd/foxcatalog sync --check` 验证同步状态，再用 `go run ./cmd/fox list` 确认名称与 ID。只读审查只用 `--check`。用例工厂可以由 CLI 运行，无需为每个工厂额外写一个只负责启动的 Go 测试。
5. 需要联调时使用团队分配的测试环境、专用账号和选定用例。报告分享或 CI 归档前建议开启 `--redact mask` 脱敏模式。真实凭据放在环境配置或环境变量中，示例、步骤名、Git 提交中均禁止包含明文凭据。

## 5. 第一次失败时看哪里

| 现象 | 首先检查 |
|---|---|
| Go 提示某个方法不存在 | 看当前链返回的类型。先选 `GET/POST`，再配置头和请求体，需要取值时接 `Extract()`，最后接 `Validate().Assert...`。 |
| 用例被跳过或返回环境门禁错误 | 确认执行的是离线 Mock 还是需要 `FOX_ENV` 的真实接口入口；后者需传入允许的目标环境及受保护环境确认参数。 |
| HTTP 200，业务断言失败 | 打开失败步骤，比较业务码的实际值、类型与期望值。再检查请求头、参数是否发在正确位置。 |
| 下一步读不到 token | 看登录步骤是否通过、响应路径是否正确；跨子用例时逐项核对必填输入和导出变量拼写。 |
| 文件模板找不到 | 从该用例的工作目录核对相对路径、端级资源目录及文件名；避免提交个人机器的绝对路径。 |
| 偶发耗时断言失败 | 比较报告的实际毫秒数、接口要求和请求超时。先定位慢请求，再决定是否应调整阈值。 |

**延伸阅读**：可直接查看 [在线公开 API 示例](../examples/README.zh-CN.md)，或查阅源码中的 [请求与步骤](../fox/step.go)、[提取](../fox/extract.go)、[断言](../fox/validate.go) 和 [用例配置](../fox/config.go)。
