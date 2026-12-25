# 用例标签（`WithTags`）使用规范与操作说明

## 1. 标签的作用

在 `fox` 自动化框架中，标签（Tag）用于给每条测试用例打上多维度分类标识，支撑以下核心场景：
1. **分阶段执行（CI 门禁）**：区分日常提测/合入必跑的快速冒烟（`smoke`）与夜间/发版前的全量回归（`regression`）。
2. **按业务范围精准回归**：只修改了某一业务线、终端、模块或具体业务场景时，只跑对应范围用例。
3. **生产环境安全隔离**：区分纯只读查询（`readonly`）与写数据/高危操作（`write` / `destructive`），确保 `pro` 生产巡检零脏数据风险。
4. **局部故障与稳定性治理**：外部三方服务维护、个别用例耗时长或偶发抖动时，通过排除语法（`!tag`）一键隔离，不阻塞主干流水线。

---

## 2. 命名规范与标准常量包

1. **统一格式**：全部使用**英文小写单词**或**下划线分隔（`snake_case`）**，禁止使用中文、大写或近义词变体（如冒烟统一用 `smoke`，回归统一用 `regression`）。
2. **零循环依赖标准常量包**：Go 业务脚本推荐直接引用框架内置标签包 [`fox/tag`](../fox/tag/tags.go) 或业务仓的 `testcase/tag` 中的标准常量（如 `tag.Smoke`、`tag.Regression`、`tag.P0`、`tag.Positive`、`tag.Readonly`），获得编译器防拼错保护，`foxcatalog` 会自动静态折叠常量。
3. **自动继承免重复**：端级公共配置 `NewConfig`（如 `testcase/shop/app/common.go`）可默认注入**业务线 + 端**标签（如 `"shop", "app"`），Go 业务脚本中**无需重复填写**。

---

## 3. 标准标签字典（6 大维度）

| 维度 | 标准标签（对应 `tag.*` 常量） | 是否必选 | 含义与适用条件 |
|---|---|---|---|
| **1. 业务线与终端**<br>*(端级默认继承)* | `shop`、`billing`<br>`app`、`admin`、`web` | 自动继承<br>*(YAML 显式写)* | 标识所属产品线与客户端类型。Go 脚本调用本端 `NewConfig` 自动携带。 |
| **2. 执行阶段** | `smoke` (`tag.Smoke`)<br>`regression` (`tag.Regression`) | **二选一或全选** | `smoke`：MR/发版必跑核心主干（快且稳，建议同时打上 `regression`）；<br>`regression`：夜间定时巡检或大版本封版前全量回归。 |
| **3. 核心优先级** | `p0` (`tag.P0`)、`p1` (`tag.P1`)、`p2` (`tag.P2`) | 推荐必选 | `p0`：登录与核心业务主干；`p1`：重要业务分支；`p2`：边缘与长尾校验。 |
| **4. 用例性质** | `positive` (`tag.Positive`)<br>`negative` (`tag.Negative`)<br>`auth` (`tag.Auth`) | **必选其一** | `positive`：正常入参预期业务成功；<br>`negative`：异常边界入参预期服务端拦截报错；<br>`auth`：未登录/过期 Token/跨用户越权专项校验。 |
| **5. 数据副作用**<br>*(生产安全关键)* | `readonly` (`tag.Readonly`)<br>`write` (`tag.Write`)<br>`destructive` (`tag.Destructive`) | **推荐必选其一** | `readonly`：纯只读查询，**允许在 `pro` 生产环境安全拨测**；<br>`write`：新增/修改记录或上传文件；<br>`destructive`：注销、解绑、重置全局配置等高危操作。 |
| **6. 业务场景与特征** | 模块：`auth`、`user`、`order`、`payment`<br>子场景：`checkout`、`refund`、`profile`<br>特征：`collection`、`upload`、`validation`、`third_party`、`slow`、`flaky` | **必选模块**<br>*(其余按需)* | 对应业务模块目录、具体子场景与技术/治理特征（串联场景 `collection`、文件上传 `upload`、参数矩阵 `validation`、三方依赖 `third_party`、慢用例 `slow`、偶发抖动隔离 `flaky`）。 |

---

## 4. 代码与 YAML 打标示例

### Go 脚本示例
```go
import (
	app "example.com/shop-testcases/testcase/shop/app"
	"github.com/eastsheen-dev/fox-runner/fox/tag"
)

Config: app.NewConfig("创建订单并核对金额完整链路").
	WithID("SHOP_app_create_order_flow").
	WithTags(tag.Smoke, tag.Regression, tag.P0, tag.Positive, tag.Write, "order", "checkout", tag.Collection),
```

### YAML 用例示例
```yaml
config:
  id: SHOP_app_login_validation_yaml
  name: 登录凭证与验证码负向校验(YAML示例)
  tags: [shop, app, regression, p1, negative, readonly, auth, validation, yaml]
```

> 新增或修改标签后请执行 `go run ./cmd/foxcatalog sync` 更新静态清单与注册表。

---

## 5. 常用筛选运行命令

```sh
# 1. MR / 发版快速冒烟门禁
go run ./cmd/fox run --env sit --tag "shop+app+smoke,!slow,!flaky"

# 2. 夜间全量回归（排除高危破坏性用例）
go run ./cmd/fox run --env sit --tag "regression,!destructive,!flaky"

# 3. 生产环境安全巡检（仅跑 P0 级纯只读接口）
go run ./cmd/fox run --env pro --confirm-env pro --tag "shop+p0+readonly,!flaky"

# 4. 订单结算业务场景专项联调
go run ./cmd/fox run --env sit --tag "shop+order+checkout"
```
