# har2ir

[English](README.md) · [foxgen 命令行](../../cmd/foxgen/README.zh-CN.md)

`github.com/eastsheen-dev/fox-runner/fox/har2ir` 离线读取 HAR 流并生成脱敏的 `fox.ir/v1` 流程描述。已打开输入文件 `src`、准备好 `io.Writer` 类型的 `dst` 时，可用以下代码输出 JSON。

```go
ir, err := har2ir.Convert(src, har2ir.Options{IncludeHost: "api.example.test", SplitGap: 2*time.Minute})
if err != nil { return err }
data, err := ir.Encode(true)
if err != nil { return err }
_, err = dst.Write(data)
return err
```

`ir.Encode(false)` 返回 YAML。`ir.Draft()` 生成供审查的 fox 用例。`har2ir.SliceCSV(src, har2ir.CSVOptions{Keyword: "login", Priority: "P0,P1", Limit: 20, Format: "json"})` 返回筛选后的功能用例。转换全程在本地完成。

## 如何阅读流程

- `total_requests` 统计原始条目数。过滤预检、静态资源 GET 和排除的主机。优先采用标准开始时间，再使用 Yakit ID 或更新时间。无排序依据的记录保留原位置。纳秒耗时换算为 `duration_ms`。相邻相同请求折叠为一步，`repeated` 包含首次提交。
- 每个流程从 0 编号，独立计算血缘，包含规范化路径与响应摘要。在脱敏前匹配上游响应和 Cookie，支持 Bearer 与 Base64。`field_hints` 区分 `upstream_response`、`env_data`、`client_dynamic`、`signature_or_opaque`、`constant` 和 `unknown`。CookieJar 管理的会话无需手动提取。写请求回显主键时可能出现 `uniqueness_risk`。
- `common_headers` 保存固定公共头。`coverage_summary` 跨流程按方法和路径去重。清单、生成的 SubCase 注册和静态 Go/YAML/JSON 路由共同提供覆盖信息。只在主路由匹配时选用 SubCase，其余已覆盖的路径列出用例 ID。运行时动态拼接的路由可能需要人工核对。
- `Convert` 始终返回完整步骤。单个流程超过 64 步时，`Encode` 将提示归入 `hint_defs`，由从 0 开始的 `hint_ids` 引用，未列出的字段默认为常量。遇到 `step_ref` 时，复制同流程对应的已展开前序步骤，按 JSON Pointer 应用 `set` 中的替换，再采用当前列表位置与 `duration_ms`。空值覆盖表示清除可选属性。这样可以保留各次提交并减少重复描述。

## 处理边界

普通编码字符串上限为 256 KiB。请求正文或文本响应超限时，转换会在写入任何产物前终止。大型二进制响应仍可跳过。Multipart 文件流式读取，仅保留文件元数据。表单畸形、截断、超过 1,024 个分段、单个文本字段超过 256 KiB 或文本合计超过 8 MiB 时，转换会终止。标记为纯文本的表单也执行这些检查。文件大小按解码后的字节数计算。若导出器已用 U+FFFD 替换无效字节，则只能估计原始大小。文本型 Base64 JSON 在相同上限内解码。输出不包含响应正文。

默认开启掩码。`strict` 完全隐藏敏感值，只有同时指定 `AllowUnredacted` 才能用 `off` 保留未知业务数据。草案采用无效基址和上传文件占位路径。请绑定环境输入、复核来源建议并补充断言。引用的 SubCase 需由业务项目注册后加载。转换器不执行用例代码。
