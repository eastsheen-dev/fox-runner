# foxgen

[English](README.md) · [Go API 与 IR 格式](../../fox/har2ir/README.zh-CN.md)

从模块根目录运行。两个命令都只读取本地文件，离线处理，不会回放请求。

## HAR 转 IR

```sh
go run ./cmd/foxgen har2ir --in capture.har --include-host api.example.test \
  --exclude-host cdn.example.test --split-gap 2m \
  --entrypoints testcase/fox.entrypoints.json --redact strict \
  --out flow.ir.json --emit-draft draft.yaml
```

| 参数 | 含义 |
|---|---|
| `--in` | HAR 1.2 或 Yakit 文件，也可作为唯一位置参数。 |
| `--out` | `.json` 后缀输出 JSON，其他后缀、标准输出和 `-` 使用 YAML。默认写标准输出。 |
| `--include-host`、`--exclude-host` | 逗号分隔的主机名，忽略大小写，精确匹配。排除项优先。 |
| `--split-gap` | 相邻请求间隔超过指定时长时分段。使用 Go 时长格式，默认 `0` 不分段。 |
| `--entrypoints` | 读取清单，并检查同目录注册代码与用例源码。 |
| `--testcase-dir` | 扫描 Go、YAML、JSON 用例，存在本地清单时一并读取。 |
| `--emit-draft` | 可选，输出 fox 用例 YAML 骨架。 |
| `--emit-schemas` | 可选，向指定目录输出零业务值的响应结构基线（`*.schema.json`，需 Go 1.25+），并在 `--emit-draft` 中自动挂载 `schema_drift` 断言。 |
| `--redact` | 默认 `mask`，可选 `strict`，开启手机号与邮箱保护。 |
| `--allow-unredacted` | 仅显式搭配 `--redact off` 才可保留未知业务字段，凭据和联系方式仍受保护。 |

运行草案前，请核对未知字段、上传文件占位、数据绑定、轮询和目标主机。默认基址为 `https://example.invalid`。加载进程需先注册草案引用的 SubCase。工具只扫描代码，不调用用例工厂。

## CSV 切片

```sh
go run ./cmd/foxgen csvslice --in cases.csv --keyword login,profile \
  --priority P0,P1 --limit 20 --format md --out slice.md
```

`--in` 接受带或不带 BOM 的 UTF-8 CSV，支持中英文表头。`--keyword` 按模块或标题做子串匹配，逗号分隔，命中任一关键词即可。`--priority` 精确匹配列表中的任一优先级。两种过滤均忽略大小写，同时指定时须同时满足。`--limit` 按文件顺序统计命中行，默认 `0` 不限。`--format` 可选 `md`（默认）或 `json`。省略 `--out` 写标准输出。共享前请复核自由文本。
