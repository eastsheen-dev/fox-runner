# Fox Runner (`github.com/eastsheen-dev/fox-runner`)

[![CI](https://github.com/eastsheen-dev/fox-runner/actions/workflows/ci.yml/badge.svg)](https://github.com/eastsheen-dev/fox-runner/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/eastsheen-dev/fox-runner.svg)](https://pkg.go.dev/github.com/eastsheen-dev/fox-runner)
[![Go Report Card](https://goreportcard.com/badge/github.com/eastsheen-dev/fox-runner)](https://goreportcard.com/report/github.com/eastsheen-dev/fox-runner)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

零业务耦合的独立 Go 接口自动化引擎框架，写法直接对标 HttpRunner v5 Go DSL（`hrp` → `fox`），仅依赖 Go 标准库、`github.com/tidwall/gjson` 与 `gopkg.in/yaml.v3`。

## 30 秒上手

```bash
go get github.com/eastsheen-dev/fox-runner@latest
```

```go
package api_test

import (
	"testing"

	"github.com/eastsheen-dev/fox-runner/fox"
)

func TestEcho(t *testing.T) {
	tc := &fox.TestCase{
		Config: fox.NewConfig("echo").SetBaseURL("https://httpbin.org"),
		TestSteps: []fox.IStep{
			fox.NewStep("get").GET("/get").
				WithParams(map[string]any{"q": "fox"}).
				Validate().
				AssertEqual("status_code", 200, "HTTP 200").
				AssertEqual("$.args.q", "fox", "query echoed"),
		},
	}
	if err := fox.NewRunner(t).Run(tc); err != nil {
		t.Fatal(err)
	}
}
```

```bash
FOX_ENV=demo FOX_REPORT_DIR=reports go test -v ./...   # 在 reports/ 下生成 HTML / JSON / JUnit 报告
```

## 目录结构

| 目录 | 用途 |
| --- | --- |
| `fox/` | 核心 HttpRunner v5 风格接口自动化引擎（含 `fox`、`fox/catalog` 静态扫描器、`fox/tag` 标准标签常量、`fox/foxcli` 通用命令行运行器、`fox/foxeval` LLM 评测工具箱、`fox/har2ir` 录制转换），支持多源变量、`CallRefCase`、`DynamicSteps`、`WithParameters` 参数化与 JSON/HTML/JUnit/`fox.safe-report/v1` 报告 |
| `cmd/foxcatalog/` | 独立 AST 静态清单扫描与自动注册生成器（生成 `fox.entrypoints.json`、`zz_register_gen.go` 及 `--init-cli` 命令行脚手架） |
| `cmd/foxgen/` | HAR 抓包脱敏转换为 YAML 用例草案与 CSV 数据切片命令行工具 |
| `examples/` | 基于公开在线测试接口（`https://httpbin.org`）的开箱即用 Go DSL 与 YAML 示例 |
| `docs/` | 框架 Go DSL 快速上手文档、声明式用例 JSON Schema（`fox-case.schema.json`）、标签规范与 CI 报告导出指南 |

## 快速体验公开在线 API 示例

```bash
FOX_ENV=demo FOX_REPORT_DIR="$PWD/reports" FOX_JUNIT_OUT="$PWD/reports/junit.xml" \
  go test -v ./examples -run '^TestPublicHTTPBinFlow$'
```

## 业务用例仓接入方式

```bash
go get github.com/eastsheen-dev/fox-runner@v0.1.0

# 静态扫描 testcase/ 并一键生成清单、自动注册文件与 cmd/fox/main.go 入口
go run github.com/eastsheen-dev/fox-runner/cmd/foxcatalog sync --init-cli
```

快速导航：[`examples/` 在线示例](examples/README.zh-CN.md) · [`fox/` 引擎说明](fox/README.zh-CN.md) · [`cmd/foxcatalog` 工具说明](cmd/foxcatalog/README.zh-CN.md) · [`cmd/foxgen` 工具说明](cmd/foxgen/README.zh-CN.md) · [Go DSL 快速上手](docs/fox-go-dsl-quickstart.zh-CN.md) · [标签规范](docs/TAG-GUIDE.zh-CN.md) · [CI 报告导出指南](docs/CI-REPORT.zh-CN.md) · [YAML/JSON Schema](docs/fox-case.schema.json)

## 社区

- [贡献指南](CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [安全策略](SECURITY.md) · [变更日志](CHANGELOG.md)

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 开源。
