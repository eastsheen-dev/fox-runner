# 公开在线 API 示例（`examples/`）

[English](README.md) | 简体中文

本目录提供开箱即用的 **Go DSL**（`public_api_test.go`）与 **声明式 YAML**（`httpbin_smoke.yaml`）多步串联示例，直接访问公开回显测试服务 `https://httpbin.org`（无需注册账号或配置密钥）。

得益于 `fox.NewRunner(t)` 内置的 `FOX_ENV` 安全门禁：
- 日常离线执行 `go test ./...` 时会**自动 `SKIP`**（发出 `0` 次外网请求，保证无外网环境与 CI 单测 100% 稳定）；
- 显式传入 `FOX_ENV=demo` 时会发起真实在线请求，并生成离线交互式 HTML 报告与 JUnit XML 报告。

## 运行示例并查看报告

```bash
# 运行 Go DSL 在线示例，并同时产出 HTML 报告与固定路径 JUnit XML 报告
FOX_ENV=demo \
FOX_REPORT_DIR="$PWD/reports" \
FOX_JUNIT_OUT="$PWD/reports/junit.xml" \
  go test -count=1 -v ./examples -run '^TestPublicHTTPBinFlow$'

# 运行声明式 YAML 在线示例
FOX_ENV=demo \
FOX_REPORT_DIR="$PWD/reports" \
FOX_JUNIT_OUT="$PWD/reports/junit-yaml.xml" \
  go test -count=1 -v ./examples -run '^TestPublicHTTPBinYAMLFlow$'
```
