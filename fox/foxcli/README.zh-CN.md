# `fox/foxcli` — 可嵌入 `fox` 命令行运行器包

[English](README.md) | 简体中文

`fox/foxcli` 将 `fox` 命令行运行器（`list`、`run`、`catalog`、`report`、标准退出码及平台回调支持）封装为零 `testcase` 依赖的可导出库包。

当 `fox-runner` 作为独立第三方库被外部业务用例仓（如 `shop-testcases`）引用时，业务仓仅需保留 10 行胶水入口 `cmd/fox/main.go`（可通过 `foxcatalog sync --init-cli` 自动生成），即可编译执行本仓的 Go 用例并通过 `foxcli.WithSubcommand(...)` 按需挂载业务专属子命令。
