# `fox/tag` — 框架内置通用工程标签常量包

[English](README.md) | 简体中文

`fox/tag` 是零依赖的跨业务线通用工程标签常量包，集中提供执行阶段（`Smoke`/`Regression`）、优先级（`P0`~`P2`）、正负向性质（`Positive`/`Negative`/`Auth`）、数据副作用安全（`Readonly`/`Write`/`Destructive`）及通用技术特征（`Collection`/`Upload`/`Validation`/`ThirdParty`/`Slow`/`Flaky`）常量。

当 `fox-runner` 作为独立第三方库被外部业务用例仓引用时，`foxcatalog` 内置识别 `fox/tag` 全部常量并静态折叠；各业务用例仓只需在本地 `testcase/tag` 中维护产线专属标签（如 `shop`、`order`、`checkout`、`payment`）。
