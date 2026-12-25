# `cmd/foxcatalog` — 独立清单扫描与自动注册生成器

`cmd/foxcatalog` 是不导入 `testcase` 包的独立静态扫描命令行入口，用于扫描 `testcase/` 并一键生成或校验 `testcase/fox.entrypoints.json` 与 `testcase/zz_register_gen.go`。

由于 `cmd/foxcatalog` 仅依赖 `fox/catalog`（不依赖 `_ "example.com/shop-testcases/testcase"`），即使重命名、移动或删除了 `testcase/` 下的业务子包导致旧的 `zz_register_gen.go` 失效，也始终可以直接运行本工具完成自愈同步。

## 常用命令

```bash
# 同步生成清单与自动注册文件
go run ./cmd/foxcatalog sync

# CI 漂移一致性检查
go run ./cmd/foxcatalog sync --check

# 仅向标准输出打印清单 JSON（不落盘）
go run ./cmd/foxcatalog sync --stdout
```

> 说明：`go run ./cmd/fox catalog sync` 仍作为兼容别名保留并共享同一 `catalog.CatalogMain` 实现。
