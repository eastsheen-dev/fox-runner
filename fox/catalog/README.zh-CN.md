# `fox/catalog` — 静态清单扫描与自动注册生成器包

`catalog` 包（`github.com/eastsheen-dev/fox-runner/fox/catalog`）用于对 Go DSL 及声明式 YAML/JSON 用例目录执行静态扫描，自动生成 `fox.entrypoints.json` 清单与 `zz_register_gen.go` 注册代码。

将 AST 静态分析隔离在 `fox/catalog` 子包中，使核心运行时包 `fox` 保持零 `go/ast`、`go/parser`、`go/format`、`go/token` 编译期依赖，业务测试程序执行 `go test` 时无需链接静态扫描器代码。

## 核心接口

- `ScanEntrypoints(rootDir string, opts CatalogOptions) (*EntrypointsManifest, error)` — 静态扫描 `testcase/` 目录树（不执行业务代码）。
- `CatalogMain(args []string, stdout, stderr io.Writer) int` — 由 `cmd/foxcatalog` 与 `fox catalog sync` 共用的命令行入口实现。
- `GenerateCLIMainGo(targetModPath, rootRel, foxImportPath string) ([]byte, error)` — 为外部业务用例仓生成 `cmd/fox/main.go` 脚手架。
- `ResolveModuleAndRel(rootDir, moduleOverride string) (string, string, error)` — 解析外层 `go.mod` 模块路径与相对根目录。
