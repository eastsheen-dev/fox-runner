# `fox/tag` — Built-in Engineering Tag Constants

English | [简体中文](README.zh-CN.md)

`fox/tag` provides zero-dependency, cross-project standard engineering tag constants (`Smoke`, `Regression`, `P0`–`P2`, `Positive`/`Negative`/`Auth`, `Readonly`/`Write`/`Destructive`, `Collection`/`Upload`/`Validation`/`ThirdParty`/`Slow`/`Flaky`) for `fox.Config.WithTags(...)`.

`foxcatalog` statically folds `fox/tag` constants out of the box—even when `fox-runner` is imported as an external third-party Go module—while business repositories define their own domain-specific tags (such as `shop`, `order`, `checkout`) in their local `testcase/tag` package.
