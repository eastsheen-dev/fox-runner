# `fox/foxcli` — Embeddable `fox` CLI Runner

English | [简体中文](README.zh-CN.md)

`fox/foxcli` exposes the complete, zero-`testcase`-dependency `fox` command-line runner (`list`, `run`, `catalog`, `report`, exit-code mapping, and platform callback support) as an importable Go library package.

When `fox-runner` is imported as a third-party dependency by an external business testcase repository (e.g. `shop-testcases`), the business repository needs only a 10-line `cmd/fox/main.go` (scaffolded automatically via `foxcatalog sync --init-cli`) to compile and run its statically typed Go cases and plug in domain-specific subcommands via `foxcli.WithSubcommand(...)`.
