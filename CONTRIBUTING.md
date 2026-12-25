# Contributing to fox-runner

Thanks for your interest in improving fox-runner! This document explains how to
propose changes.

## Ground rules

- Be respectful. All participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security issues privately. See [SECURITY.md](SECURITY.md); please do not open a public issue.
- Keep the framework generic. Do not add company names, private hostnames,
  real credentials or business-specific fixtures. `scripts/check-residue.sh`
  runs in CI and rejects personal paths, private IPs and committed credentials.

## Development setup

Requirements: Go 1.24 or newer, and Node.js (optional; needed for the HTML report JS checks).

```bash
git clone https://github.com/eastsheen-dev/fox-runner.git
cd fox-runner
go test -race ./...
```

The offline test suite uses in-memory transports and needs no network access.
The public examples run against `https://httpbin.org` only when `FOX_ENV=demo`
is set:

```bash
FOX_ENV=demo go test -v ./examples
```

## Making changes

1. Open an issue first for non-trivial features or behavior changes so the design can be agreed on.
2. Create a topic branch from `main`.
3. Add or update tests. Bug fixes should include a regression test.
4. Before pushing, run:
   ```bash
   gofmt -l .            # must print nothing
   go vet ./...
   go test -race ./...
   ./scripts/check-residue.sh
   ```
5. Update the docs (`README*.md`, `fox/README*.md`, `docs/`) and add an entry to
   the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).

## Commit messages

We follow [Conventional Commits](https://www.conventionalcommits.org/):
`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `perf:`, `chore:`. Mark breaking
changes with `!` (for example `feat!: ...`) and explain them in the body.

Sign off each commit (`git commit -s`) to certify the
[Developer Certificate of Origin](https://developercertificate.org/).

## Pull requests

- Keep PRs focused; one logical change per PR.
- CI (format, vet, hygiene gate, race tests on Go 1.24–1.26, govulncheck) must pass.
- A maintainer reviews and merges using squash merge.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
