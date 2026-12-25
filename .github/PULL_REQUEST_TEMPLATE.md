## Summary

<!-- What does this change and why? Link related issues: Fixes #123 -->

## Checklist

- [ ] Tests added or updated (bug fixes include a regression test)
- [ ] `gofmt -l .` prints nothing, and `go vet ./...` and `go test -race ./...` pass
- [ ] `./scripts/check-residue.sh` passes (no personal paths, private hosts or credentials)
- [ ] Go DSL and YAML (`docs/fox-case.schema.json`) stay aligned, if the DSL changed
- [ ] Docs and `CHANGELOG.md` (`Unreleased`) updated
- [ ] Commits are signed off (`git commit -s`)
