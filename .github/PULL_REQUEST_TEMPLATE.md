## Summary

<!-- Explain what this PR changes and why. Use Conventional Commits (`type(scope): description`). -->

## Verification Checklist

- [ ] `just verify` passes locally (`gofmt`, `golangci-lint`, `go vet`, `go test -count=1 ./...`, `go build ./...`)
- [ ] Root `package probat` and `jcs/` remain stdlib-only (`boundary/boundary_test.go` passes)
- [ ] No secrets, `.env` files, or live LLM network calls added to default tests
- [ ] Relevant documentation (`PROJECT.md`, `README.md`, `CHANGELOG.md`) updated if contracts changed
