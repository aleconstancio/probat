# Contributing to Probat

## Prerequisites

- Go 1.25+
- `just` and `golangci-lint` (or `nix develop`)
- PostgreSQL (optional, for `enginepg`/`ledgerpg` integration tests)

## Workflow

1. Create a branch from `main`.
2. Follow the invariants in [`PROJECT.md`](PROJECT.md) (stdlib-only production dependencies, `CGO_ENABLED=0`, fail-closed security boundaries).
3. Run `just verify` (`gofmt`, `CGO_ENABLED=0 golangci-lint`, `go vet`, `go test -count=1 ./...`, `go build ./...`).
4. Use Conventional Commits (`type(scope): description`).

## Versioning & Release Law

Probat follows [Semantic Versioning 2.0.0](https://semver.org/):

- **Published tags are immutable:** never delete, move, or force-push a published `v*` tag (`proxy.golang.org` caches Go module checksums permanently).
- **Release checklist:** update `CHANGELOG.md`, ensure `just verify` is green, then tag (`git tag -a vX.Y.Z -m "..."`) and push (`git push origin main --follow-tags`) so GoReleaser publishes the release.
