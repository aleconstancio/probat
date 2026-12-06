# Probat — Documentation Index

> Probat is an accountable decision substrate for professional agent workflows. It is **not** an
> agent framework: any deliberation stack proposes, Probat binds evidence and authority, adjudicates,
> escalates, executes, and records a signed, replayable decision ledger.

## Read first

1. [`PROJECT.md`](../PROJECT.md) — the single live technical brief: stack, topology, invariants.
2. [`docs/reassessment.md`](reassessment.md) — first-principles scope, architecture, landscape,
   implementation status, gap audit, and recommendation.
3. [`README.md`](../README.md) — positioning, quick start, and package map.

## Decisions

- [ADR 0001](adr/0001-architecture.md) — the mechanical laws (stdlib-only root, dependency
  allowlist, leaf isolation, naming, single verification gate). These remain in force.
- [ADR 0002](adr/0002-accountable-decision-runtime.md) — **proposed**: the accountable decision
  runtime. Two planes, one `Proposal` seam, nine nouns, signed hash-chained ledger, ports,
  domain packs, framework-agnostic integration. Partially implemented.

## Living contracts

`docs/specs/` is migrating from the former `arandu` layout. Until a spec is rewritten, prefer
`PROJECT.md` and `README.md` over any spec that mentions removed packages (`flow/`, `llm/`,
`prompt/`, `tool/`, `run/`, `memory/`), `arandu` module paths, or `cmd/probatd`/`cmd/arandud`. The specs are retained for mechanical
detail (boundary laws, testing, Postgres/RLS, pack format) that is still accurate.

- [`specs/agent-guide.md`](specs/agent-guide.md) — contribution rules and mechanical laws.
- [`specs/testing.md`](specs/testing.md) — verification commands and boundary tests.
- [`specs/packs.md`](specs/packs.md) — compliance pack format.
- [`../skills/probat-grounding/SKILL.md`](../skills/probat-grounding/SKILL.md) — portable agent grounding skill.
- [`specs/architecture.md`](specs/architecture.md), [`specs/backend.md`](specs/backend.md),
  [`specs/deployment.md`](specs/deployment.md), [`specs/runtime-api.md`](specs/runtime-api.md),
  [`specs/memory.md`](specs/memory.md), [`specs/mcp.md`](specs/mcp.md) — legacy; see the banner at the top of each file.

## Verification

```bash
just verify
```

Runs `gofmt -l .`, `CGO_ENABLED=0 golangci-lint run ./...`, `CGO_ENABLED=0 go vet ./...`,
`CGO_ENABLED=0 go test -count=1 ./...`, and `CGO_ENABLED=0 go build ./...`.
