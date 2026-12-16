# Project Topology: Probat v2

## 1. System Metadata & Stack
- **Domain:** Pure-Go (`CGO_ENABLED=0`, zero production third-party dependencies) zero-trust commit-boundary protocol and MCP proxy for AI agents: monotonic multi-hop delegation, cascading mandate revocation, anti-TOCTOU human confirmation, LGPD PII crypto-shredding, and offline Ed25519/JCS + DSSE/in-toto audit trails.
- **Core Languages & Runtimes:** Go 1.25+ (`module github.com/aleconstancio/probat/v2`, `CGO_ENABLED=0`); PostgreSQL (`FORCE ROW LEVEL SECURITY`).
- **Primary Dependencies:** Go stdlib only across all production packages; `github.com/DATA-DOG/go-sqlmock` for SQL unit tests only.
- **Runtime Topology:** Transparent MCP stdio proxy (`probat proxy -- <cmd>`), 5-verb MCP server (`probat mcp`), offline verifier CLI (`probat verify`), embeddable Go library (`github.com/aleconstancio/probat/v2/...`), and stdlib HTTP sidecar (`httpapi.Server`).

## 2. Deterministic Verification Gateways
- **Test Runner:** `CGO_ENABLED=0 go test -count=1 ./...` (includes `boundary` AST architecture & naming laws).
- **Lint/Static Analysis:** `CGO_ENABLED=0 golangci-lint run ./...` + `go vet ./...`.
- **Build:** `CGO_ENABLED=0 go build ./...`.
- **Definition of Done:** `just verify` (format check -> lint -> vet -> test -> build).

## 3. Structural Map
- `.` (`package probat`): stdlib-only root contracts (`Work`, `Scope`, `DelegationHop`, `TrustLevel`, `Privilege`, `ArtifactRef`, `Authority`, `Evidence`, `Claim`, `Proposal`, `Decision`, `Outcome`, `LedgerEntry` with AAT fields, ports, and sentinel errors).
- `jcs/`: stdlib-only RFC 8785 JSON Canonicalization Scheme + `SHA256`.
- `ledger/` + `ledger/ledgerpg/`: Ed25519 signer, hash-chained `MemoryStore`, durable append-only JSONL `FileStore`, Postgres `work_ledger` (`FORCE RLS` + immutability trigger), `ComputeChallengeHash`, offline `VerifyBundle`, and DSSE / in-toto v1 (`SealDSSE`, `VerifyDSSE`).
- `guard/`: `IFCGate`, `PolicyGate`, `Chain`, `Anonymizer` (LGPD), `AESGCMTokenVault`, `KeyringVault` (per-subject crypto-shredding), `AuditObserver`.
- `engine/` + `engine/enginepg/`: `Engine` (`CreateWork`, `RegisterEvidence`, `RevokeEvidence`, `RevokeMandate`, `RegisterClaim`, `CommitArtifact`, `UnsealArtifact`, `ShredSubject`, `Propose`, `Approve`, `ListDecisions`, `RecordOutcome`, `ExportBundle`, `ExportDSSE`, `WrapTool`) + Postgres `Store` & `SubjectKeyStore`.
- `mcp/`: stdlib-only JSON-RPC 2.0 transparent zero-trust `Proxy` (`probat proxy`) + 5-verb `Server` (`probat.evidence`, `probat.propose`, `probat.approve`, `probat.revoke`, `probat.export_bundle`).
- `httpapi/`: stdlib `net/http` `/v1` API with fail-closed `ScopeResolver`.
- `migrations/`: embedded `000003_decision_ledger` SQL schema (`FORCE ROW LEVEL SECURITY` + `work_ledger` immutability trigger).
- `cmd/probat`: single static CLI (`demo`, `proxy`, `mcp`, `verify`, `version`).
- `skills/probat/`: portable `agentskills.io` skill for Probat commit-boundary usage.
- `boundary/`: AST enforcement of stdlib-only root/`jcs`, external dep allowlist, leaf isolation, and naming laws.
- `internal/{httpx,id,jsonx,sqlutil}`: private plumbing, never exported.

## 4. Non-Negotiable Invariants
1. Zero third-party production dependencies (`go.mod` only allows `go-sqlmock` for tests).
2. Global package-name uniqueness, zero stdlib shadowing, `dir == package name`, zero exported stutter.
3. Monotonic delegation narrowing (`Scope.Delegate` rejects privilege widening or expiry extension) and cascading mandate revocation (`ErrMandateRevoked`).
4. Anti-TOCTOU & multi-hop separation of duties: approvals bind to `ChallengeHash` (`ErrStaleApproval` on revoked evidence or drifted hash); no actor or mandate in the proposer's delegation chain may approve (`ErrSelfApproval`).
5. Explicit trust anchor for offline verification: `VerifyBundle(bundle, pub)` and `VerifyDSSE(env, pub)` fail closed with `ErrUnsigned` when `pub` is absent.
6. Zero plaintext PII in `LedgerEntry`; PII is masked/sealed in `KeyringVault` (crypto-shredding).
7. Secrets never committed; only `.env.example` templates.
