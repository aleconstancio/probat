# Project Topology: Probat

## 1. System Metadata & Stack
- **Domain:** Pure-Go (`CGO_ENABLED=0`) accountable decision substrate for regulated AI workflows — evidence & authority binding, deliverable verification, anti-TOCTOU human confirmation, PII crypto-shredding, and Ed25519/JCS signed audit ledgers.
- **Core Languages & Runtimes:** Go 1.25+ (single module `github.com/aleconstancio/probat`, `CGO_ENABLED=0`); YAML (Compliance Packs); PostgreSQL (`FORCE ROW LEVEL SECURITY`).
- **Primary Dependencies:** stdlib-only root (`package probat`), `jcs/`, `ledger/`, `guard/`, `engine/`, `mcp/`, `httpapi/`; direct prod deps strictly limited to `gopkg.in/yaml.v3` (`pack/`) and leaf-isolated `jackc/pgx/v5` (`ledger/ledgerpg`, `engine/enginepg`).
- **Runtime Topology:** Embeddable Go library (`github.com/aleconstancio/probat/...`), stdio MCP server (`probat mcp`), CLI verifier (`probat verify`), and stdlib HTTP sidecar (`httpapi.Server`).

## 2. Deterministic Verification Gateways
- **Test Runner:** `CGO_ENABLED=0 go test -count=1 ./...` (includes `boundary` AST architecture & naming laws).
- **Lint/Static Analysis:** `CGO_ENABLED=0 golangci-lint run ./...` + `go vet ./...`.
- **Build:** `CGO_ENABLED=0 go build ./...`.
- **Definition of Done:** `just verify` (`just verify-core`: format check → lint → vet → test → build).

## 3. Structural Map
- `.` (`package probat`): stdlib-only root contracts (`Work`, `Scope`, `TrustLevel`, `Privilege`, `ArtifactRef`, `Authority`, `Evidence`, `Claim`, `Alternative`, `Proposal`, `Decision`, `Outcome`, `LedgerEntry`, `AuthorityResolver`, `PolicyEngine`, `Gate`, `Verifier`, `Signer`, `Event`, `StatePatch`, sentinel errors).
- `jcs/`: stdlib-only RFC 8785 JSON Canonicalization Scheme + `SHA256`.
- `ledger/` + `ledger/ledgerpg/`: Ed25519 signer, hash-chained `MemoryStore` & Postgres `work_ledger` (`FORCE RLS` + immutability trigger), `ComputeChallengeHash`, offline `VerifyBundle`.
- `guard/`: `IFCGate`, `PolicyGate`, `Chain`, `Anonymizer` (LGPD), `AESGCMTokenVault` + `KeyringVault` (`SubjectKeyStore` + optional master KEK crypto-shredding), `CitationVerifier`, `GroundingValidator`, `AuditObserver`.
- `engine/` + `engine/enginepg/`: pluggable `Engine` (`CreateWork`, `RegisterEvidence`, `RegisterClaim`, `CommitArtifact`, `UnsealArtifact`, `ShredSubject`, `Propose`, `Approve`, `ListDecisions`, `RecordOutcome`, `ExportBundle`, `WrapTool`) + Postgres `Store` & `SubjectKeyStore`.
- `mcp/`: stdlib-only JSON-RPC 2.0 MCP server (`probat.*` tools, in-process or remote `PROBAT_URL` proxy; `probat.approve` bound strictly to session scope).
- `httpapi/`: stdlib `net/http` `/v1` API (`/v1/works/...`, `/v1/decisions/...`, `/v1/artifacts/{id}/unseal`, `/v1/subjects/{id}`) with fail-closed `ScopeResolver`.
- `pack/`: declarative YAML Compliance Packs (`PolicySpec` + starter `reference/legal-br`).
- `migrations/`: `000003_decision_ledger` (PostgreSQL `FORCE ROW LEVEL SECURITY` + `work_ledger` immutability trigger).
- `cmd/probat`: CLI (`demo`, `verify`, `mcp`, `pack`).
- `skills/probat-grounding/`: portable `agentskills.io` skill for evidence-anchored `Proposal` payloads.
- `boundary/`: AST enforcement of stdlib-only root/`jcs`, external dep allowlist, leaf isolation, and naming laws.
- `internal/{httpx,id,jsonx,sqlutil}`: private plumbing, never exported.

## 4. Non-Negotiable Invariants
1. Root `package probat` and `jcs/` import Go stdlib only; `ledger/` imports only stdlib + `probat`.
2. Global package-name uniqueness, zero stdlib shadowing, `dir == package name`, zero exported stutter.
3. Heavy deps isolated in leaves (`pgx/v5` in `ledger/ledgerpg` + `engine/enginepg`); zero `net/http` in `engine/`.
4. Anti-TOCTOU & separation of duties: approvals bind to `ChallengeHash` (`ErrStaleApproval` on revoked evidence or drifted hash); `Proposer != Approver` across `ActorID`, `DelegatedBy`, and `MandateID` (`ErrSelfApproval`).
5. Explicit trust anchor for offline verification: `ledger.VerifyBundle(bundle, pub)` fails closed with `ErrUnsigned` when `pub` is absent.
6. Zero plaintext PII in `LedgerEntry`; PII is masked/sealed in `TokenVault` / `KeyringVault` (crypto-shredding).
7. Secrets never committed; only `.env.example` templates.
