# Changelog

All notable changes to Probat will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-16

### Added

- **Transparent zero-trust MCP proxy (`mcp.Proxy` / `probat proxy -- <cmd>`):** intercepts any upstream stdio MCP server; automatically hashes read-only outputs as untrusted `Evidence` (IFC tainting), blocks privileged calls until anti-TOCTOU `ChallengeHash` approval, and records signed execution receipts.
- **Monotonic multi-hop delegation & cascading revocation (`Scope.Delegate`, `Engine.RevokeMandate`):** enforces monotonic privilege and expiry narrowing (`ErrDelegationEscalation`), multi-hop separation of duties across the full delegation chain, and cascading kill-switch revocation by `MandateID` (`ErrMandateRevoked`).
- **IETF AAT fields & DSSE / in-toto v1 export (`ledger.SealDSSE`, `ledger.VerifyDSSE`, `Engine.ExportDSSE`):** adds `delegation_chain`, `deny_reason`, and `tombstone` to `LedgerEntry` digests and supports offline DSSE/in-toto verification in `probat verify`.
- **Durable local JSONL ledger (`ledger.OpenFileStore`):** stdlib-only (`CGO_ENABLED=0`) append-only hash-chained file store with fail-closed tamper checking on open.
- **Slim `skills/probat/SKILL.md`:** updated `agentskills.io` skill aligned with `probat proxy` and the 5-verb MCP surface.

### Changed

- **Go module path bumped to `github.com/aleconstancio/probat/v2`** with **zero third-party production dependencies** (`gopkg.in/yaml.v3` removed).
- **MCP server slimmed from 11 tools to 5 atomic verbs:** `probat.evidence`, `probat.propose`, `probat.approve`, `probat.revoke`, `probat.export_bundle`.
- **CI, Security, Release & public docs:** removed broken `probatd` target from `.goreleaser.yml`, updated CI/Security/Release workflows to `go-version: "1.26.x"`, and cleaned legacy `arandu` references from `CONTRIBUTING.md`, `PULL_REQUEST_TEMPLATE.md`, `PROJECT.md`, and `README.md`.

### Removed

- **`pack/` (YAML Compliance Packs + `legal-br`), `guard/citations.go`, `guard/grounding.go`, `skills/probat-grounding/`, `GLOSSARY.md`, and legacy `docs/specs/*`:** domain rules and semantic grounding now live in portable `agentskills.io` domain skills outside the Go commit kernel.

## [0.2.0] - 2026-12-06

### Added

- **Portable Grounding Skill (`skills/probat-grounding/SKILL.md`)**: `agentskills.io`-compatible MIT skill teaching agents how to emit evidence-anchored `Proposal` payloads (verbatim evidence hashes, span-anchored claims, alternatives, unknowns, and abstention rules).

### Removed

- **Orchestration & Legacy Runtime Bloat**: Removed `run/`, `run/runpg/`, `memory/`, `memory/memorypg/`, `cmd/probatd/`, `httpapi/runs.go`, `httpapi/audit.go`, `migrations/000001_runtime.*`, and `migrations/000002_epistemic_memory.*`. Probat v0.2 is a thin, zero-orchestration commit-boundary protocol (`probat`, `jcs/`, `ledger/` + `ledger/ledgerpg/`, `guard/`, `engine/` + `engine/enginepg/`, `pack/`, `mcp/`, `httpapi/`, `cmd/probat`).

### Changed

- **`httpapi` & `migrations`**: Scoped `httpapi.Server` strictly to works, evidence, claims, artifacts, decisions, ledger, and subject crypto-shredding; `migrations.FS` retains `000003_decision_ledger` (`DecisionLedgerUpSQL`) with `FORCE ROW LEVEL SECURITY` and `work_ledger` immutability triggers.
- **`boundary`**: Enforced `pgx/v5` leaf isolation strictly to `engine/enginepg` and `ledger/ledgerpg`, and `net/http` isolation on `engine/`.

## [0.1.0]

### Added

- **Durable Postgres Ledger & Engine Store (`migrations/000003_decision_ledger`, `ledger/ledgerpg`, `engine/enginepg`)**: Append-only hash-chained `work_ledger` with immutability trigger and `FORCE ROW LEVEL SECURITY` across `work_ledger`, `probat_works`, `probat_evidences`, `probat_claims`, `probat_artifacts`, `probat_subject_keys`, `probat_proposals`, and `probat_decisions`.
- **Complete Sidecar HTTP & MCP Surface (`httpapi/`, `mcp/`, `cmd/probat`, `cmd/probatd`)**: Added `Work` CRUD, `GET /v1/decisions` pending review queue, `POST /v1/decisions/{id}/outcome`, `POST /v1/works/{id}/evidence/{evidence_id}/revoke`, `POST /v1/artifacts/{id}/unseal`, `DELETE /v1/subjects/{id}`, `GET /v1/works/{id}/ledger`, `PROBAT_PACK_DIR` compliance pack loading, `PROBAT_VAULT_MASTER_KEY_HEX` envelope encryption for `KeyringVault`, and `PROBAT_URL` remote MCP proxy mode.
- **Widened Kernel Contracts (`decision.go`, `interfaces.go`)**: Added `Work`, lightweight span-anchored `Claim`, `Alternative`, `Proposal` fields (`ClaimIDs`, `Alternatives`, `Assumptions`, `Dissent`), `AuthorityResolver`, and `PolicyEngine`.
- **Persistent Signing in `probatd`**: `PROBAT_SIGNING_KEY_HEX` is required when `DATABASE_URL` is configured, wiring `ledgerpg` and `enginepg`.

### Fixed

- **MCP `probat.approve` Scope Binding**: Removed caller-supplied `actor_id` override in `mcp.Server` so approvals are strictly bound to the authenticated MCP session scope.
- **Explicit Trust Anchor in `ledger.VerifyBundle`**: `VerifyBundle(bundle, pub)` now fails closed with `probat.ErrUnsigned` when `pub` is absent; added `VerifyBundleWithEmbeddedKey` and `VerifyChainOnly` for explicit modes.
- **Widened `ChallengeHash` & Delegation Separation**: `ComputeChallengeHash` binds `ArtifactVersion`, `ClaimIDs`, resolved `Authorities`, and `Unknowns`; `Approve` enforces separation across `ActorID`, `DelegatedBy`, and `MandateID`.

### Changed

- **Rebrand & Architecture Pivot (`github.com/aleconstancio/probat`)**: Re-centered the module from an agent framework (`arandu`) into a pluggable, pure-Go (`CGO_ENABLED=0`) verifiable artifact, anti-TOCTOU human confirmation, PII crypto-shredding, and Ed25519/JCS signed audit substrate.
- **Removed commodity agent stack**: Removed `flow/`, `llm/`, `prompt/` (and `tiktoken-go`), `tool/`, `contracts/ag-ui.md`, and `guard/catalog.go`.
- **Added `jcs/` (RFC 8785)**, **`ledger/` (Ed25519 hash-chained ledger + offline `VerifyBundle`)**, **`engine/` (`RegisterEvidence`, `CommitArtifact`, `Propose`, `Approve`, `WrapTool`, `ExportBundle`)**, **`mcp/` (stdio JSON-RPC 2.0 server)**, and **`guard.KeyringVault` (LGPD/GDPR crypto-shredding)**.
- **Refactored `pack/`**: Removed `prompt.Blueprint` and `ToolDefinition` coupling; added `pack/reference/legal-br`.
- **Updated CLIs (`cmd/probat`, `cmd/probatd`)**: Added `probat verify` and `probat mcp` alongside `probat demo` and `probat pack`.
