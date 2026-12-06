# Probat

> **Pure-Go (`CGO_ENABLED=0`) accountable decision substrate for regulated AI workflows.**

[![CI](https://github.com/aleconstancio/probat/actions/workflows/ci.yml/badge.svg)](https://github.com/aleconstancio/probat/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/aleconstancio/probat.svg)](https://pkg.go.dev/github.com/aleconstancio/probat)
[![Go 1.25+](https://img.shields.io/badge/Go-1.25+-00ADD8?style=flat&logo=go)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Agent frameworks orchestrate deliberation; closed enterprise platforms like Palantir AIP keep the accountability layer proprietary. **Probat** is the open, embeddable Go substrate that sits at the **commit boundary** of any agent stack (`eino`, `adk-go`, `LangGraph`, `Claude Code`, or plain Go): **evidence & authority binding, deliverable verification, PII crypto-shredding, anti-TOCTOU human confirmation, and an offline-verifiable Ed25519/JCS ledger**.

## Try It in 10 Seconds (Zero API Keys)

```bash
go run ./cmd/probat demo
```

The demo runs an end-to-end regulated workflow locally:
1. Registers untrusted external evidence (`TrustUntrustedExternal`) anchored by SHA-256.
2. Verifies citations (`CitationVerifier`), masks & seals LGPD PII under a subject key (`KeyringVault`), and versions a deliverable `ArtifactRef`.
3. Adjudicates a privileged action via `IFCGate` (`escalated`), blocking self-approval and delegate approval (`ErrSelfApproval`).
4. Confirms via a second actor bound to the exact `ChallengeHash` (anti-TOCTOU), exports an **RFC 8785 JCS + Ed25519** `AuditBundle`, verifies it offline against the explicit public key, and crypto-shreds the subject key while keeping the ledger chain intact.

## Core Guarantees

- **Stdlib-only kernel (`probat` + `jcs/` + `ledger/`):** `Work`, `Scope` (with delegation & `MandateID`), monotonic `TrustLevel`, `Authority` (effective windows + `Treatment`), `Evidence`, span-anchored `Claim`, `ArtifactRef`, `Proposal` (with `Alternatives`, `Assumptions`, `Unknowns`, `Dissent`), `Decision`, `Outcome`, and `LedgerEntry` — plus `AuthorityResolver` and `PolicyEngine` ports.
- **Anti-TOCTOU & Separation of Duties (`engine/`):** Approvals bind to `ChallengeHash = JCS(ArtifactSHA256 + Version + CanonicalArgs + EvidenceHashes + ClaimIDs + Authorities + Unknowns + PolicyDigest)`. Revoking cited evidence or drifting hashes invalidates pending approvals (`ErrStaleApproval`); proposers and their delegates (`DelegatedBy`, `MandateID`) cannot approve their own proposals (`ErrSelfApproval`).
- **LGPD/GDPR Crypto-Shredding (`guard.KeyringVault`):** PII is masked before model egress and sealed per `(tenant_id, subject_id)` (in-memory or persisted in `probat_subject_keys` wrapped with `PROBAT_VAULT_MASTER_KEY_HEX`). Shredding a subject's key (`DELETE /v1/subjects/{id}`) honors erasure requests without breaking the immutable hash-chained ledger.
- **Offline Cryptographic Verification (`probat verify`):** `ledger.VerifyBundle(bundle, pub)` verifies hash-chain linkage and Ed25519 signatures 100% offline against an explicit public key (failing closed with `ErrUnsigned` if no trust anchor is provided).
- **Durable Multi-Tenant PostgreSQL (`FORCE ROW LEVEL SECURITY`):** `migrations/000003_decision_ledger` + `ledger/ledgerpg` + `engine/enginepg` enforce append-only immutability triggers (`work_ledger`) and fail-closed tenant isolation via `current_org_id()`.
- **Framework-Agnostic Commit-Boundary Integration:** Embed in Go (`engine.WrapTool`, `CommitArtifact`, `Propose`, `Approve`), run as a stdio MCP server (`probat mcp`, optionally proxying to `PROBAT_URL`), or mount `httpapi.NewServer` in your Go service (`engine/enginepg` + `ledger/ledgerpg` for PostgreSQL `FORCE RLS`).

## Quick Start (Embed in Any Go App)

```bash
go get github.com/aleconstancio/probat
```

```go
package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/aleconstancio/probat"
	"github.com/aleconstancio/probat/engine"
	"github.com/aleconstancio/probat/ledger"
)

func main() {
	ctx := context.Background()
	eng, _ := engine.New()
	agent := probat.Scope{TenantID: "acme", ActorID: "eino-agent"}
	human := probat.Scope{TenantID: "acme", ActorID: "reviewer-1"}

	ev, _ := eng.RegisterEvidence(ctx, probat.Evidence{
		Scope:      agent,
		SourceURI:  "statute://lgpd/art7",
		RawContent: "Processing requires legal basis.",
		Trust:      probat.TrustUntrustedExternal,
	})

	fileDoc := engine.WrapTool(eng, "file_notice", probat.PrivilegePrivileged, func(_ context.Context, doc string) (string, error) {
		return "filed:" + doc, nil
	})

	_, dec, err := fileDoc(ctx, agent, "work-1", []string{ev.ID}, "notice.pdf")
	if errors.Is(err, probat.ErrApprovalRequired) {
		fmt.Printf("escalated: decision=%s\n", dec.ID)
	}

	_, _ = eng.Approve(ctx, human, engine.ApprovalInput{
		DecisionID:            dec.ID,
		Approved:              true,
		ExpectedChallengeHash: dec.ChallengeHash,
	})

	bundle, _ := eng.ExportBundle(ctx, human, "work-1")
	pub := eng.Signer().(*ledger.Ed25519Signer).PublicKey()
	if err := ledger.VerifyBundle(bundle, pub); err != nil {
		panic(err)
	}
}
```

## Package Map

| Package | Responsibility |
|---|---|
| `probat` (root) | Stdlib-only contracts: `Work`, `Scope`, `TrustLevel`, `Authority`, `Evidence`, `Claim`, `ArtifactRef`, `Proposal`, `Decision`, `Outcome`, `LedgerEntry`, `AuthorityResolver`, `PolicyEngine` |
| `jcs/` | Stdlib-only RFC 8785 JSON Canonicalization Scheme + `SHA256` |
| `ledger/` + `ledger/ledgerpg/` | Ed25519 signer, hash-chained `MemoryStore` & Postgres `work_ledger` (`FORCE RLS` + immutability trigger), `ComputeChallengeHash`, offline `VerifyBundle` |
| `guard/` | `IFCGate`, `PolicyGate`, `Chain`, `CitationVerifier`, `GroundingValidator`, `Anonymizer` (LGPD), `AESGCMTokenVault`, `KeyringVault` (`SubjectKeyStore` + master KEK wrapping) |
| `engine/` + `engine/enginepg/` | Pluggable `Engine` (`CreateWork`, `RegisterEvidence`, `RegisterClaim`, `CommitArtifact`, `UnsealArtifact`, `ShredSubject`, `Propose`, `Approve`, `ListDecisions`, `RecordOutcome`, `ExportBundle`, `WrapTool`) + Postgres `Store` |
| `mcp/` | Stdlib-only JSON-RPC 2.0 MCP server (in-process or remote via `PROBAT_URL`: `probat.register_evidence`, `probat.revoke_evidence`, `probat.register_claim`, `probat.commit_artifact`, `probat.propose`, `probat.approve`, `probat.list_pending_approvals`, `probat.get_decision`, `probat.record_outcome`, `probat.list_ledger`, `probat.export_bundle`) |
| `httpapi/` | Stdlib `net/http` `/v1` API (`/v1/works/...`, `/v1/decisions` queue & approvals/outcomes, `/v1/artifacts/{id}/unseal`, `/v1/subjects/{id}`) |
| `pack/` | Declarative YAML Compliance Packs (`PolicySpec`, starter `reference/legal-br`) |
| `cmd/probat` | CLI (`demo`, `verify`, `mcp`, `pack`) |
| `skills/probat-grounding/` | Portable `agentskills.io` skill teaching agents to emit evidence-anchored `Proposal` payloads |

## Documentation & Verification

- [Project Topology & Invariants](PROJECT.md) · [Documentation Index](docs/index.md) · [Reassessment](docs/reassessment.md) · [ADR 0002](docs/adr/0002-accountable-decision-runtime.md)

```bash
just verify
```

Runs `gofmt -l .`, `CGO_ENABLED=0 golangci-lint run ./...`, `CGO_ENABLED=0 go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, and `CGO_ENABLED=0 go build ./...`.

## License

[MIT](LICENSE) © Ale Constancio
