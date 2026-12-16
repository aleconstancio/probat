# Probat

> **Zero-dependency Go (`CGO_ENABLED=0`) commit-boundary protocol and MCP proxy for verifiable, accountable AI agents.**

[![CI](https://github.com/aleconstancio/probat/actions/workflows/ci.yml/badge.svg)](https://github.com/aleconstancio/probat/actions/workflows/ci.yml)
[![Security](https://github.com/aleconstancio/probat/actions/workflows/security.yml/badge.svg)](https://github.com/aleconstancio/probat/actions/workflows/security.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/aleconstancio/probat/v2.svg)](https://pkg.go.dev/github.com/aleconstancio/probat/v2)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Domain reasoning and prompt workflows belong in frontier models and portable skills (`agentskills.io`). **Probat v2** enforces only what a probabilistic model cannot guarantee on its own at the **commit boundary**: transparent MCP interception (`probat proxy`), monotonic multi-hop delegation with cascading revocation, anti-TOCTOU human confirmation (`ChallengeHash`), LGPD/GDPR PII crypto-shredding (`KeyringVault`), and offline-verifiable **RFC 8785 JCS + Ed25519** and **DSSE / in-toto v1** audit receipts.

## Try It in 10 Seconds (Zero API Keys, Zero Runtime Dependencies)

```bash
go run ./cmd/probat demo
```

The demo runs a complete regulated workflow offline:
1. Derives a narrowed sub-agent scope via monotonic multi-hop delegation (`Scope.Delegate`).
2. Registers untrusted external evidence anchored by SHA-256 and seals LGPD PII under a per-subject key (`KeyringVault`).
3. Adjudicates a privileged action via `IFCGate` (`escalated`), blocking self-approval across the entire delegation chain (`ErrSelfApproval`).
4. Confirms via an independent reviewer bound to the exact `ChallengeHash` (anti-TOCTOU), exports both a native `AuditBundle` and a **DSSE / in-toto v1** envelope, verifies both 100% offline against the public key, and crypto-shreds the subject key while keeping the hash chain intact.

## Wrap Any MCP Server in One Line (`probat proxy`)

```bash
probat proxy --ledger ./audit.jsonl --privileged send_payment,delete_record -- npx @modelcontextprotocol/server-postgres
```

- **Read-only tools** forward transparently and automatically register SHA-256 hashes of their output as untrusted `Evidence` (tainting the session via `IFCGate` without relying on agent cooperation).
- **Privileged tools** are intercepted before reaching upstream, adjudicated against delegation ceilings and revocation state, paused with `approval_required` + `decision_id` + `challenge_hash`, and logged as signed receipts in the append-only JSONL `FileStore` (or PostgreSQL `FORCE RLS`).
- **Offline verification:** verify either native bundles or DSSE/in-toto envelopes with `probat verify bundle.json --pubkey <hex>`.

## Core Guarantees

- **Zero third-party runtime dependencies:** 100% Go stdlib across root, `jcs/`, `ledger/`, `guard/`, `engine/`, `mcp/`, `httpapi/`, and `cmd/probat`.
- **Monotonic multi-hop delegation & cascading kill-switch:** `Scope.Delegate` enforces monotonic privilege and expiry narrowing (`ErrDelegationEscalation`); `Engine.RevokeMandate` invalidates all descendant proposals and pending approvals in flight (`ErrMandateRevoked`).
- **Anti-TOCTOU & separation of duties:** approvals bind to `ChallengeHash = JCS(ArtifactSHA256 + Version + CanonicalArgs + EvidenceHashes + ClaimIDs + Authorities + Unknowns + PolicyDigest)`. Revoking evidence invalidates pending approvals (`ErrStaleApproval`); no actor or mandate in the proposer's delegation chain may approve (`ErrSelfApproval`).
- **IETF AAT & DSSE / in-toto v1 offline receipts:** `LedgerEntry` carries `prev_hash`, `delegation_chain`, `deny_reason`, and `tombstone`; `ledger.SealDSSE` / `ledger.VerifyDSSE` emit standard in-toto v1 statements verifiable offline.
- **LGPD/GDPR crypto-shredding (`guard.KeyringVault`):** masks PII before model egress and seals token maps per `(tenant_id, subject_id)`. Shredding a subject key honors erasure without breaking the hash-chained ledger.
- **Local JSONL to Enterprise Postgres:** start locally with `ledger.OpenFileStore` (`O_APPEND|O_SYNC`, tamper-checked on load) or run multi-tenant PostgreSQL with `FORCE ROW LEVEL SECURITY` (`engine/enginepg`, `ledger/ledgerpg`).

## Quick Start (Embed in Go)

```bash
go get github.com/aleconstancio/probat/v2
```

```go
package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/ledger"
)

func main() {
	ctx := context.Background()
	eng, _ := engine.New()
	agent := probat.Scope{TenantID: "acme", ActorID: "agent-1", MandateID: "mnd-1"}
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

	env, _ := eng.ExportDSSE(ctx, human, "work-1")
	pub := eng.Signer().(*ledger.Ed25519Signer).PublicKey()
	if _, err := ledger.VerifyDSSE(env, pub); err != nil {
		panic(err)
	}
}
```

## Package Map

| Package | Responsibility |
|---|---|
| `probat` (root) | Stdlib-only contracts: `Work`, `Scope`, `DelegationHop`, `TrustLevel`, `Privilege`, `ArtifactRef`, `Authority`, `Evidence`, `Claim`, `Proposal`, `Decision`, `Outcome`, `LedgerEntry` |
| `jcs/` | Stdlib-only RFC 8785 JSON Canonicalization Scheme + `SHA256` |
| `ledger/` + `ledger/ledgerpg/` | Ed25519 signer, `MemoryStore`, durable JSONL `FileStore`, Postgres `work_ledger` (`FORCE RLS`), `ComputeChallengeHash`, offline `VerifyBundle`, DSSE/in-toto `SealDSSE`/`VerifyDSSE` |
| `guard/` | `IFCGate`, `PolicyGate`, `Chain`, `Anonymizer` (LGPD), `AESGCMTokenVault`, `KeyringVault` (crypto-shredding), `AuditObserver` |
| `engine/` + `engine/enginepg/` | `Engine` (evidence, artifacts, proposals, approvals, mandate revocation, bundle/DSSE export, `WrapTool`) + Postgres `Store` |
| `mcp/` | Transparent zero-trust `Proxy` (`probat proxy`) + 5-verb `Server` (`probat.evidence`, `probat.propose`, `probat.approve`, `probat.revoke`, `probat.export_bundle`) |
| `httpapi/` | Stdlib `net/http` `/v1` API with fail-closed `ScopeResolver` |
| `cmd/probat` | Single static CLI (`demo`, `proxy`, `mcp`, `verify`, `version`) |
| `skills/probat/` | Portable `agentskills.io` skill for Probat commit-boundary usage |

## Verify Locally

```bash
just verify
```

Runs `gofmt -l .`, `CGO_ENABLED=0 golangci-lint run ./...`, `CGO_ENABLED=0 go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, and `CGO_ENABLED=0 go build ./...`.

## Ecosystem Pairing

- **[`magi`](https://github.com/aleconstancio/magi)** *(MIT)* governs how agents think, build, design, write, and audit work cleanly via portable `agentskills.io` skills.
- **`probat`** governs deterministic proof, authorization, and compliance at the commit boundary.

## License

[MIT](LICENSE) © Ale Constancio
