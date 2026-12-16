package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/guard"
	"github.com/aleconstancio/probat/v2/ledger"
)

func runDemo() error {
	ctx := context.Background()
	vault := guard.NewKeyringVault()
	eng, err := engine.New(engine.WithVault(vault))
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	orchestrator := probat.Scope{
		TenantID:     "tenant_acme",
		SpaceID:      "legal",
		ActorID:      "orchestrator_main",
		MandateID:    "mnd-root-01",
		MaxPrivilege: probat.PrivilegePrivileged,
		ExpiresAt:    now.Add(1 * time.Hour),
	}
	subAgent, err := orchestrator.Delegate(probat.DelegationHop{
		ActorID:      "agent_drafter",
		MandateID:    "mnd-child-02",
		MaxPrivilege: probat.PrivilegePrivileged,
		ExpiresAt:    now.Add(30 * time.Minute),
	}, now)
	if err != nil {
		return err
	}
	partnerScope := probat.Scope{TenantID: "tenant_acme", SpaceID: "legal", ActorID: "partner_silva"}

	fmt.Println("=== Probat v2 Commit-Boundary & Cryptographic Audit Demo (zero API keys) ===")

	// 1. Register untrusted external evidence anchored by SHA-256.
	ev, err := eng.RegisterEvidence(ctx, probat.Evidence{
		Scope:      subAgent,
		SourceURI:  "mailto:client@example.com",
		RawContent: "Client CPF 123.456.789-09 requests urgent filing under Art. 300 CPC.",
		Trust:      probat.TrustUntrustedExternal,
	})
	if err != nil {
		return err
	}
	fmt.Printf("1. Evidence registered: id=%s sha256=%s trust=%s\n", ev.ID, ev.ContentSHA256[:12], ev.Trust)

	// 2. Commit deliverable artifact -> masks & seals LGPD PII under subject key.
	res, err := eng.CommitArtifact(ctx, subAgent, engine.CommitArtifactRequest{
		WorkID:      "matter-2026-01",
		Name:        "petition.md",
		Content:     fmt.Sprintf("Urgent filing for CPF 123.456.789-09 grounded in [%s].", ev.ID),
		EvidenceIDs: []string{ev.ID},
		SubjectID:   "subj-cpf-123",
	})
	if err != nil {
		return err
	}
	fmt.Printf("2. Artifact sealed: id=%s v%d masked=%q\n", res.Artifact.ID, res.Artifact.Version, res.MaskedContent)

	// 3. Propose privileged filing -> IFCGate escalates due to untrusted evidence.
	dec, err := eng.Propose(ctx, subAgent, probat.Proposal{
		WorkID:      "matter-2026-01",
		Action:      "file_petition",
		Privilege:   probat.PrivilegePrivileged,
		Args:        json.RawMessage(`{"court":"TJSP","urgent":true}`),
		Artifact:    &res.Artifact,
		EvidenceIDs: []string{ev.ID},
	})
	if err != nil {
		return err
	}
	fmt.Printf("3. Proposal adjudicated: decision=%s status=%s challenge=%s (delegation hops=%d)\n",
		dec.ID, dec.Status, dec.ChallengeHash[:12], len(subAgent.DelegationChain))

	// 4. Multi-hop separation of duties: neither sub-agent nor parent orchestrator can approve.
	if _, selfErr := eng.Approve(ctx, orchestrator, engine.ApprovalInput{
		DecisionID: dec.ID,
		Approved:   true,
	}); errors.Is(selfErr, probat.ErrSelfApproval) {
		fmt.Println("4. Ancestor self-approval blocked (multi-hop proposer != approver invariant)")
	}

	// 5. Partner approves bound to exact ChallengeHash -> Ed25519-signed AAT ledger.
	approved, err := eng.Approve(ctx, partnerScope, engine.ApprovalInput{
		DecisionID:            dec.ID,
		Approved:              true,
		ExpectedChallengeHash: dec.ChallengeHash,
		Reason:                "Verified primary email and statutory basis.",
	})
	if err != nil {
		return err
	}
	fmt.Printf("5. Partner confirmed: decision=%s status=%s by=%s\n", approved.ID, approved.Status, approved.DecidedBy)

	// 6. Export offline-verifiable AuditBundle + DSSE/in-toto envelope + LGPD crypto-shredding.
	bundle, err := eng.ExportBundle(ctx, partnerScope, "matter-2026-01")
	if err != nil {
		return err
	}
	dsseEnv, err := eng.ExportDSSE(ctx, partnerScope, "matter-2026-01")
	if err != nil {
		return err
	}
	pub := eng.Signer().(*ledger.Ed25519Signer).PublicKey()
	if err := ledger.VerifyBundle(bundle, pub); err != nil {
		return err
	}
	if _, err := ledger.VerifyDSSE(dsseEnv, pub); err != nil {
		return err
	}
	vault.Shred("tenant_acme", "subj-cpf-123")
	fmt.Printf("6. Offline JCS/Ed25519 bundle + DSSE/in-toto envelope verified (%d entries); LGPD subject key shredded while chain stays valid!\n",
		len(bundle.Entries))
	return nil
}
