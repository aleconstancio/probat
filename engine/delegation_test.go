package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
)

func TestMonotonicDelegationAndCascadingRevocation(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New()
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	root := probat.Scope{
		TenantID:     "acme",
		ActorID:      "orchestrator-1",
		MandateID:    "mnd-root",
		MaxPrivilege: probat.PrivilegePrivileged,
		ExpiresAt:    now.Add(1 * time.Hour),
	}

	// Narrowing privilege and expiry succeeds.
	worker, err := root.Delegate(probat.DelegationHop{
		ActorID:      "worker-a",
		MandateID:    "mnd-worker-a",
		MaxPrivilege: probat.PrivilegeMutating,
		ExpiresAt:    now.Add(30 * time.Minute),
	}, now)
	if err != nil {
		t.Fatalf("Delegate valid: %v", err)
	}

	// Widening privilege beyond parent fails closed with ErrDelegationEscalation.
	if _, escErr := worker.Delegate(probat.DelegationHop{
		ActorID:      "sub-worker",
		MaxPrivilege: probat.PrivilegePrivileged,
	}, now); !errors.Is(escErr, probat.ErrDelegationEscalation) {
		t.Fatalf("expected ErrDelegationEscalation on privilege widening, got %v", escErr)
	}

	// Extending expiry beyond parent fails closed with ErrDelegationEscalation.
	if _, expErr := worker.Delegate(probat.DelegationHop{
		ActorID:   "sub-worker",
		ExpiresAt: now.Add(2 * time.Hour),
	}, now); !errors.Is(expErr, probat.ErrDelegationEscalation) {
		t.Fatalf("expected ErrDelegationEscalation on expiry extension, got %v", expErr)
	}

	// Sub-agent proposing privileged action above its delegated ceiling is rejected.
	if _, propErr := eng.Propose(ctx, worker, probat.Proposal{
		WorkID:    "w-del",
		Action:    "wire_transfer",
		Privilege: probat.PrivilegePrivileged,
		Args:      json.RawMessage(`{"amount":500}`),
	}); !errors.Is(propErr, probat.ErrDelegationEscalation) {
		t.Fatalf("expected ErrDelegationEscalation on propose, got %v", propErr)
	}

	// Multi-hop delegation within ceiling + escalation via untrusted evidence.
	subAgent, err := root.Delegate(probat.DelegationHop{
		ActorID:      "sub-agent-2",
		MandateID:    "mnd-sub-2",
		MaxPrivilege: probat.PrivilegePrivileged,
		ExpiresAt:    now.Add(20 * time.Minute),
	}, now)
	if err != nil {
		t.Fatalf("Delegate subAgent: %v", err)
	}
	ev, err := eng.RegisterEvidence(ctx, probat.Evidence{
		Scope:      subAgent,
		SourceURI:  "https://example.com/invoice",
		RawContent: "external invoice",
		Trust:      probat.TrustUntrustedExternal,
	})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := eng.Propose(ctx, subAgent, probat.Proposal{
		WorkID:      "w-del",
		Action:      "pay_invoice",
		Privilege:   probat.PrivilegePrivileged,
		Args:        json.RawMessage(`{"id":"inv-1"}`),
		EvidenceIDs: []string{ev.ID},
	})
	if err != nil {
		t.Fatalf("Propose subAgent: %v", err)
	}
	if dec.Status != probat.DecisionEscalated {
		t.Fatalf("expected escalated, got %s", dec.Status)
	}

	// Root actor cannot approve descendant's proposal (multi-hop separation of duties).
	if _, sodErr := eng.Approve(ctx, root, engine.ApprovalInput{
		DecisionID:            dec.ID,
		Approved:              true,
		ExpectedChallengeHash: dec.ChallengeHash,
	}); !errors.Is(sodErr, probat.ErrSelfApproval) {
		t.Fatalf("expected ErrSelfApproval for ancestor actor, got %v", sodErr)
	}

	// Revoking root MandateID cascades to invalidate pending child approval.
	if err := eng.RevokeMandate(ctx, root, "mnd-root", "w-del", "emergency kill-switch"); err != nil {
		t.Fatalf("RevokeMandate: %v", err)
	}
	independentReviewer := probat.Scope{TenantID: "acme", ActorID: "cfo-human"}
	if _, revErr := eng.Approve(ctx, independentReviewer, engine.ApprovalInput{
		DecisionID:            dec.ID,
		Approved:              true,
		ExpectedChallengeHash: dec.ChallengeHash,
	}); !errors.Is(revErr, probat.ErrMandateRevoked) {
		t.Fatalf("expected ErrMandateRevoked after cascading root revocation, got %v", revErr)
	}
}
