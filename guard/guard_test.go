package guard_test

import (
	"context"
	"errors"
	"testing"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/guard"
)

func TestIFCGateBlocksOrEscalatesTaintedPrivilegedAction(t *testing.T) {
	req := probat.GateRequest{
		Action:       "send_email",
		Privilege:    probat.PrivilegePrivileged,
		SessionTrust: probat.TrustUntrustedExternal,
	}

	interactive := &guard.IFCGate{Unattended: false}
	dec, err := interactive.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kind != probat.DecisionRequireHuman {
		t.Fatalf("got %s, want require_human", dec.Kind)
	}

	unattended := &guard.IFCGate{Unattended: true}
	dec, err = unattended.Evaluate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kind != probat.DecisionBlock {
		t.Fatalf("got %s, want block", dec.Kind)
	}

	// Read-only actions stay allowed even when tainted.
	req.Privilege = probat.PrivilegeReadOnly
	dec, _ = interactive.Evaluate(context.Background(), req)
	if dec.Kind != probat.DecisionAllow {
		t.Fatalf("got %s, want allow for read-only", dec.Kind)
	}

	// Zero SessionTrust must fail closed on privileged actions.
	zeroReq := probat.GateRequest{
		Action:       "send_email",
		Privilege:    probat.PrivilegePrivileged,
		SessionTrust: 0,
	}
	dec, _ = interactive.Evaluate(context.Background(), zeroReq)
	if dec.Kind != probat.DecisionRequireHuman {
		t.Fatalf("zero trust got %s, want require_human", dec.Kind)
	}
}

func TestChainPrecedenceBlockOverRequireHuman(t *testing.T) {
	chain := &guard.Chain{
		Gates: []probat.Gate{
			&guard.IFCGate{Unattended: false},
			&guard.PolicyGate{Rules: map[string]guard.RuleAction{"send_email": guard.RuleDeny}},
		},
	}
	dec, err := chain.Evaluate(context.Background(), probat.GateRequest{
		Action:       "send_email",
		Privilege:    probat.PrivilegePrivileged,
		SessionTrust: probat.TrustUntrustedExternal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kind != probat.DecisionBlock {
		t.Fatalf("got %s, want block (Block must beat RequireHuman)", dec.Kind)
	}
}

func TestAESGCMTokenVaultSealUnsealAndCrossTenantAAD(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	vault, err := guard.NewAESGCMTokenVault(key)
	if err != nil {
		t.Fatalf("NewAESGCMTokenVault: %v", err)
	}

	anon := guard.NewAnonymizer(nil)
	masked, tm := anon.AnonymizePII("Client email: alice@example.com, CPF: 123.456.789-00")
	if masked == "Client email: alice@example.com, CPF: 123.456.789-00" {
		t.Fatal("expected PII to be anonymized")
	}

	sealed, err := vault.Seal(ctx, probat.Scope{TenantID: "t1"}, "work-1", tm)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	unsealed, err := vault.Unseal(ctx, probat.Scope{TenantID: "t1"}, "work-1", sealed)
	if err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if got := anon.Deanonymize(masked, unsealed); got != "Client email: alice@example.com, CPF: 123.456.789-00" {
		t.Fatalf("restored mismatch: %q", got)
	}

	// Cross-tenant or cross-subject AAD mismatch must fail closed.
	if _, err := vault.Unseal(ctx, probat.Scope{TenantID: "t2"}, "work-1", sealed); err == nil {
		t.Fatal("expected AAD mismatch error for different tenant")
	}
	if _, err := vault.Unseal(ctx, probat.Scope{TenantID: "t1"}, "work-2", sealed); err == nil {
		t.Fatal("expected AAD mismatch error for different work")
	}
}

func TestKeyringVaultCryptoShredding(t *testing.T) {
	ctx := context.Background()
	kv := guard.NewKeyringVault()
	anon := guard.NewAnonymizer(guard.LGPDProfile())
	masked, tm := anon.AnonymizePII("Titular CPF 123.456.789-09")

	scope := probat.Scope{TenantID: "t1"}
	sealed, err := kv.Seal(ctx, scope, "subj-42", tm)
	if err != nil {
		t.Fatal(err)
	}
	unsealed, err := kv.Unseal(ctx, scope, "subj-42", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if got := anon.Deanonymize(masked, unsealed); got != "Titular CPF 123.456.789-09" {
		t.Fatalf("unexpected deanonymized text: %q", got)
	}

	if !kv.Shred("t1", "subj-42") {
		t.Fatal("expected Shred to return true")
	}
	if _, err := kv.Unseal(ctx, scope, "subj-42", sealed); !errors.Is(err, probat.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after crypto-shredding, got %v", err)
	}
}
