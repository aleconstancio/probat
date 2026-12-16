package ledger_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/ledger"
)

func TestDSSEAndFileStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	signer, err := ledger.GenerateEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	fs, err := ledger.OpenFileStore(path, signer)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}

	e1, err := fs.Append(ctx, probat.LedgerEntry{
		TenantID: "acme",
		WorkID:   "w-1",
		Kind:     "proposal.escalated",
		ActorID:  "agent-1",
		DelegationChain: []probat.DelegationHop{
			{ActorID: "human-1", MandateID: "mnd-1", MaxPrivilege: probat.PrivilegePrivileged},
		},
	})
	if err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if _, appErr := fs.Append(ctx, probat.LedgerEntry{
		TenantID:   "acme",
		WorkID:     "w-1",
		Kind:       "approval.rejected",
		ActorID:    "reviewer-1",
		DenyReason: "insufficient evidence",
	}); appErr != nil {
		t.Fatalf("Append 2: %v", appErr)
	}

	// Reopen FileStore from disk and verify chain reload.
	fs2, err := ledger.OpenFileStore(path, signer)
	if err != nil {
		t.Fatalf("reopen FileStore: %v", err)
	}
	entries, err := fs2.List(ctx, "acme", "w-1")
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 reloaded entries, got %d err=%v", len(entries), err)
	}
	if entries[1].PrevHash != e1.Hash {
		t.Fatalf("prev_hash mismatch after reload")
	}

	// Seal DSSE / in-toto v1 envelope and verify offline.
	bundle, err := ledger.SealBundle(ctx, ledger.AuditBundle{
		TenantID: "acme",
		WorkID:   "w-1",
		Entries:  entries,
	}, signer)
	if err != nil {
		t.Fatalf("SealBundle: %v", err)
	}
	env, err := ledger.SealDSSE(ctx, bundle, signer)
	if err != nil {
		t.Fatalf("SealDSSE: %v", err)
	}
	verified, err := ledger.VerifyDSSE(env, signer.PublicKey())
	if err != nil {
		t.Fatalf("VerifyDSSE: %v", err)
	}
	if verified.WorkID != "w-1" || len(verified.Entries) != 2 {
		t.Fatalf("unexpected verified bundle: %+v", verified)
	}

	// Tampered FileStore line must fail closed on reopen.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "insufficient evidence", "looks fine", 1)
	// #nosec G703 -- path is inside t.TempDir()
	if writeErr := os.WriteFile(path, []byte(tampered), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, err := ledger.OpenFileStore(path, signer); err == nil {
		t.Fatal("expected tampered FileStore to fail closed on open")
	}
}
