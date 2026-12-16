package ledger_test

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/ledger"
)

func TestHashChainAndOfflineVerifyBundle(t *testing.T) {
	ctx := context.Background()
	signer, err := ledger.GenerateEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	store := ledger.NewMemoryStore(signer)

	ch, err := ledger.ComputeChallengeHash(ledger.ChallengeInput{
		ArtifactSHA256:  "sha256-art",
		ArtifactVersion: 1,
		RawArgs:         []byte(`{"b":2,"a":1}`),
		EvidenceHashes:  []string{"ev-2", "ev-1"},
		ClaimIDs:        []string{"clm-2", "clm-1"},
		Unknowns:        []string{"jurisdiction"},
		PolicyDigest:    "pol-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := ledger.ComputeChallengeHash(ledger.ChallengeInput{
		ArtifactSHA256:  "sha256-art",
		ArtifactVersion: 1,
		RawArgs:         []byte(`{"a":1,"b":2}`),
		EvidenceHashes:  []string{"ev-1", "ev-2"},
		ClaimIDs:        []string{"clm-1", "clm-2"},
		Unknowns:        []string{"jurisdiction"},
		PolicyDigest:    "pol-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ch != ch2 {
		t.Fatalf("ChallengeHash must be canonical across slice/key order: %s != %s", ch, ch2)
	}

	if _, appendErr := store.Append(ctx, probat.LedgerEntry{
		TenantID:      "t1",
		WorkID:        "w1",
		Kind:          "proposal.evaluated",
		DecisionID:    "dec-1",
		ChallengeHash: ch,
		ActorID:       "agent-1",
	}); appendErr != nil {
		t.Fatal(appendErr)
	}
	if _, appendErr := store.Append(ctx, probat.LedgerEntry{
		TenantID:      "t1",
		WorkID:        "w1",
		Kind:          "decision.approved",
		DecisionID:    "dec-1",
		ChallengeHash: ch,
		ActorID:       "partner-1",
	}); appendErr != nil {
		t.Fatal(appendErr)
	}

	entries, err := store.List(ctx, "t1", "w1")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ledger.SealBundle(ctx, ledger.AuditBundle{
		TenantID: "t1",
		WorkID:   "w1",
		Entries:  entries,
	}, signer)
	if err != nil {
		t.Fatal(err)
	}

	// Nil public key must fail closed with ErrUnsigned.
	if err := ledger.VerifyBundle(bundle, nil); !errors.Is(err, probat.ErrUnsigned) {
		t.Fatalf("expected ErrUnsigned when pub is nil, got %v", err)
	}

	if err := ledger.VerifyBundle(bundle, signer.PublicKey()); err != nil {
		t.Fatalf("VerifyBundle failed: %v", err)
	}
	if err := ledger.VerifyBundleWithEmbeddedKey(bundle); err != nil {
		t.Fatalf("VerifyBundleWithEmbeddedKey failed: %v", err)
	}

	// Tamper with an entry -> must fail verification.
	bundle.Entries[0].ActorID = "evil-actor"
	if err := ledger.VerifyBundle(bundle, signer.PublicKey()); err == nil {
		t.Fatal("expected VerifyBundle to reject tampered entry")
	}
}

func TestLoadEd25519SignerFromHex(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	s, err := ledger.LoadEd25519SignerFromHex(hex.EncodeToString(seed))
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID() == "" {
		t.Fatal("expected non-empty KeyID")
	}
}
