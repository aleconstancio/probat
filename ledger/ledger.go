// Package ledger implements Probat's tamper-evident, hash-chained,
// Ed25519-signed decision and artifact ledger using RFC 8785 JCS canonicalization,
// anti-TOCTOU ChallengeHash binding, and offline AuditBundle verification.
package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/jcs"
)

// Ed25519Signer signs and verifies 32-byte digests using Ed25519.
type Ed25519Signer struct {
	keyID string
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

var _ probat.Signer = (*Ed25519Signer)(nil)

// GenerateEd25519Signer generates a fresh ephemeral Ed25519 keypair.
func GenerateEd25519Signer() (*Ed25519Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ledger: generate ed25519 key: %w", err)
	}
	return NewEd25519Signer(priv, pub)
}

// LoadEd25519SignerFromHex parses a hex-encoded 64-byte Ed25519 private key or 32-byte seed.
func LoadEd25519SignerFromHex(hexKey string) (*Ed25519Signer, error) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("%w: decode signing key hex: %w", probat.ErrValidation, err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		priv := ed25519.NewKeyFromSeed(raw)
		return NewEd25519Signer(priv, nil)
	case ed25519.PrivateKeySize:
		return NewEd25519Signer(ed25519.PrivateKey(raw), nil)
	default:
		return nil, fmt.Errorf("%w: ed25519 key must be 32-byte seed or 64-byte private key", probat.ErrValidation)
	}
}

// NewEd25519Signer wraps an existing Ed25519 keypair.
func NewEd25519Signer(priv ed25519.PrivateKey, pub ed25519.PublicKey) (*Ed25519Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 private key length", probat.ErrValidation)
	}
	if len(pub) == 0 {
		pub = priv.Public().(ed25519.PublicKey)
	}
	sum := sha256.Sum256(pub)
	return &Ed25519Signer{
		keyID: "ed25519:" + hex.EncodeToString(sum[:8]),
		priv:  slices.Clone(priv),
		pub:   slices.Clone(pub),
	}, nil
}

// KeyID returns the deterministic fingerprint of the public key.
func (s *Ed25519Signer) KeyID() string { return s.keyID }

// PublicKey returns a copy of the Ed25519 public key for offline distribution.
func (s *Ed25519Signer) PublicKey() ed25519.PublicKey { return slices.Clone(s.pub) }

// Sign signs digest with the Ed25519 private key.
func (s *Ed25519Signer) Sign(_ context.Context, digest [32]byte) ([]byte, error) {
	return ed25519.Sign(s.priv, digest[:]), nil
}

// Verify checks sig against digest using the Ed25519 public key.
func (s *Ed25519Signer) Verify(_ context.Context, digest [32]byte, sig []byte) error {
	if !ed25519.Verify(s.pub, digest[:], sig) {
		return fmt.Errorf("%w: invalid ed25519 signature", probat.ErrValidation)
	}
	return nil
}

// ChallengeInput lists all inputs bound into an anti-TOCTOU ChallengeHash.
type ChallengeInput struct {
	ArtifactSHA256  string
	ArtifactVersion int
	RawArgs         []byte
	EvidenceHashes  []string
	ClaimIDs        []string
	Authorities     []probat.Authority
	Unknowns        []string
	PolicyDigest    string
}

// ComputeChallengeHash binds an approval to the exact artifact SHA-256 and version,
// canonicalized arguments, sorted evidence hashes, claims, resolved authorities,
// declared unknowns, and policy digest.
func ComputeChallengeHash(in ChallengeInput) (string, error) {
	var canonArgs string
	if len(in.RawArgs) > 0 {
		b, err := jcs.CanonicalizeJSON(in.RawArgs)
		if err != nil {
			return "", fmt.Errorf("ledger: canonicalize args: %w", err)
		}
		canonArgs = string(b)
	}
	sortedEv := slices.Clone(in.EvidenceHashes)
	sort.Strings(sortedEv)

	sortedClaims := slices.Clone(in.ClaimIDs)
	sort.Strings(sortedClaims)

	sortedUnknowns := slices.Clone(in.Unknowns)
	sort.Strings(sortedUnknowns)

	authDigests := make([]string, 0, len(in.Authorities))
	for _, a := range in.Authorities {
		sum, err := jcs.SHA256(a)
		if err != nil {
			return "", fmt.Errorf("ledger: hash authority: %w", err)
		}
		authDigests = append(authDigests, hex.EncodeToString(sum[:]))
	}
	sort.Strings(authDigests)

	payload := struct {
		ArtifactSHA256   string   `json:"artifact_sha256,omitempty"`
		ArtifactVersion  int      `json:"artifact_version,omitempty"`
		CanonicalArgs    string   `json:"canonical_args,omitempty"`
		EvidenceHashes   []string `json:"evidence_hashes,omitempty"`
		ClaimIDs         []string `json:"claim_ids,omitempty"`
		AuthorityDigests []string `json:"authority_digests,omitempty"`
		Unknowns         []string `json:"unknowns,omitempty"`
		PolicyDigest     string   `json:"policy_digest,omitempty"`
	}{
		ArtifactSHA256:   in.ArtifactSHA256,
		ArtifactVersion:  in.ArtifactVersion,
		CanonicalArgs:    canonArgs,
		EvidenceHashes:   sortedEv,
		ClaimIDs:         sortedClaims,
		AuthorityDigests: authDigests,
		Unknowns:         sortedUnknowns,
		PolicyDigest:     in.PolicyDigest,
	}
	sum, err := jcs.SHA256(payload)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

type canonicalEntry struct {
	Seq             int64                  `json:"seq"`
	PrevHash        string                 `json:"prev_hash"`
	TenantID        string                 `json:"tenant_id"`
	WorkID          string                 `json:"work_id"`
	Kind            string                 `json:"kind"`
	DecisionID      string                 `json:"decision_id,omitempty"`
	ArtifactID      string                 `json:"artifact_id,omitempty"`
	ChallengeHash   string                 `json:"challenge_hash,omitempty"`
	PayloadRef      string                 `json:"payload_ref,omitempty"`
	ActorID         string                 `json:"actor_id,omitempty"`
	DelegationChain []probat.DelegationHop `json:"delegation_chain,omitempty"`
	DenyReason      string                 `json:"deny_reason,omitempty"`
	Tombstone       bool                   `json:"tombstone,omitempty"`
	CreatedAt       string                 `json:"created_at"`
}

// EntryDigest computes the deterministic JCS SHA-256 digest of an entry (excluding Hash and Signature).
func EntryDigest(e probat.LedgerEntry) ([32]byte, error) {
	return jcs.SHA256(canonicalEntry{
		Seq:             e.Seq,
		PrevHash:        e.PrevHash,
		TenantID:        e.TenantID,
		WorkID:          e.WorkID,
		Kind:            e.Kind,
		DecisionID:      e.DecisionID,
		ArtifactID:      e.ArtifactID,
		ChallengeHash:   e.ChallengeHash,
		PayloadRef:      e.PayloadRef,
		ActorID:         e.ActorID,
		DelegationChain: e.DelegationChain,
		DenyReason:      e.DenyReason,
		Tombstone:       e.Tombstone,
		CreatedAt:       e.CreatedAt.UTC().Format(time.RFC3339Nano),
	})
}

// Store persists and reads append-only hash-chained ledger entries per (TenantID, WorkID).
type Store interface {
	Append(ctx context.Context, entry probat.LedgerEntry) (probat.LedgerEntry, error)
	List(ctx context.Context, tenantID, workID string) ([]probat.LedgerEntry, error)
}

// MemoryStore is a thread-safe in-memory hash-chained ledger Store.
type MemoryStore struct {
	mu      sync.RWMutex
	signer  probat.Signer
	entries map[string][]probat.LedgerEntry // key: tenantID + "\x00" + workID
	now     func() time.Time
}

// NewMemoryStore creates an in-memory ledger Store using signer (optional).
func NewMemoryStore(signer probat.Signer) *MemoryStore {
	return &MemoryStore{
		signer:  signer,
		entries: make(map[string][]probat.LedgerEntry),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// Append computes Seq, PrevHash, Hash, and optional Signature atomically.
func (s *MemoryStore) Append(ctx context.Context, entry probat.LedgerEntry) (probat.LedgerEntry, error) {
	if entry.TenantID == "" || entry.WorkID == "" || entry.Kind == "" {
		return probat.LedgerEntry{}, fmt.Errorf("%w: tenant_id, work_id, and kind are required", probat.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := entry.TenantID + "\x00" + entry.WorkID
	chain := s.entries[k]
	entry.Seq = int64(len(chain)) + 1
	if len(chain) > 0 {
		entry.PrevHash = chain[len(chain)-1].Hash
	} else {
		entry.PrevHash = ""
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.now()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}

	digest, err := EntryDigest(entry)
	if err != nil {
		return probat.LedgerEntry{}, err
	}
	entry.Hash = hex.EncodeToString(digest[:])

	if s.signer != nil {
		sig, err := s.signer.Sign(ctx, digest)
		if err != nil {
			return probat.LedgerEntry{}, fmt.Errorf("ledger: sign entry: %w", err)
		}
		entry.Signature = hex.EncodeToString(sig)
		entry.KeyID = s.signer.KeyID()
	}

	s.entries[k] = append(chain, entry)
	return entry, nil
}

// List returns the ordered ledger entries for (tenantID, workID).
func (s *MemoryStore) List(_ context.Context, tenantID, workID string) ([]probat.LedgerEntry, error) {
	if tenantID == "" || workID == "" {
		return nil, fmt.Errorf("%w: tenant_id and work_id are required", probat.ErrValidation)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	k := tenantID + "\x00" + workID
	return slices.Clone(s.entries[k]), nil
}

// AuditBundle is a self-contained, offline-verifiable compliance dossier for a Work.
type AuditBundle struct {
	Version      string               `json:"version"`
	TenantID     string               `json:"tenant_id"`
	WorkID       string               `json:"work_id"`
	KeyID        string               `json:"key_id,omitempty"`
	PublicKeyHex string               `json:"public_key_hex,omitempty"`
	Entries      []probat.LedgerEntry `json:"entries"`
	Artifacts    []probat.ArtifactRef `json:"artifacts,omitempty"`
	BundleHash   string               `json:"bundle_hash"`
	Signature    string               `json:"signature,omitempty"`
	GeneratedAt  time.Time            `json:"generated_at"`
}

// SealBundle seals bundle with JCS canonical hashing and optional Ed25519 signature.
func SealBundle(ctx context.Context, bundle AuditBundle, signer probat.Signer) (AuditBundle, error) {
	if bundle.Version == "" {
		bundle.Version = "probat.bundle.v1"
	}
	if bundle.GeneratedAt.IsZero() {
		bundle.GeneratedAt = time.Now().UTC()
	}
	bundle.BundleHash = ""
	bundle.Signature = ""
	if signer != nil {
		bundle.KeyID = signer.KeyID()
		if ed, ok := signer.(*Ed25519Signer); ok {
			bundle.PublicKeyHex = hex.EncodeToString(ed.PublicKey())
		}
	}

	digest, err := bundleDigest(bundle)
	if err != nil {
		return AuditBundle{}, err
	}
	bundle.BundleHash = hex.EncodeToString(digest[:])
	if signer != nil {
		sig, err := signer.Sign(ctx, digest)
		if err != nil {
			return AuditBundle{}, fmt.Errorf("ledger: sign bundle: %w", err)
		}
		bundle.Signature = hex.EncodeToString(sig)
	}
	return bundle, nil
}

// VerifyBundle verifies a sealed AuditBundle 100% offline against an explicit Ed25519
// trust anchor pub. Fails closed with probat.ErrUnsigned when pub is empty.
func VerifyBundle(bundle AuditBundle, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: explicit ed25519 public key is required", probat.ErrUnsigned)
	}
	return verifyBundle(bundle, pub)
}

// VerifyBundleWithEmbeddedKey verifies bundle using the PublicKeyHex embedded in the bundle.
// Use VerifyBundle(bundle, trustedPub) in production when validating against a pinned key.
func VerifyBundleWithEmbeddedKey(bundle AuditBundle) error {
	if bundle.PublicKeyHex == "" {
		return fmt.Errorf("%w: bundle has no embedded public_key_hex", probat.ErrUnsigned)
	}
	decoded, err := hex.DecodeString(bundle.PublicKeyHex)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid embedded public_key_hex", probat.ErrUnsigned)
	}
	return verifyBundle(bundle, ed25519.PublicKey(decoded))
}

// VerifyChainOnly verifies only the JCS hash chain and BundleHash without checking
// Ed25519 signatures (intended for unsigned local/dev bundles).
func VerifyChainOnly(bundle AuditBundle) error {
	return verifyBundle(bundle, nil)
}

func verifyBundle(bundle AuditBundle, pub ed25519.PublicKey) error {
	if bundle.BundleHash == "" {
		return errors.New("ledger: missing bundle_hash")
	}
	if len(bundle.Entries) == 0 {
		return errors.New("ledger: bundle has no entries")
	}

	expectedDigest, err := bundleDigest(AuditBundle{
		Version:      bundle.Version,
		TenantID:     bundle.TenantID,
		WorkID:       bundle.WorkID,
		KeyID:        bundle.KeyID,
		PublicKeyHex: bundle.PublicKeyHex,
		Entries:      bundle.Entries,
		Artifacts:    bundle.Artifacts,
		GeneratedAt:  bundle.GeneratedAt,
	})
	if err != nil {
		return err
	}
	if hex.EncodeToString(expectedDigest[:]) != bundle.BundleHash {
		return errors.New("ledger: bundle_hash mismatch (tampered bundle)")
	}
	if len(pub) > 0 {
		if bundle.Signature == "" {
			return fmt.Errorf("%w: missing bundle signature", probat.ErrUnsigned)
		}
		sigBytes, err := hex.DecodeString(bundle.Signature)
		if err != nil || !ed25519.Verify(pub, expectedDigest[:], sigBytes) {
			return errors.New("ledger: invalid bundle signature")
		}
	}

	prevHash := ""
	for i := range bundle.Entries {
		e := bundle.Entries[i]
		wantSeq := int64(i + 1)
		if e.Seq != wantSeq {
			return fmt.Errorf("ledger: entry[%d] seq=%d, want %d", i, e.Seq, wantSeq)
		}
		if e.PrevHash != prevHash {
			return fmt.Errorf("ledger: entry[%d] prev_hash=%q, want %q", i, e.PrevHash, prevHash)
		}
		d, err := EntryDigest(e)
		if err != nil {
			return fmt.Errorf("ledger: entry[%d] digest: %w", i, err)
		}
		if hex.EncodeToString(d[:]) != e.Hash {
			return fmt.Errorf("ledger: entry[%d] hash mismatch", i)
		}
		if len(pub) > 0 {
			if e.Signature == "" {
				return fmt.Errorf("%w: entry[%d] missing signature", probat.ErrUnsigned, i)
			}
			sig, err := hex.DecodeString(e.Signature)
			if err != nil || !ed25519.Verify(pub, d[:], sig) {
				return fmt.Errorf("ledger: entry[%d] invalid ed25519 signature", i)
			}
		}
		prevHash = e.Hash
	}
	return nil
}

func bundleDigest(b AuditBundle) ([32]byte, error) {
	return jcs.SHA256(struct {
		Version      string               `json:"version"`
		TenantID     string               `json:"tenant_id"`
		WorkID       string               `json:"work_id"`
		KeyID        string               `json:"key_id,omitempty"`
		PublicKeyHex string               `json:"public_key_hex,omitempty"`
		Entries      []probat.LedgerEntry `json:"entries"`
		Artifacts    []probat.ArtifactRef `json:"artifacts,omitempty"`
		GeneratedAt  string               `json:"generated_at"`
	}{
		Version:      b.Version,
		TenantID:     b.TenantID,
		WorkID:       b.WorkID,
		KeyID:        b.KeyID,
		PublicKeyHex: b.PublicKeyHex,
		Entries:      b.Entries,
		Artifacts:    b.Artifacts,
		GeneratedAt:  b.GeneratedAt.UTC().Format(time.RFC3339Nano),
	})
}
