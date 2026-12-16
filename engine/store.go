package engine

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/aleconstancio/probat/v2"
)

// ArtifactRecord stores an ArtifactRef alongside its optional LGPD subject key ID
// and AES-GCM sealed PII TokenMap.
type ArtifactRecord struct {
	Ref          probat.ArtifactRef
	WorkID       string
	SubjectID    string
	SealedTokens []byte
}

// Store persists Works, Evidences, Claims, Artifacts, Proposals, and Decisions per TenantID.
type Store interface {
	SaveWork(ctx context.Context, w probat.Work) error
	GetWork(ctx context.Context, tenantID, workID string) (probat.Work, error)
	ListWorks(ctx context.Context, tenantID string) ([]probat.Work, error)

	SaveEvidence(ctx context.Context, ev probat.Evidence) error
	GetEvidence(ctx context.Context, tenantID, evidenceID string) (probat.Evidence, error)
	ListEvidences(ctx context.Context, tenantID string) ([]probat.Evidence, error)
	RevokeEvidence(ctx context.Context, tenantID, evidenceID, revokingID string) error

	SaveClaim(ctx context.Context, clm probat.Claim) error
	GetClaim(ctx context.Context, tenantID, claimID string) (probat.Claim, error)
	ListClaims(ctx context.Context, tenantID, evidenceID string) ([]probat.Claim, error)

	NextArtifactVersion(ctx context.Context, tenantID, workID, name string) (int, error)
	SaveArtifact(ctx context.Context, tenantID, workID string, ref probat.ArtifactRef) error
	SaveArtifactRecord(ctx context.Context, tenantID string, rec ArtifactRecord) error
	GetArtifact(ctx context.Context, tenantID, artifactID string) (ArtifactRecord, error)
	ListArtifacts(ctx context.Context, tenantID, workID string) ([]probat.ArtifactRef, error)

	SaveProposal(ctx context.Context, tenantID string, prop probat.Proposal) error
	GetProposal(ctx context.Context, tenantID, proposalID string) (probat.Proposal, error)

	SaveDecision(ctx context.Context, dec probat.Decision) error
	GetDecision(ctx context.Context, tenantID, decisionID string) (probat.Decision, error)
	ListDecisions(ctx context.Context, tenantID, workID string, status probat.DecisionStatus) ([]probat.Decision, error)
}

// MemoryStore is the default thread-safe in-memory implementation of Store.
type MemoryStore struct {
	mu           sync.RWMutex
	works        map[string]probat.Work
	evidences    map[string]probat.Evidence
	claims       map[string]probat.Claim
	artifacts    map[string][]probat.ArtifactRef
	artifactByID map[string]ArtifactRecord
	proposals    map[string]probat.Proposal
	decisions    map[string]probat.Decision
}

// NewMemoryStore creates an in-memory Engine Store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		works:        make(map[string]probat.Work),
		evidences:    make(map[string]probat.Evidence),
		claims:       make(map[string]probat.Claim),
		artifacts:    make(map[string][]probat.ArtifactRef),
		artifactByID: make(map[string]ArtifactRecord),
		proposals:    make(map[string]probat.Proposal),
		decisions:    make(map[string]probat.Decision),
	}
}

// SaveWork upserts a Work by (TenantID, ID).
func (s *MemoryStore) SaveWork(_ context.Context, w probat.Work) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.works[scopeKey(w.Scope.TenantID, w.ID)] = w
	return nil
}

// GetWork retrieves a Work by (tenantID, workID).
func (s *MemoryStore) GetWork(_ context.Context, tenantID, workID string) (probat.Work, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	w, ok := s.works[scopeKey(tenantID, workID)]
	if !ok {
		return probat.Work{}, fmt.Errorf("%w: work %q not found", probat.ErrNotFound, workID)
	}
	return w, nil
}

// ListWorks returns all Works for tenantID.
func (s *MemoryStore) ListWorks(_ context.Context, tenantID string) ([]probat.Work, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix := tenantID + "\x00"
	var out []probat.Work
	for k := range s.works {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, s.works[k])
		}
	}
	return out, nil
}

// SaveEvidence stores a new Evidence, returning ErrAlreadyExists on duplicate ID.
func (s *MemoryStore) SaveEvidence(_ context.Context, ev probat.Evidence) error {
	k := scopeKey(ev.Scope.TenantID, ev.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.evidences[k]; exists {
		return probat.ErrAlreadyExists
	}
	s.evidences[k] = ev
	return nil
}

// GetEvidence retrieves Evidence by (tenantID, evidenceID).
func (s *MemoryStore) GetEvidence(_ context.Context, tenantID, evidenceID string) (probat.Evidence, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ev, ok := s.evidences[scopeKey(tenantID, evidenceID)]
	if !ok {
		return probat.Evidence{}, fmt.Errorf("%w: evidence %q not found", probat.ErrNotFound, evidenceID)
	}
	return ev, nil
}

// ListEvidences returns all Evidences for tenantID.
func (s *MemoryStore) ListEvidences(_ context.Context, tenantID string) ([]probat.Evidence, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix := tenantID + "\x00"
	var out []probat.Evidence
	for k := range s.evidences {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, s.evidences[k])
		}
	}
	return out, nil
}

// RevokeEvidence marks evidenceID as revoked by revokingID.
func (s *MemoryStore) RevokeEvidence(_ context.Context, tenantID, evidenceID, revokingID string) error {
	k := scopeKey(tenantID, evidenceID)
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.evidences[k]
	if !ok {
		return probat.ErrNotFound
	}
	ev.RevokedBy = revokingID
	s.evidences[k] = ev
	return nil
}

// SaveClaim stores a Claim, returning ErrAlreadyExists on duplicate ID.
func (s *MemoryStore) SaveClaim(_ context.Context, clm probat.Claim) error {
	k := scopeKey(clm.Scope.TenantID, clm.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.claims[k]; exists {
		return probat.ErrAlreadyExists
	}
	s.claims[k] = clm
	return nil
}

// GetClaim retrieves Claim by (tenantID, claimID).
func (s *MemoryStore) GetClaim(_ context.Context, tenantID, claimID string) (probat.Claim, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	clm, ok := s.claims[scopeKey(tenantID, claimID)]
	if !ok {
		return probat.Claim{}, fmt.Errorf("%w: claim %q not found", probat.ErrNotFound, claimID)
	}
	return clm, nil
}

// ListClaims returns all Claims for tenantID, optionally filtered by evidenceID.
func (s *MemoryStore) ListClaims(_ context.Context, tenantID, evidenceID string) ([]probat.Claim, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix := tenantID + "\x00"
	var out []probat.Claim
	for k := range s.claims {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			clm := s.claims[k]
			if evidenceID != "" && clm.EvidenceID != evidenceID {
				continue
			}
			out = append(out, clm)
		}
	}
	return out, nil
}

// NextArtifactVersion returns the next monotonic version number for (workID, name).
func (s *MemoryStore) NextArtifactVersion(_ context.Context, tenantID, workID, name string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	existing := s.artifacts[scopeKey(tenantID, workID)]
	ver := 1
	for i := range existing {
		if existing[i].Name == name && existing[i].Version >= ver {
			ver = existing[i].Version + 1
		}
	}
	return ver, nil
}

// SaveArtifact appends ref to workID's artifact list.
func (s *MemoryStore) SaveArtifact(ctx context.Context, tenantID, workID string, ref probat.ArtifactRef) error {
	return s.SaveArtifactRecord(ctx, tenantID, ArtifactRecord{Ref: ref, WorkID: workID})
}

// SaveArtifactRecord appends rec to workID's artifact list and indexes it by ID.
func (s *MemoryStore) SaveArtifactRecord(_ context.Context, tenantID string, rec ArtifactRecord) error {
	wk := scopeKey(tenantID, rec.WorkID)
	ak := scopeKey(tenantID, rec.Ref.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.artifacts[wk] = append(s.artifacts[wk], rec.Ref)
	rec.SealedTokens = slices.Clone(rec.SealedTokens)
	s.artifactByID[ak] = rec
	return nil
}

// GetArtifact retrieves an ArtifactRecord by (tenantID, artifactID).
func (s *MemoryStore) GetArtifact(_ context.Context, tenantID, artifactID string) (ArtifactRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.artifactByID[scopeKey(tenantID, artifactID)]
	if !ok {
		return ArtifactRecord{}, fmt.Errorf("%w: artifact %q not found", probat.ErrNotFound, artifactID)
	}
	rec.SealedTokens = slices.Clone(rec.SealedTokens)
	return rec, nil
}

// ListArtifacts returns all ArtifactRefs for (tenantID, workID).
func (s *MemoryStore) ListArtifacts(_ context.Context, tenantID, workID string) ([]probat.ArtifactRef, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.artifacts[scopeKey(tenantID, workID)]), nil
}

// SaveProposal persists a Proposal.
func (s *MemoryStore) SaveProposal(_ context.Context, tenantID string, prop probat.Proposal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proposals[scopeKey(tenantID, prop.ID)] = prop
	return nil
}

// GetProposal retrieves a Proposal by (tenantID, proposalID).
func (s *MemoryStore) GetProposal(_ context.Context, tenantID, proposalID string) (probat.Proposal, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prop, ok := s.proposals[scopeKey(tenantID, proposalID)]
	if !ok {
		return probat.Proposal{}, probat.ErrNotFound
	}
	return prop, nil
}

// SaveDecision upserts a Decision by (TenantID, ID).
func (s *MemoryStore) SaveDecision(_ context.Context, dec probat.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decisions[scopeKey(dec.Scope.TenantID, dec.ID)] = dec
	return nil
}

// GetDecision retrieves a Decision by (tenantID, decisionID).
func (s *MemoryStore) GetDecision(_ context.Context, tenantID, decisionID string) (probat.Decision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dec, ok := s.decisions[scopeKey(tenantID, decisionID)]
	if !ok {
		return probat.Decision{}, probat.ErrNotFound
	}
	return dec, nil
}

// ListDecisions returns Decisions for tenantID, optionally filtered by workID and status.
func (s *MemoryStore) ListDecisions(_ context.Context, tenantID, workID string, status probat.DecisionStatus) ([]probat.Decision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix := tenantID + "\x00"
	var out []probat.Decision
	for k := range s.decisions {
		if len(k) < len(prefix) || k[:len(prefix)] != prefix {
			continue
		}
		dec := s.decisions[k]
		if workID != "" && dec.WorkID != workID {
			continue
		}
		if status != "" && dec.Status != status {
			continue
		}
		out = append(out, dec)
	}
	return out, nil
}
