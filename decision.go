package probat

import (
	"encoding/json"
	"time"
)

// Work represents the professional unit of work (matter, case, tax return) under which
// evidence, claims, artifacts, proposals, decisions, and ledger entries are grouped.
type Work struct {
	ID        string    `json:"id"`
	Scope     Scope     `json:"scope"`
	Title     string    `json:"title,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Treatment classifies the normative standing of an Authority source.
type Treatment string

// Authority treatment values.
const (
	TreatmentBinding    Treatment = "binding"
	TreatmentPersuasive Treatment = "persuasive"
	TreatmentOverruled  Treatment = "overruled"
	TreatmentSuperseded Treatment = "superseded"
	TreatmentAmended    Treatment = "amended"
)

// Authority represents domain normative standing, orthogonal to TrustLevel.
// TrustLevel measures authenticity/provenance; Authority measures whether a source
// counts in a jurisdiction at a given effective date.
type Authority struct {
	Issuer        string    `json:"issuer"`
	Jurisdiction  string    `json:"jurisdiction,omitempty"`
	Level         string    `json:"level,omitempty"`
	Treatment     Treatment `json:"treatment"`
	EffectiveFrom time.Time `json:"effective_from,omitempty"`
	EffectiveTo   time.Time `json:"effective_to,omitempty"`
	Precedence    int       `json:"precedence,omitempty"`
}

// ValidAt reports whether the Authority is effective and not overruled/superseded at t.
func (a Authority) ValidAt(t time.Time) bool {
	if a.Treatment == TreatmentOverruled || a.Treatment == TreatmentSuperseded {
		return false
	}
	if !a.EffectiveFrom.IsZero() && t.Before(a.EffectiveFrom) {
		return false
	}
	if !a.EffectiveTo.IsZero() && t.After(a.EffectiveTo) {
		return false
	}
	return true
}

// Evidence is an immutable primary source or document excerpt anchored by SHA-256.
type Evidence struct {
	ID            string     `json:"id"`
	Scope         Scope      `json:"scope"`
	SourceURI     string     `json:"source_uri"`
	ContentSHA256 string     `json:"content_sha256"`
	RawContent    string     `json:"raw_content,omitempty"`
	Trust         TrustLevel `json:"trust"`
	Authority     *Authority `json:"authority,omitempty"`
	CapturedAt    time.Time  `json:"captured_at"`
	RevokedBy     string     `json:"revoked_by,omitempty"`
}

// ClaimStatus tracks the validity lifecycle of a span-anchored Claim.
type ClaimStatus string

// Claim lifecycle states.
const (
	ClaimActive   ClaimStatus = "active"
	ClaimConflict ClaimStatus = "conflict"
	ClaimRevoked  ClaimStatus = "revoked"
)

// Claim is a lightweight proposition anchored to an Evidence source by a verbatim quote/span.
// It carries epistemic form without forcing callers into an RDF triple schema.
type Claim struct {
	ID            string      `json:"id"`
	Scope         Scope       `json:"scope"`
	EvidenceID    string      `json:"evidence_id"`
	Text          string      `json:"text"`
	VerbatimQuote string      `json:"verbatim_quote"`
	ByteStart     int         `json:"byte_start,omitempty"`
	ByteEnd       int         `json:"byte_end,omitempty"`
	Trust         TrustLevel  `json:"trust"`
	Authority     *Authority  `json:"authority,omitempty"`
	ValidFrom     time.Time   `json:"valid_from,omitempty"`
	ValidUntil    *time.Time  `json:"valid_until,omitempty"`
	Status        ClaimStatus `json:"status"`
}

// Alternative records a candidate option considered during deliberation.
type Alternative struct {
	Action  string   `json:"action"`
	Summary string   `json:"summary"`
	Pros    []string `json:"pros,omitempty"`
	Cons    []string `json:"cons,omitempty"`
}

// Proposal is the seam between any untrusted deliberation plane (agent/LLM) and
// Probat's deterministic verification, confirmation, and ledger substrate.
type Proposal struct {
	ID           string          `json:"id,omitempty"`
	WorkID       string          `json:"work_id"`
	ActorID      string          `json:"actor_id"`
	Action       string          `json:"action"`
	Privilege    Privilege       `json:"privilege,omitempty"`
	Args         json.RawMessage `json:"args,omitempty"`
	Artifact     *ArtifactRef    `json:"artifact,omitempty"`
	EvidenceIDs  []string        `json:"evidence_ids,omitempty"`
	ClaimIDs     []string        `json:"claim_ids,omitempty"`
	Alternatives []Alternative   `json:"alternatives,omitempty"`
	Assumptions  []string        `json:"assumptions,omitempty"`
	Unknowns     []string        `json:"unknowns,omitempty"`
	Dissent      []string        `json:"dissent,omitempty"`
	PolicyDigest string          `json:"policy_digest,omitempty"`
}

// DecisionStatus tracks the lifecycle of an adjudicated Proposal.
type DecisionStatus string

// Decision lifecycle states.
const (
	DecisionProposed        DecisionStatus = "proposed"
	DecisionApproved        DecisionStatus = "approved"
	DecisionRejected        DecisionStatus = "rejected"
	DecisionEscalated       DecisionStatus = "escalated"
	DecisionAbstained       DecisionStatus = "abstained"
	DecisionExecuting       DecisionStatus = "executing"
	DecisionExecuted        DecisionStatus = "executed"
	DecisionOutcomeRecorded DecisionStatus = "outcome_recorded"
)

// PolicyResult records the deterministic outcome of a single Gate or PolicyEngine check.
type PolicyResult struct {
	Name    string       `json:"name"`
	Kind    DecisionKind `json:"kind"`
	Reason  string       `json:"reason,omitempty"`
	Code    string       `json:"code,omitempty"`
	Checked time.Time    `json:"checked_at"`
}

// Decision is the structured, deterministic adjudication record for a Proposal.
// ChallengeHash binds approvals to the exact artifact, canonical args, evidence
// hashes, claims, authorities, unknowns, and policy digest to prevent TOCTOU drift.
type Decision struct {
	ID                  string         `json:"id"`
	WorkID              string         `json:"work_id"`
	ProposalID          string         `json:"proposal_id"`
	Scope               Scope          `json:"scope"`
	ProposerID          string         `json:"proposer_id"`
	Status              DecisionStatus `json:"status"`
	ChallengeHash       string         `json:"challenge_hash"`
	ClaimIDs            []string       `json:"claim_ids,omitempty"`
	ResolvedAuthorities []Authority    `json:"resolved_authorities,omitempty"`
	PolicyResults       []PolicyResult `json:"policy_results,omitempty"`
	Unknowns            []string       `json:"unknowns,omitempty"`
	ApprovalID          string         `json:"approval_id,omitempty"`
	DecidedBy           string         `json:"decided_by,omitempty"`
	Reason              string         `json:"reason,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

// Outcome links an executed Decision to its observed post-execution result.
type Outcome struct {
	DecisionID  string    `json:"decision_id"`
	Status      string    `json:"status"`
	Summary     string    `json:"summary,omitempty"`
	PayloadHash string    `json:"payload_hash,omitempty"`
	RecordedAt  time.Time `json:"recorded_at"`
}

// LedgerEntry is a single immutable, hash-chained, signed record in a Work's audit trail,
// aligned with IETF Agent Audit Trail (AAT) fields (prev_hash, delegation_chain, deny_reason, tombstone).
// Plaintext PII must never be written into LedgerEntry; reference sealed vaults instead.
type LedgerEntry struct {
	Seq             int64           `json:"seq"`
	PrevHash        string          `json:"prev_hash"`
	Hash            string          `json:"hash"`
	Signature       string          `json:"signature,omitempty"`
	KeyID           string          `json:"key_id,omitempty"`
	TenantID        string          `json:"tenant_id"`
	WorkID          string          `json:"work_id"`
	Kind            string          `json:"kind"`
	DecisionID      string          `json:"decision_id,omitempty"`
	ArtifactID      string          `json:"artifact_id,omitempty"`
	ChallengeHash   string          `json:"challenge_hash,omitempty"`
	PayloadRef      string          `json:"payload_ref,omitempty"`
	ActorID         string          `json:"actor_id,omitempty"`
	DelegationChain []DelegationHop `json:"delegation_chain,omitempty"`
	DenyReason      string          `json:"deny_reason,omitempty"`
	Tombstone       bool            `json:"tombstone,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}
