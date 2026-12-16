// Package engine provides Probat's pluggable decision, artifact verification,
// anti-TOCTOU human confirmation, and signed ledger orchestration layer.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/guard"
	"github.com/aleconstancio/probat/v2/internal/id"
	"github.com/aleconstancio/probat/v2/ledger"
)

// Option configures an Engine instance.
type Option func(*Engine)

// WithStore sets the durable persistence Store (default: MemoryStore).
func WithStore(s Store) Option {
	return func(e *Engine) {
		if s != nil {
			e.store = s
		}
	}
}

// WithSigner sets the cryptographic Signer for ledger entries and AuditBundles.
func WithSigner(s probat.Signer) Option {
	return func(e *Engine) {
		if s != nil {
			e.signer = s
		}
	}
}

// WithLedger sets the append-only Ledger store.
func WithLedger(l ledger.Store) Option {
	return func(e *Engine) {
		if l != nil {
			e.ledger = l
		}
	}
}

// WithGate sets the deterministic Gate (default: IFCGate).
func WithGate(g probat.Gate) Option {
	return func(e *Engine) {
		if g != nil {
			e.gate = g
		}
	}
}

// WithAuthorityResolver sets the domain AuthorityResolver port.
func WithAuthorityResolver(r probat.AuthorityResolver) Option {
	return func(e *Engine) {
		e.authority = r
	}
}

// WithPolicyEngine sets the domain PolicyEngine port.
func WithPolicyEngine(p probat.PolicyEngine) Option {
	return func(e *Engine) {
		e.policy = p
	}
}

// WithAnonymizer sets the PII Anonymizer (default: LGPDProfile).
func WithAnonymizer(a *guard.Anonymizer) Option {
	return func(e *Engine) {
		e.anonymizer = a
	}
}

// WithVault sets the TokenVault used to seal PII across async confirmations.
func WithVault(v guard.TokenVault) Option {
	return func(e *Engine) {
		if v != nil {
			e.vault = v
		}
	}
}

// WithObserver sets an optional structured audit Observer.
func WithObserver(o probat.Observer) Option {
	return func(e *Engine) {
		e.observer = o
	}
}

// WithVerifiers appends deterministic post-generation Verifiers for deliverables.
func WithVerifiers(vs ...probat.Verifier) Option {
	return func(e *Engine) {
		e.verifiers = append(e.verifiers, vs...)
	}
}

// Engine is the primary in-process entry point for Probat.
type Engine struct {
	mu              sync.Mutex
	store           Store
	signer          probat.Signer
	ledger          ledger.Store
	gate            probat.Gate
	authority       probat.AuthorityResolver
	policy          probat.PolicyEngine
	anonymizer      *guard.Anonymizer
	vault           guard.TokenVault
	observer        probat.Observer
	verifiers       []probat.Verifier
	revokedMandates map[string]string
	now             func() time.Time
}

// New constructs an Engine with safe deterministic defaults (ephemeral Ed25519 signer,
// in-memory Store and hash-chained ledger, IFCGate, LGPD Anonymizer, and KeyringVault).
func New(opts ...Option) (*Engine, error) {
	signer, err := ledger.GenerateEd25519Signer()
	if err != nil {
		return nil, err
	}
	e := &Engine{
		store:           NewMemoryStore(),
		signer:          signer,
		gate:            &guard.IFCGate{},
		anonymizer:      guard.NewAnonymizer(guard.LGPDProfile()),
		vault:           guard.NewKeyringVault(),
		revokedMandates: make(map[string]string),
		now:             func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	if e.ledger == nil {
		e.ledger = ledger.NewMemoryStore(e.signer)
	}
	return e, nil
}

// Signer returns the Engine's configured Signer.
func (e *Engine) Signer() probat.Signer { return e.signer }

// CreateWork creates or updates a Work unit under scope.
func (e *Engine) CreateWork(ctx context.Context, w probat.Work) (probat.Work, error) {
	if err := w.Scope.Validate(); err != nil {
		return probat.Work{}, err
	}
	if w.ID == "" {
		w.ID = id.New("work-")
	}
	if w.Status == "" {
		w.Status = "open"
	}
	now := e.now()
	if w.CreatedAt.IsZero() {
		w.CreatedAt = now
	}
	w.UpdatedAt = now
	if err := e.store.SaveWork(ctx, w); err != nil {
		return probat.Work{}, err
	}
	return w, nil
}

// GetWork retrieves a Work by ID within scope.
func (e *Engine) GetWork(ctx context.Context, scope probat.Scope, workID string) (probat.Work, error) {
	if err := scope.Validate(); err != nil {
		return probat.Work{}, err
	}
	return e.store.GetWork(ctx, scope.TenantID, workID)
}

// ListWorks lists all Works within scope's tenant.
func (e *Engine) ListWorks(ctx context.Context, scope probat.Scope) ([]probat.Work, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	return e.store.ListWorks(ctx, scope.TenantID)
}

// ListEvidences lists all Evidences within scope's tenant.
func (e *Engine) ListEvidences(ctx context.Context, scope probat.Scope) ([]probat.Evidence, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	return e.store.ListEvidences(ctx, scope.TenantID)
}

// ListClaims lists Claims within scope's tenant, optionally filtered by evidenceID.
func (e *Engine) ListClaims(ctx context.Context, scope probat.Scope, evidenceID string) ([]probat.Claim, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	return e.store.ListClaims(ctx, scope.TenantID, evidenceID)
}

// ListArtifacts lists all ArtifactRefs for workID within scope's tenant.
func (e *Engine) ListArtifacts(ctx context.Context, scope probat.Scope, workID string) ([]probat.ArtifactRef, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	return e.store.ListArtifacts(ctx, scope.TenantID, workID)
}

// ListDecisions lists Decisions within scope's tenant, optionally filtered by workID and status.
func (e *Engine) ListDecisions(ctx context.Context, scope probat.Scope, workID string, status probat.DecisionStatus) ([]probat.Decision, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	return e.store.ListDecisions(ctx, scope.TenantID, workID, status)
}

// ListLedger returns the ordered hash-chained LedgerEntries for workID within scope's tenant.
func (e *Engine) ListLedger(ctx context.Context, scope probat.Scope, workID string) ([]probat.LedgerEntry, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	return e.ledger.List(ctx, scope.TenantID, workID)
}

// RegisterEvidence stores an immutable primary source anchored by SHA-256.
func (e *Engine) RegisterEvidence(ctx context.Context, ev probat.Evidence) (probat.Evidence, error) {
	if err := ev.Scope.Validate(); err != nil {
		return probat.Evidence{}, err
	}
	if ev.ID == "" {
		ev.ID = id.New("ev-")
	}
	if ev.SourceURI == "" {
		return probat.Evidence{}, fmt.Errorf("%w: evidence source_uri is required", probat.ErrValidation)
	}
	if ev.Trust == 0 {
		ev.Trust = probat.TrustUntrustedExternal
	}
	if ev.CapturedAt.IsZero() {
		ev.CapturedAt = e.now()
	}
	if ev.RawContent != "" {
		sum := sha256.Sum256([]byte(ev.RawContent))
		computed := hex.EncodeToString(sum[:])
		if ev.ContentSHA256 != "" && ev.ContentSHA256 != computed {
			return probat.Evidence{}, fmt.Errorf("%w: evidence sha256 mismatch", probat.ErrValidation)
		}
		ev.ContentSHA256 = computed
	} else if ev.ContentSHA256 == "" {
		return probat.Evidence{}, fmt.Errorf("%w: evidence content_sha256 or raw_content is required", probat.ErrValidation)
	}

	if err := e.store.SaveEvidence(ctx, ev); err != nil {
		return probat.Evidence{}, err
	}
	return ev, nil
}

// RevokeMandate marks mandateID as revoked in scope's tenant, cascading to invalidate
// any proposals or pending approvals whose delegation chain includes mandateID.
// If workID is non-empty, a signed mandate.revoked entry is appended to the ledger.
func (e *Engine) RevokeMandate(ctx context.Context, scope probat.Scope, mandateID, workID, reason string) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if mandateID == "" {
		return fmt.Errorf("%w: mandate_id is required", probat.ErrValidation)
	}
	if reason == "" {
		reason = "mandate revoked"
	}
	e.mu.Lock()
	e.revokedMandates[scopeKey(scope.TenantID, mandateID)] = reason
	e.mu.Unlock()

	if workID != "" {
		if _, err := e.ledger.Append(ctx, probat.LedgerEntry{
			TenantID:        scope.TenantID,
			WorkID:          workID,
			Kind:            "mandate.revoked",
			PayloadRef:      mandateID,
			ActorID:         scope.ActorID,
			DelegationChain: scope.DelegationChain,
			DenyReason:      reason,
		}); err != nil {
			return err
		}
	}
	return nil
}

// IsMandateRevoked reports whether mandateID has been revoked in tenantID.
func (e *Engine) IsMandateRevoked(tenantID, mandateID string) bool {
	if tenantID == "" || mandateID == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.revokedMandates[scopeKey(tenantID, mandateID)]
	return ok
}

func (e *Engine) checkScopeMandatesLocked(s probat.Scope, now time.Time) (string, bool) {
	if s.ExpiredAt(now) {
		return "delegation mandate expired", true
	}
	for _, mid := range s.AllMandateIDs() {
		if reason, ok := e.revokedMandates[scopeKey(s.TenantID, mid)]; ok {
			return fmt.Sprintf("mandate %q revoked: %s", mid, reason), true
		}
	}
	return "", false
}

// RevokeEvidence marks an existing Evidence as revoked by revokingID, invalidating
// any pending approvals that depend on it.
func (e *Engine) RevokeEvidence(ctx context.Context, scope probat.Scope, evidenceID, revokingID string) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if evidenceID == "" || revokingID == "" {
		return fmt.Errorf("%w: evidence_id and revoking_id are required", probat.ErrValidation)
	}
	return e.store.RevokeEvidence(ctx, scope.TenantID, evidenceID, revokingID)
}

// RegisterClaim anchors a lightweight Claim to an existing Evidence by verbatim quote.
func (e *Engine) RegisterClaim(ctx context.Context, clm probat.Claim) (probat.Claim, error) {
	if err := clm.Scope.Validate(); err != nil {
		return probat.Claim{}, err
	}
	if clm.EvidenceID == "" || strings.TrimSpace(clm.Text) == "" || strings.TrimSpace(clm.VerbatimQuote) == "" {
		return probat.Claim{}, fmt.Errorf("%w: evidence_id, text, and verbatim_quote are required", probat.ErrValidation)
	}
	ev, err := e.store.GetEvidence(ctx, clm.Scope.TenantID, clm.EvidenceID)
	if err != nil {
		return probat.Claim{}, err
	}
	if ev.RevokedBy != "" {
		return probat.Claim{}, fmt.Errorf("%w: evidence %q was revoked", probat.ErrStaleApproval, clm.EvidenceID)
	}
	if ev.RawContent != "" {
		idx := strings.Index(ev.RawContent, clm.VerbatimQuote)
		if idx < 0 {
			return probat.Claim{}, fmt.Errorf("%w: verbatim_quote not found in evidence %q", probat.ErrValidation, clm.EvidenceID)
		}
		clm.ByteStart = idx
		clm.ByteEnd = idx + len(clm.VerbatimQuote)
	}
	if clm.ID == "" {
		clm.ID = id.New("clm-")
	}
	if clm.Trust == 0 {
		clm.Trust = ev.Trust
	} else {
		clm.Trust = probat.MinTrust(clm.Trust, ev.Trust)
	}
	if clm.Authority == nil && ev.Authority != nil {
		cp := *ev.Authority
		clm.Authority = &cp
	}
	if clm.Status == "" {
		clm.Status = probat.ClaimActive
	}
	if err := e.store.SaveClaim(ctx, clm); err != nil {
		return probat.Claim{}, err
	}
	return clm, nil
}

// CommitArtifactRequest describes a deliverable artifact to verify, mask/seal, version, and log.
type CommitArtifactRequest struct {
	WorkID      string   `json:"work_id"`
	Name        string   `json:"name"`
	MediaType   string   `json:"media_type,omitempty"`
	Content     string   `json:"content"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	SubjectID   string   `json:"subject_id,omitempty"` // optional LGPD subject key for crypto-shreddable PII sealing
}

// CommitArtifactResult returns the versioned ArtifactRef, masked content (if anonymized),
// sealed PII token map (if any), and the recorded LedgerEntry.
type CommitArtifactResult struct {
	Artifact      probat.ArtifactRef `json:"artifact"`
	MaskedContent string             `json:"masked_content"`
	SealedTokens  []byte             `json:"sealed_tokens,omitempty"`
	Entry         probat.LedgerEntry `json:"entry"`
}

// CommitArtifact verifies citations against registered EvidenceIDs, masks and seals PII,
// versions the deliverable, and appends a signed LedgerEntry.
func (e *Engine) CommitArtifact(ctx context.Context, scope probat.Scope, req CommitArtifactRequest) (CommitArtifactResult, error) {
	if err := scope.Validate(); err != nil {
		return CommitArtifactResult{}, err
	}
	if req.WorkID == "" || req.Name == "" || req.Content == "" {
		return CommitArtifactResult{}, fmt.Errorf("%w: work_id, name, and content are required", probat.ErrValidation)
	}

	minTrust := probat.TrustHumanArbitrated
	for _, evID := range req.EvidenceIDs {
		ev, err := e.store.GetEvidence(ctx, scope.TenantID, evID)
		if err != nil {
			return CommitArtifactResult{}, err
		}
		if ev.RevokedBy != "" {
			return CommitArtifactResult{}, fmt.Errorf("%w: evidence %q was revoked", probat.ErrStaleApproval, evID)
		}
		minTrust = probat.MinTrust(minTrust, ev.Trust)
	}
	if len(req.EvidenceIDs) == 0 {
		minTrust = probat.TrustAgentInference
	}

	for _, v := range e.verifiers {
		viols, err := v.Verify(ctx, req.Content, nil)
		if err != nil {
			return CommitArtifactResult{}, err
		}
		if len(viols) > 0 {
			return CommitArtifactResult{}, fmt.Errorf("%w: verifier %s: %s", probat.ErrValidation, v.Name(), viols[0].Message)
		}
	}

	masked := req.Content
	var sealed []byte
	subj := req.SubjectID
	if e.anonymizer != nil {
		var tm *guard.TokenMap
		masked, tm = e.anonymizer.AnonymizePII(req.Content)
		if e.vault != nil && tm != nil && tm.Len() > 0 {
			if subj == "" {
				subj = req.WorkID
			}
			var err error
			sealed, err = e.vault.Seal(ctx, scope, subj, tm)
			if err != nil {
				return CommitArtifactResult{}, err
			}
		}
	}

	sum := sha256.Sum256([]byte(req.Content))
	mediaType := req.MediaType
	if mediaType == "" {
		mediaType = "text/plain"
	}

	ver, err := e.store.NextArtifactVersion(ctx, scope.TenantID, req.WorkID, req.Name)
	if err != nil {
		return CommitArtifactResult{}, err
	}
	ref := probat.ArtifactRef{
		ID:            id.New("art-"),
		Name:          req.Name,
		MediaType:     mediaType,
		Version:       ver,
		ContentSHA256: hex.EncodeToString(sum[:]),
		SizeBytes:     int64(len(req.Content)),
		Trust:         minTrust,
		Status:        probat.ArtifactVerified,
		SourceIDs:     slices.Clone(req.EvidenceIDs),
		CreatedAt:     e.now(),
	}
	if saveErr := e.store.SaveArtifactRecord(ctx, scope.TenantID, ArtifactRecord{
		Ref:          ref,
		WorkID:       req.WorkID,
		SubjectID:    subj,
		SealedTokens: sealed,
	}); saveErr != nil {
		return CommitArtifactResult{}, saveErr
	}

	entry, err := e.ledger.Append(ctx, probat.LedgerEntry{
		TenantID:   scope.TenantID,
		WorkID:     req.WorkID,
		Kind:       "artifact.committed",
		ArtifactID: ref.ID,
		ActorID:    scope.ActorID,
		PayloadRef: ref.ContentSHA256,
	})
	if err != nil {
		return CommitArtifactResult{}, err
	}
	return CommitArtifactResult{
		Artifact:      ref,
		MaskedContent: masked,
		SealedTokens:  sealed,
		Entry:         entry,
	}, nil
}

// Propose evaluates a Proposal deterministically against evidence validity,
// AuthorityResolver, PolicyEngine, and Gates, returning a Decision and appending a LedgerEntry.
func (e *Engine) Propose(ctx context.Context, scope probat.Scope, prop probat.Proposal) (probat.Decision, error) {
	if err := scope.Validate(); err != nil {
		return probat.Decision{}, err
	}
	if prop.WorkID == "" || prop.Action == "" {
		return probat.Decision{}, fmt.Errorf("%w: work_id and action are required", probat.ErrValidation)
	}
	if prop.ActorID == "" {
		prop.ActorID = scope.ActorID
	}
	if prop.ID == "" {
		prop.ID = id.New("prop-")
	}

	now := e.now()
	e.mu.Lock()
	revReason, revoked := e.checkScopeMandatesLocked(scope, now)
	e.mu.Unlock()
	if revoked {
		_, _ = e.ledger.Append(ctx, probat.LedgerEntry{
			TenantID:        scope.TenantID,
			WorkID:          prop.WorkID,
			Kind:            "proposal.mandate_revoked",
			ActorID:         prop.ActorID,
			DelegationChain: scope.DelegationChain,
			DenyReason:      revReason,
		})
		return probat.Decision{}, fmt.Errorf("%w: %s", probat.ErrMandateRevoked, revReason)
	}
	if eff := scope.EffectivePrivilege(); eff > 0 && prop.Privilege > eff {
		reason := fmt.Sprintf("action privilege %s exceeds delegated ceiling %s", prop.Privilege, eff)
		_, _ = e.ledger.Append(ctx, probat.LedgerEntry{
			TenantID:        scope.TenantID,
			WorkID:          prop.WorkID,
			Kind:            "proposal.delegation_escalation",
			ActorID:         prop.ActorID,
			DelegationChain: scope.DelegationChain,
			DenyReason:      reason,
		})
		return probat.Decision{}, fmt.Errorf("%w: %s", probat.ErrDelegationEscalation, reason)
	}

	minTrust := probat.TrustHumanArbitrated
	var evidences []probat.Evidence
	var claims []probat.Claim
	var authorities []probat.Authority
	var evHashes []string
	var results []probat.PolicyResult
	staleOrInvalid := ""

	for _, evID := range prop.EvidenceIDs {
		ev, err := e.store.GetEvidence(ctx, scope.TenantID, evID)
		if err != nil {
			staleOrInvalid = err.Error()
			break
		}
		if ev.RevokedBy != "" {
			staleOrInvalid = fmt.Sprintf("evidence %q revoked by %s", evID, ev.RevokedBy)
			break
		}
		var resolved *probat.Authority
		if e.authority != nil {
			auth, authErr := e.authority.Resolve(ctx, ev)
			if authErr != nil {
				staleOrInvalid = fmt.Sprintf("authority resolution failed for %q: %v", evID, authErr)
				break
			}
			resolved = &auth
		} else if ev.Authority != nil {
			resolved = ev.Authority
		}
		if resolved != nil {
			if !resolved.ValidAt(now) {
				staleOrInvalid = fmt.Sprintf("authority for %q (%s) not valid at %s", evID, resolved.Issuer, now.Format(time.RFC3339))
				break
			}
			authorities = append(authorities, *resolved)
		}
		minTrust = probat.MinTrust(minTrust, ev.Trust)
		evHashes = append(evHashes, ev.ContentSHA256)
		evidences = append(evidences, ev)
	}

	if staleOrInvalid == "" {
		for _, clmID := range prop.ClaimIDs {
			clm, err := e.store.GetClaim(ctx, scope.TenantID, clmID)
			if err != nil {
				staleOrInvalid = err.Error()
				break
			}
			if clm.Status == probat.ClaimRevoked {
				staleOrInvalid = fmt.Sprintf("claim %q is revoked", clmID)
				break
			}
			ev, err := e.store.GetEvidence(ctx, scope.TenantID, clm.EvidenceID)
			if err != nil || ev.RevokedBy != "" {
				staleOrInvalid = fmt.Sprintf("claim %q relies on revoked or missing evidence %q", clmID, clm.EvidenceID)
				break
			}
			minTrust = probat.MinTrust(minTrust, clm.Trust)
			claims = append(claims, clm)
		}
	}

	if len(prop.EvidenceIDs) == 0 && len(prop.ClaimIDs) == 0 {
		minTrust = probat.TrustAgentInference
	}
	if prop.Artifact != nil && prop.Artifact.Trust != 0 {
		minTrust = probat.MinTrust(minTrust, prop.Artifact.Trust)
	}

	artSHA := ""
	artVer := 0
	if prop.Artifact != nil {
		artSHA = prop.Artifact.ContentSHA256
		artVer = prop.Artifact.Version
	}
	ch, err := ledger.ComputeChallengeHash(ledger.ChallengeInput{
		ArtifactSHA256:  artSHA,
		ArtifactVersion: artVer,
		RawArgs:         prop.Args,
		EvidenceHashes:  evHashes,
		ClaimIDs:        prop.ClaimIDs,
		Authorities:     authorities,
		Unknowns:        prop.Unknowns,
		PolicyDigest:    prop.PolicyDigest,
	})
	if err != nil {
		return probat.Decision{}, err
	}

	dec := probat.Decision{
		ID:                  id.New("dec-"),
		WorkID:              prop.WorkID,
		ProposalID:          prop.ID,
		Scope:               scope,
		ProposerID:          prop.ActorID,
		ChallengeHash:       ch,
		ClaimIDs:            slices.Clone(prop.ClaimIDs),
		ResolvedAuthorities: authorities,
		Unknowns:            slices.Clone(prop.Unknowns),
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	if staleOrInvalid != "" {
		dec.Status = probat.DecisionRejected
		dec.Reason = staleOrInvalid
		results = append(results, probat.PolicyResult{
			Name:    "evidence_validity",
			Kind:    probat.DecisionBlock,
			Reason:  staleOrInvalid,
			Checked: now,
		})
	} else {
		bestKind := probat.DecisionAllow
		bestReason := ""

		if e.policy != nil {
			peResults, peErr := e.policy.Evaluate(ctx, prop, probat.EvalContext{
				Scope:        scope,
				SessionTrust: minTrust,
				Evidences:    evidences,
				Claims:       claims,
				Authorities:  authorities,
				AsOf:         now,
			})
			if peErr != nil {
				return probat.Decision{}, peErr
			}
			for i := range peResults {
				if peResults[i].Checked.IsZero() {
					peResults[i].Checked = now
				}
				results = append(results, peResults[i])
				if decisionRank(peResults[i].Kind) > decisionRank(bestKind) {
					bestKind = peResults[i].Kind
					bestReason = peResults[i].Reason
				}
			}
		}

		gateDec, gateErr := e.gate.Evaluate(ctx, probat.GateRequest{
			Scope:        scope,
			WorkID:       prop.WorkID,
			SessionTrust: minTrust,
			Action:       prop.Action,
			Privilege:    prop.Privilege,
			Arguments:    prop.Args,
			Artifact:     prop.Artifact,
			EvidenceIDs:  prop.EvidenceIDs,
			ClaimIDs:     prop.ClaimIDs,
		})
		if gateErr != nil {
			return probat.Decision{}, gateErr
		}
		results = append(results, probat.PolicyResult{
			Name:    gateDec.GateName,
			Kind:    gateDec.Kind,
			Reason:  gateDec.Reason,
			Checked: now,
		})
		if decisionRank(gateDec.Kind) > decisionRank(bestKind) {
			bestKind = gateDec.Kind
			bestReason = gateDec.Reason
		}

		switch bestKind {
		case probat.DecisionBlock:
			dec.Status = probat.DecisionRejected
			dec.Reason = bestReason
		case probat.DecisionAbstain:
			dec.Status = probat.DecisionAbstained
			dec.Reason = bestReason
		case probat.DecisionRequireHuman:
			dec.Status = probat.DecisionEscalated
			dec.ApprovalID = id.New("apr-")
			dec.Reason = bestReason
		default:
			dec.Status = probat.DecisionApproved
		}
	}
	dec.PolicyResults = results

	if err := e.store.SaveProposal(ctx, scope.TenantID, prop); err != nil {
		return probat.Decision{}, err
	}
	if err := e.store.SaveDecision(ctx, dec); err != nil {
		return probat.Decision{}, err
	}

	artID := ""
	if prop.Artifact != nil {
		artID = prop.Artifact.ID
	}
	denyReason := ""
	if dec.Status == probat.DecisionRejected || dec.Status == probat.DecisionAbstained {
		denyReason = dec.Reason
	}
	if _, err := e.ledger.Append(ctx, probat.LedgerEntry{
		TenantID:        scope.TenantID,
		WorkID:          prop.WorkID,
		Kind:            "proposal." + string(dec.Status),
		DecisionID:      dec.ID,
		ArtifactID:      artID,
		ChallengeHash:   dec.ChallengeHash,
		ActorID:         prop.ActorID,
		DelegationChain: scope.DelegationChain,
		DenyReason:      denyReason,
	}); err != nil {
		return probat.Decision{}, err
	}
	return dec, nil
}

// ApprovalInput carries a human confirmation or rejection for an escalated Decision.
type ApprovalInput struct {
	DecisionID            string `json:"decision_id"`
	Approved              bool   `json:"approved"`
	ExpectedChallengeHash string `json:"expected_challenge_hash,omitempty"`
	Reason                string `json:"reason,omitempty"`
}

// Approve adjudicates an escalated Decision, enforcing delegation-aware separation of
// duties (Proposer != Approver across ActorID, DelegatedBy, and MandateID) and
// anti-TOCTOU ChallengeHash + Evidence revocation checks.
func (e *Engine) Approve(ctx context.Context, scope probat.Scope, in ApprovalInput) (probat.Decision, error) {
	if err := scope.Validate(); err != nil {
		return probat.Decision{}, err
	}
	if scope.ActorID == "" {
		return probat.Decision{}, fmt.Errorf("%w: approver actor_id is required", probat.ErrValidation)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	dec, err := e.store.GetDecision(ctx, scope.TenantID, in.DecisionID)
	if err != nil {
		return probat.Decision{}, err
	}
	if dec.Status != probat.DecisionEscalated {
		return probat.Decision{}, fmt.Errorf("%w: decision status is %s", probat.ErrInvalidState, dec.Status)
	}
	if sameControlBoundary(dec, scope) {
		return probat.Decision{}, probat.ErrSelfApproval
	}
	now := e.now()
	if revReason, revoked := e.checkScopeMandatesLocked(dec.Scope, now); revoked {
		dec.Status = probat.DecisionRejected
		dec.Reason = revReason
		dec.UpdatedAt = now
		_ = e.store.SaveDecision(ctx, dec)
		_, _ = e.ledger.Append(ctx, probat.LedgerEntry{
			TenantID:        scope.TenantID,
			WorkID:          dec.WorkID,
			Kind:            "approval.mandate_revoked",
			DecisionID:      dec.ID,
			ChallengeHash:   dec.ChallengeHash,
			ActorID:         scope.ActorID,
			DelegationChain: dec.Scope.DelegationChain,
			DenyReason:      revReason,
		})
		return probat.Decision{}, fmt.Errorf("%w: %s", probat.ErrMandateRevoked, revReason)
	}
	if revReason, revoked := e.checkScopeMandatesLocked(scope, now); revoked {
		return probat.Decision{}, fmt.Errorf("%w: %s", probat.ErrMandateRevoked, revReason)
	}
	if in.ExpectedChallengeHash != "" && in.ExpectedChallengeHash != dec.ChallengeHash {
		return probat.Decision{}, probat.ErrStaleApproval
	}

	prop, err := e.store.GetProposal(ctx, scope.TenantID, dec.ProposalID)
	if err == nil {
		for _, evID := range prop.EvidenceIDs {
			ev, getErr := e.store.GetEvidence(ctx, scope.TenantID, evID)
			if getErr != nil || ev.RevokedBy != "" {
				dec.Status = probat.DecisionRejected
				dec.Reason = fmt.Sprintf("stale approval: evidence %q revoked", evID)
				dec.UpdatedAt = e.now()
				_ = e.store.SaveDecision(ctx, dec)
				_, _ = e.ledger.Append(ctx, probat.LedgerEntry{
					TenantID:      scope.TenantID,
					WorkID:        dec.WorkID,
					Kind:          "approval.invalidated_stale",
					DecisionID:    dec.ID,
					ChallengeHash: dec.ChallengeHash,
					ActorID:       scope.ActorID,
				})
				return probat.Decision{}, probat.ErrStaleApproval
			}
		}
	}

	if in.Approved {
		dec.Status = probat.DecisionApproved
	} else {
		dec.Status = probat.DecisionRejected
	}
	dec.DecidedBy = scope.ActorID
	if in.Reason != "" {
		dec.Reason = in.Reason
	}
	dec.UpdatedAt = e.now()
	if err := e.store.SaveDecision(ctx, dec); err != nil {
		return probat.Decision{}, err
	}

	kind := "decision.rejected"
	if in.Approved {
		kind = "decision.approved"
	}
	if _, err := e.ledger.Append(ctx, probat.LedgerEntry{
		TenantID:      scope.TenantID,
		WorkID:        dec.WorkID,
		Kind:          kind,
		DecisionID:    dec.ID,
		ChallengeHash: dec.ChallengeHash,
		ActorID:       scope.ActorID,
	}); err != nil {
		return probat.Decision{}, err
	}
	return dec, nil
}

// UnsealArtifact rehydrates maskedContent using the persisted SealedTokens and SubjectID
// of artifactID. Fails closed if the subject's encryption key has been shredded.
func (e *Engine) UnsealArtifact(ctx context.Context, scope probat.Scope, artifactID, maskedContent string) (string, error) {
	if err := scope.Validate(); err != nil {
		return "", err
	}
	rec, err := e.store.GetArtifact(ctx, scope.TenantID, artifactID)
	if err != nil {
		return "", err
	}
	if len(rec.SealedTokens) == 0 {
		return maskedContent, nil
	}
	if e.vault == nil || e.anonymizer == nil {
		return "", fmt.Errorf("%w: vault and anonymizer required to unseal", probat.ErrValidation)
	}
	subj := rec.SubjectID
	if subj == "" {
		subj = rec.WorkID
	}
	tm, err := e.vault.Unseal(ctx, scope, subj, rec.SealedTokens)
	if err != nil {
		return "", err
	}
	return e.anonymizer.Deanonymize(maskedContent, tm), nil
}

// ShredSubject permanently destroys the LGPD/GDPR encryption key for subjectID in scope's tenant.
func (e *Engine) ShredSubject(ctx context.Context, scope probat.Scope, subjectID string) (bool, error) {
	if err := scope.Validate(); err != nil {
		return false, err
	}
	if subjectID == "" {
		return false, fmt.Errorf("%w: subject_id is required", probat.ErrValidation)
	}
	kv, ok := e.vault.(*guard.KeyringVault)
	if !ok {
		return false, fmt.Errorf("%w: configured vault does not support crypto-shredding", probat.ErrValidation)
	}
	return kv.ShredContext(ctx, scope.TenantID, subjectID)
}

// GetDecision returns a Decision by ID within scope.
func (e *Engine) GetDecision(ctx context.Context, scope probat.Scope, decisionID string) (probat.Decision, error) {
	if err := scope.Validate(); err != nil {
		return probat.Decision{}, err
	}
	return e.store.GetDecision(ctx, scope.TenantID, decisionID)
}

// RecordOutcome records an observed post-execution Outcome and appends a LedgerEntry.
func (e *Engine) RecordOutcome(ctx context.Context, scope probat.Scope, out probat.Outcome) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	if out.DecisionID == "" || out.Status == "" {
		return fmt.Errorf("%w: decision_id and status are required", probat.ErrValidation)
	}
	dec, err := e.store.GetDecision(ctx, scope.TenantID, out.DecisionID)
	if err != nil {
		return err
	}
	dec.Status = probat.DecisionOutcomeRecorded
	dec.UpdatedAt = e.now()
	if saveErr := e.store.SaveDecision(ctx, dec); saveErr != nil {
		return saveErr
	}
	_, err = e.ledger.Append(ctx, probat.LedgerEntry{
		TenantID:   scope.TenantID,
		WorkID:     dec.WorkID,
		Kind:       "outcome.recorded",
		DecisionID: dec.ID,
		PayloadRef: out.PayloadHash,
		ActorID:    scope.ActorID,
	})
	return err
}

// ExportBundle exports a signed, offline-verifiable AuditBundle for workID.
func (e *Engine) ExportBundle(ctx context.Context, scope probat.Scope, workID string) (ledger.AuditBundle, error) {
	if err := scope.Validate(); err != nil {
		return ledger.AuditBundle{}, err
	}
	entries, err := e.ledger.List(ctx, scope.TenantID, workID)
	if err != nil {
		return ledger.AuditBundle{}, err
	}
	arts, err := e.store.ListArtifacts(ctx, scope.TenantID, workID)
	if err != nil {
		return ledger.AuditBundle{}, err
	}
	return ledger.SealBundle(ctx, ledger.AuditBundle{
		TenantID:  scope.TenantID,
		WorkID:    workID,
		Entries:   entries,
		Artifacts: arts,
	}, e.signer)
}

// ExportDSSE exports a signed DSSE / in-toto v1 attestation envelope for workID.
func (e *Engine) ExportDSSE(ctx context.Context, scope probat.Scope, workID string) (ledger.DSSEEnvelope, error) {
	bundle, err := e.ExportBundle(ctx, scope, workID)
	if err != nil {
		return ledger.DSSEEnvelope{}, err
	}
	return ledger.SealDSSE(ctx, bundle, e.signer)
}

// WrapTool wraps any Go function with Probat's deterministic Propose gate and Outcome
// recording so external agent frameworks (eino, adk-go, or plain Go) can plug in
// with a single call.
func WrapTool[In, Out any](
	eng *Engine,
	action string,
	priv probat.Privilege,
	fn func(context.Context, In) (Out, error),
) func(context.Context, probat.Scope, string, []string, In) (Out, probat.Decision, error) {
	return func(ctx context.Context, scope probat.Scope, workID string, evidenceIDs []string, in In) (Out, probat.Decision, error) {
		var zero Out
		raw, err := json.Marshal(in)
		if err != nil {
			return zero, probat.Decision{}, fmt.Errorf("%w: marshal args: %w", probat.ErrValidation, err)
		}
		dec, err := eng.Propose(ctx, scope, probat.Proposal{
			WorkID:      workID,
			ActorID:     scope.ActorID,
			Action:      action,
			Privilege:   priv,
			Args:        raw,
			EvidenceIDs: evidenceIDs,
		})
		if err != nil {
			return zero, probat.Decision{}, err
		}
		switch dec.Status {
		case probat.DecisionEscalated:
			return zero, dec, fmt.Errorf("%w: decision=%s approval=%s", probat.ErrApprovalRequired, dec.ID, dec.ApprovalID)
		case probat.DecisionRejected, probat.DecisionAbstained:
			return zero, dec, fmt.Errorf("%w: %s", probat.ErrBlocked, dec.Reason)
		}
		out, execErr := fn(ctx, in)
		status := "executed"
		if execErr != nil {
			status = "failed"
		}
		_ = eng.RecordOutcome(ctx, scope, probat.Outcome{
			DecisionID: dec.ID,
			Status:     status,
			Summary:    strings.TrimSpace(fmt.Sprintf("%v", execErr)),
		})
		return out, dec, execErr
	}
}

func sameControlBoundary(dec probat.Decision, approver probat.Scope) bool {
	propActors := make(map[string]struct{})
	if dec.ProposerID != "" {
		propActors[dec.ProposerID] = struct{}{}
	}
	for _, a := range dec.Scope.AllActors() {
		propActors[a] = struct{}{}
	}
	for _, a := range approver.AllActors() {
		if _, match := propActors[a]; match {
			return true
		}
	}

	propMandates := make(map[string]struct{})
	for _, m := range dec.Scope.AllMandateIDs() {
		propMandates[m] = struct{}{}
	}
	for _, m := range approver.AllMandateIDs() {
		if _, match := propMandates[m]; match {
			return true
		}
	}
	return false
}

func decisionRank(k probat.DecisionKind) int {
	switch k {
	case probat.DecisionBlock:
		return 4
	case probat.DecisionAbstain:
		return 3
	case probat.DecisionRequireHuman:
		return 2
	case probat.DecisionModify:
		return 1
	default:
		return 0
	}
}

func scopeKey(tenantID, itemID string) string {
	return tenantID + "\x00" + itemID
}
