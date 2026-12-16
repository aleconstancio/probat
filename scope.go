package probat

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// DelegationHop records a single link in a multi-hop agent delegation chain
// (aligned with OAuth RFC 8693 nested actor claims and monotonic scope narrowing).
type DelegationHop struct {
	ActorID      string    `json:"actor_id,omitempty"`
	AgentID      string    `json:"agent_id,omitempty"`
	MandateID    string    `json:"mandate_id,omitempty"`
	MaxPrivilege Privilege `json:"max_privilege,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

// Scope identifies tenant, workspace, actor, and multi-hop delegation boundaries.
// Every persisted store, evidence query, approval, and guard enforces TenantID.
type Scope struct {
	TenantID        string          `json:"tenant_id"`
	SpaceID         string          `json:"space_id,omitempty"`
	ActorID         string          `json:"actor_id,omitempty"`
	AgentID         string          `json:"agent_id,omitempty"`
	DelegatedBy     string          `json:"delegated_by,omitempty"`
	MandateID       string          `json:"mandate_id,omitempty"`
	MaxPrivilege    Privilege       `json:"max_privilege,omitempty"`
	ExpiresAt       time.Time       `json:"expires_at,omitempty"`
	DelegationChain []DelegationHop `json:"delegation_chain,omitempty"`
}

// Validate checks that Scope carries at least a non-empty TenantID.
func (s Scope) Validate() error {
	if s.TenantID == "" {
		return errors.New("probat: scope tenant_id is required")
	}
	return nil
}

// Delegate derives a child Scope for a sub-agent while enforcing monotonic scope
// narrowing: a child can never widen MaxPrivilege or extend ExpiresAt beyond its parent.
func (s Scope) Delegate(hop DelegationHop, now time.Time) (Scope, error) {
	if err := s.Validate(); err != nil {
		return Scope{}, err
	}
	if hop.ActorID == "" && hop.AgentID == "" {
		return Scope{}, fmt.Errorf("%w: delegation hop requires actor_id or agent_id", ErrValidation)
	}
	if s.ExpiredAt(now) {
		return Scope{}, fmt.Errorf("%w: parent scope expired", ErrMandateRevoked)
	}

	parentMax := s.EffectivePrivilege()
	if parentMax > 0 && hop.MaxPrivilege > parentMax {
		return Scope{}, fmt.Errorf("%w: child privilege %s exceeds parent %s", ErrDelegationEscalation, hop.MaxPrivilege, parentMax)
	}
	childMax := hop.MaxPrivilege
	if childMax == 0 {
		childMax = parentMax
	}

	parentExp := s.EarliestExpiry()
	if !parentExp.IsZero() && !hop.ExpiresAt.IsZero() && hop.ExpiresAt.After(parentExp) {
		return Scope{}, fmt.Errorf("%w: child expiry %s exceeds parent %s", ErrDelegationEscalation, hop.ExpiresAt.UTC().Format(time.RFC3339), parentExp.UTC().Format(time.RFC3339))
	}
	childExp := hop.ExpiresAt
	if childExp.IsZero() {
		childExp = parentExp
	}
	if !childExp.IsZero() && !now.IsZero() && now.After(childExp) {
		return Scope{}, fmt.Errorf("%w: delegation hop already expired", ErrMandateRevoked)
	}

	chain := slices.Clone(s.DelegationChain)
	if len(chain) == 0 && (s.ActorID != "" || s.AgentID != "" || s.MandateID != "") {
		chain = append(chain, DelegationHop{
			ActorID:      s.ActorID,
			AgentID:      s.AgentID,
			MandateID:    s.MandateID,
			MaxPrivilege: s.MaxPrivilege,
			ExpiresAt:    s.ExpiresAt,
		})
	}
	childMandate := hop.MandateID
	if childMandate == "" {
		childMandate = s.MandateID
	}
	chain = append(chain, DelegationHop{
		ActorID:      hop.ActorID,
		AgentID:      hop.AgentID,
		MandateID:    childMandate,
		MaxPrivilege: childMax,
		ExpiresAt:    childExp,
	})

	delegatedBy := s.ActorID
	if delegatedBy == "" {
		delegatedBy = s.AgentID
	}
	return Scope{
		TenantID:        s.TenantID,
		SpaceID:         s.SpaceID,
		ActorID:         hop.ActorID,
		AgentID:         hop.AgentID,
		DelegatedBy:     delegatedBy,
		MandateID:       childMandate,
		MaxPrivilege:    childMax,
		ExpiresAt:       childExp,
		DelegationChain: chain,
	}, nil
}

// EffectivePrivilege returns the tightest non-zero MaxPrivilege across the scope and its chain.
func (s Scope) EffectivePrivilege() Privilege {
	eff := s.MaxPrivilege
	for _, h := range s.DelegationChain {
		if h.MaxPrivilege > 0 && (eff == 0 || h.MaxPrivilege < eff) {
			eff = h.MaxPrivilege
		}
	}
	return eff
}

// EarliestExpiry returns the earliest non-zero ExpiresAt across the scope and its chain.
func (s Scope) EarliestExpiry() time.Time {
	earliest := s.ExpiresAt
	for _, h := range s.DelegationChain {
		if !h.ExpiresAt.IsZero() && (earliest.IsZero() || h.ExpiresAt.Before(earliest)) {
			earliest = h.ExpiresAt
		}
	}
	return earliest
}

// ExpiredAt reports whether any link in the scope or its delegation chain has expired at now.
func (s Scope) ExpiredAt(now time.Time) bool {
	if now.IsZero() {
		return false
	}
	earliest := s.EarliestExpiry()
	return !earliest.IsZero() && now.After(earliest)
}

// AllMandateIDs returns every distinct non-empty MandateID in the scope and its delegation chain.
func (s Scope) AllMandateIDs() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	add(s.MandateID)
	for _, h := range s.DelegationChain {
		add(h.MandateID)
	}
	return out
}

// AllActors returns every distinct non-empty ActorID, AgentID, or DelegatedBy in the scope and its chain.
func (s Scope) AllActors() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	add(s.ActorID)
	add(s.AgentID)
	add(s.DelegatedBy)
	for _, h := range s.DelegationChain {
		add(h.ActorID)
		add(h.AgentID)
	}
	return out
}

type scopeCtxKey struct{}

// WithScope attaches an immutable Scope to ctx so downstream guards and stores
// enforce tenant isolation uniformly.
func WithScope(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, scopeCtxKey{}, s)
}

// ScopeFrom extracts the Scope attached via WithScope.
func ScopeFrom(ctx context.Context) (Scope, bool) {
	if ctx == nil {
		return Scope{}, false
	}
	s, ok := ctx.Value(scopeCtxKey{}).(Scope)
	return s, ok && s.TenantID != ""
}
