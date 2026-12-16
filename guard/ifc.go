package guard

import (
	"context"
	"fmt"

	"github.com/aleconstancio/probat/v2"
)

// IFCGate enforces Control-vs-Data separation: when a session or workflow has ingested
// untrusted external data (SessionTrust < TrustUserAssertion), any privileged
// action requires human confirmation (or is blocked in unattended mode).
type IFCGate struct {
	Unattended bool
}

var _ probat.Gate = (*IFCGate)(nil)

// Name returns the gate identifier.
func (g *IFCGate) Name() string { return "ifc" }

// Evaluate checks session taint against the requested action privilege.
func (g *IFCGate) Evaluate(_ context.Context, req probat.GateRequest) (probat.GateDecision, error) {
	if req.Privilege < probat.PrivilegePrivileged {
		return probat.GateDecision{Kind: probat.DecisionAllow, GateName: g.Name()}, nil
	}
	if req.SessionTrust >= probat.TrustUserAssertion {
		return probat.GateDecision{Kind: probat.DecisionAllow, GateName: g.Name()}, nil
	}

	reason := fmt.Sprintf("tainted context (%s) cannot invoke privileged action %q without human confirmation", req.SessionTrust, req.Action)
	if g.Unattended {
		return probat.GateDecision{
			Kind:     probat.DecisionBlock,
			GateName: g.Name(),
			Reason:   reason,
		}, nil
	}
	return probat.GateDecision{
		Kind:     probat.DecisionRequireHuman,
		GateName: g.Name(),
		Reason:   reason,
	}, nil
}
