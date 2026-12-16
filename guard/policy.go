package guard

import (
	"context"
	"fmt"

	"github.com/aleconstancio/probat/v2"
)

// RuleAction defines the declarative action for a named action pattern.
type RuleAction string

// Declarative rule actions.
const (
	RuleAllow   RuleAction = "allow"
	RuleDeny    RuleAction = "deny"
	RuleApprove RuleAction = "approve"
)

// PolicyGate evaluates explicit per-action allow/deny/approve rules.
type PolicyGate struct {
	Rules map[string]RuleAction
}

var _ probat.Gate = (*PolicyGate)(nil)

// Name returns the gate identifier.
func (g *PolicyGate) Name() string { return "policy" }

// Evaluate applies matching rules to req.
func (g *PolicyGate) Evaluate(_ context.Context, req probat.GateRequest) (probat.GateDecision, error) {
	if req.Action == "" {
		return probat.GateDecision{Kind: probat.DecisionAllow, GateName: g.Name()}, nil
	}
	action, ok := g.Rules[req.Action]
	if !ok {
		return probat.GateDecision{Kind: probat.DecisionAllow, GateName: g.Name()}, nil
	}
	switch action {
	case RuleDeny:
		return probat.GateDecision{
			Kind:     probat.DecisionBlock,
			GateName: g.Name(),
			Reason:   fmt.Sprintf("action %q denied by policy", req.Action),
		}, nil
	case RuleApprove:
		return probat.GateDecision{
			Kind:     probat.DecisionRequireHuman,
			GateName: g.Name(),
			Reason:   fmt.Sprintf("action %q requires human approval", req.Action),
		}, nil
	default:
		return probat.GateDecision{Kind: probat.DecisionAllow, GateName: g.Name()}, nil
	}
}

// Chain composes multiple Gates in order, returning the highest-precedence decision:
// Block > Abstain > RequireHuman > Modify > Allow.
type Chain struct {
	Gates []probat.Gate
}

// Name returns the composite gate identifier.
func (c *Chain) Name() string { return "chain" }

// Evaluate runs each gate sequentially and returns the highest-precedence decision.
func (c *Chain) Evaluate(ctx context.Context, req probat.GateRequest) (probat.GateDecision, error) {
	best := probat.GateDecision{Kind: probat.DecisionAllow, GateName: c.Name()}
	for _, g := range c.Gates {
		if g == nil {
			continue
		}
		dec, err := g.Evaluate(ctx, req)
		if err != nil {
			return probat.GateDecision{}, err
		}
		if dec.Kind == probat.DecisionBlock {
			return dec, nil
		}
		if decisionRank(dec.Kind) > decisionRank(best.Kind) {
			best = dec
		}
	}
	return best, nil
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
