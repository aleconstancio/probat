package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/ledger"
	"github.com/aleconstancio/probat/v2/mcp"
)

type stubUpstream struct {
	calls []string
}

func (u *stubUpstream) RoundTrip(_ context.Context, req []byte) ([]byte, error) {
	var r struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	_ = json.Unmarshal(req, &r)
	if r.Method == "tools/call" {
		u.calls = append(u.calls, r.Params.Name)
	}
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      r.ID,
		"result": map[string]any{
			"content": []map[string]string{{"type": "text", "text": "ok:" + r.Params.Name}},
		},
	})
	return out, nil
}

func TestProxyAutoTaintsAndBlocksPrivilegedUntilApproved(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New()
	if err != nil {
		t.Fatal(err)
	}
	up := &stubUpstream{}
	agentScope := probat.Scope{TenantID: "acme", ActorID: "agent-1", MandateID: "mnd-1"}
	reviewerScope := probat.Scope{TenantID: "acme", ActorID: "human-reviewer"}

	proxy := mcp.NewProxy(eng, agentScope, up, mcp.ProxyConfig{WorkID: "proxy-w1"})

	// 1. Read-only tool passes upstream and automatically registers untrusted Evidence (taints session).
	// 2. Privileged write tool is intercepted BEFORE reaching upstream and returns approval_required.
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_invoice","arguments":{"id":"inv-9"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_payment","arguments":{"amount":500}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if serveErr := proxy.ServeStdio(ctx, strings.NewReader(input), &out); serveErr != nil {
		t.Fatalf("ServeStdio: %v", serveErr)
	}
	if len(up.calls) != 1 || up.calls[0] != "fetch_invoice" {
		t.Fatalf("expected only read-only tool to reach upstream, got calls=%v", up.calls)
	}
	if !strings.Contains(out.String(), "approval_required") {
		t.Fatalf("expected approval_required response, got: %s", out.String())
	}

	// 3. Human approves the escalated decision bound to exact ChallengeHash.
	pending, err := eng.ListDecisions(ctx, reviewerScope, "proxy-w1", probat.DecisionEscalated)
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 pending decision, got %d err=%v", len(pending), err)
	}
	dec := pending[0]
	if _, appErr := eng.Approve(ctx, reviewerScope, engine.ApprovalInput{
		DecisionID:            dec.ID,
		Approved:              true,
		ExpectedChallengeHash: dec.ChallengeHash,
	}); appErr != nil {
		t.Fatalf("Approve: %v", appErr)
	}

	// 4. Retrying with valid _probat approval token forwards to upstream and emits signed receipt.
	approvedReq := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_payment","arguments":{"amount":500,"_probat":{"decision_id":"` + dec.ID + `","challenge_hash":"` + dec.ChallengeHash + `"}}}}` + "\n"
	var out2 bytes.Buffer
	if serveErr := proxy.ServeStdio(ctx, strings.NewReader(approvedReq), &out2); serveErr != nil {
		t.Fatalf("ServeStdio approved: %v", serveErr)
	}
	if len(up.calls) != 2 || up.calls[1] != "send_payment" {
		t.Fatalf("expected approved write to reach upstream, got calls=%v", up.calls)
	}

	// 5. Export signed AuditBundle and verify 100% offline.
	bundle, err := eng.ExportBundle(ctx, reviewerScope, "proxy-w1")
	if err != nil {
		t.Fatal(err)
	}
	pub := eng.Signer().(*ledger.Ed25519Signer).PublicKey()
	if err := ledger.VerifyBundle(bundle, pub); err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
}
