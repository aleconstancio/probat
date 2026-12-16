package httpapi_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/httpapi"
	"github.com/aleconstancio/probat/v2/ledger"
)

func TestSidecarEndToEndWorkflow(t *testing.T) {
	eng, err := engine.New()
	if err != nil {
		t.Fatal(err)
	}
	srv := httpapi.NewServer(httpapi.ServerConfig{
		ScopeResolver: func(r *http.Request) (probat.Scope, error) {
			tid := r.Header.Get("X-Tenant-ID")
			if tid == "" {
				return probat.Scope{}, probat.ErrValidation
			}
			return probat.Scope{
				TenantID: tid,
				ActorID:  r.Header.Get("X-Actor-ID"),
			}, nil
		},
		Engine: eng,
	})

	do := func(method, path, actor string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, &buf)
		req.Header.Set("X-Tenant-ID", "t1")
		req.Header.Set("X-Actor-ID", actor)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Create Work
	if res := do(http.MethodPost, "/v1/works", "agent-1", map[string]string{"id": "w1", "title": "Case 1"}); res.Code != http.StatusCreated {
		t.Fatalf("create work: %d %s", res.Code, res.Body.String())
	}
	if res := do(http.MethodGet, "/v1/works/w1", "agent-1", nil); res.Code != http.StatusOK {
		t.Fatalf("get work: %d %s", res.Code, res.Body.String())
	}

	// 2. Register Evidence + Claim
	evRes := do(http.MethodPost, "/v1/works/w1/evidence", "agent-1", map[string]any{
		"source_uri":  "mailto:client@example.com",
		"raw_content": "Client CPF 123.456.789-09 requests urgent filing.",
		"trust":       probat.TrustUntrustedExternal,
	})
	if evRes.Code != http.StatusCreated {
		t.Fatalf("register evidence: %d %s", evRes.Code, evRes.Body.String())
	}
	var ev probat.Evidence
	_ = json.Unmarshal(evRes.Body.Bytes(), &ev)

	clmRes := do(http.MethodPost, "/v1/works/w1/claims", "agent-1", map[string]any{
		"evidence_id":    ev.ID,
		"text":           "Client requested urgent filing",
		"verbatim_quote": "requests urgent filing.",
	})
	if clmRes.Code != http.StatusCreated {
		t.Fatalf("register claim: %d %s", clmRes.Code, clmRes.Body.String())
	}

	// 3. Commit Artifact with PII + Unseal
	artRes := do(http.MethodPost, "/v1/works/w1/artifacts", "agent-1", map[string]any{
		"name":          "petition.md",
		"content":       "Filing for CPF 123.456.789-09 grounded in [" + ev.ID + "].",
		"evidence_ids":  []string{ev.ID},
		"min_citations": 1,
		"subject_id":    "subj-1",
	})
	if artRes.Code != http.StatusCreated {
		t.Fatalf("commit artifact: %d %s", artRes.Code, artRes.Body.String())
	}
	var commitOut engine.CommitArtifactResult
	_ = json.Unmarshal(artRes.Body.Bytes(), &commitOut)
	if strings.Contains(commitOut.MaskedContent, "123.456.789-09") {
		t.Fatalf("expected PII masked, got %q", commitOut.MaskedContent)
	}

	unsealRes := do(http.MethodPost, "/v1/artifacts/"+commitOut.Artifact.ID+"/unseal", "reviewer-1", map[string]string{
		"masked_content": commitOut.MaskedContent,
	})
	if unsealRes.Code != http.StatusOK || !strings.Contains(unsealRes.Body.String(), "123.456.789-09") {
		t.Fatalf("unseal artifact: %d %s", unsealRes.Code, unsealRes.Body.String())
	}

	// 4. Propose -> Escalated -> Pending Queue
	propRes := do(http.MethodPost, "/v1/works/w1/proposals", "agent-1", map[string]any{
		"action":       "file_petition",
		"privilege":    probat.PrivilegePrivileged,
		"artifact":     commitOut.Artifact,
		"evidence_ids": []string{ev.ID},
	})
	if propRes.Code != http.StatusCreated {
		t.Fatalf("propose: %d %s", propRes.Code, propRes.Body.String())
	}
	var dec probat.Decision
	_ = json.Unmarshal(propRes.Body.Bytes(), &dec)
	if dec.Status != probat.DecisionEscalated {
		t.Fatalf("expected escalated, got %s", dec.Status)
	}

	queueRes := do(http.MethodGet, "/v1/decisions?work_id=w1&status=escalated", "reviewer-1", nil)
	if queueRes.Code != http.StatusOK || !strings.Contains(queueRes.Body.String(), dec.ID) {
		t.Fatalf("pending queue: %d %s", queueRes.Code, queueRes.Body.String())
	}

	// 5. Self-approval rejected -> Reviewer approves -> Outcome recorded
	if selfRes := do(http.MethodPost, "/v1/decisions/"+dec.ID+"/approve", "agent-1", map[string]any{
		"approved":                true,
		"expected_challenge_hash": dec.ChallengeHash,
	}); selfRes.Code != http.StatusConflict {
		t.Fatalf("expected 409 self-approval, got %d", selfRes.Code)
	}

	if appRes := do(http.MethodPost, "/v1/decisions/"+dec.ID+"/approve", "reviewer-1", map[string]any{
		"approved":                true,
		"expected_challenge_hash": dec.ChallengeHash,
	}); appRes.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", appRes.Code, appRes.Body.String())
	}

	if outRes := do(http.MethodPost, "/v1/decisions/"+dec.ID+"/outcome", "worker-1", map[string]string{
		"status": "executed",
	}); outRes.Code != http.StatusOK {
		t.Fatalf("record outcome: %d %s", outRes.Code, outRes.Body.String())
	}

	// 6. Ledger + AuditBundle offline verify + Crypto-shredding
	if ldgRes := do(http.MethodGet, "/v1/works/w1/ledger", "reviewer-1", nil); ldgRes.Code != http.StatusOK {
		t.Fatalf("ledger: %d %s", ldgRes.Code, ldgRes.Body.String())
	}
	auditRes := do(http.MethodGet, "/v1/works/w1/audit", "reviewer-1", nil)
	if auditRes.Code != http.StatusOK {
		t.Fatalf("audit: %d %s", auditRes.Code, auditRes.Body.String())
	}
	var bundle ledger.AuditBundle
	_ = json.Unmarshal(auditRes.Body.Bytes(), &bundle)
	pub := eng.Signer().(*ledger.Ed25519Signer).PublicKey()
	if verifyErr := ledger.VerifyBundle(bundle, pub); verifyErr != nil {
		t.Fatalf("VerifyBundle: %v", verifyErr)
	}

	if shredRes := do(http.MethodDelete, "/v1/subjects/subj-1", "dpo-1", nil); shredRes.Code != http.StatusOK {
		t.Fatalf("shred: %d %s", shredRes.Code, shredRes.Body.String())
	}
	if postShred := do(http.MethodPost, "/v1/artifacts/"+commitOut.Artifact.ID+"/unseal", "reviewer-1", map[string]string{
		"masked_content": commitOut.MaskedContent,
	}); postShred.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after crypto-shredding, got %d %s", postShred.Code, postShred.Body.String())
	}
}

func TestHTTPAPIFailClosedAndHealthz(t *testing.T) {
	unauth := httpapi.NewServer(httpapi.ServerConfig{})

	healthReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	rr := httptest.NewRecorder()
	unauth.ServeHTTP(rr, healthReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rr.Code)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/works", nil)
	rr = httptest.NewRecorder()
	unauth.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without scope resolver, got %d", rr.Code)
	}
}
