// Package mcp implements a stdlib-only Model Context Protocol (MCP) JSON-RPC 2.0
// server exposing Probat's evidence, artifact, proposal, confirmation, and
// audit-bundle operations to any external agent host (Claude Code, Cursor, eino, adk-go).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aleconstancio/probat"
	"github.com/aleconstancio/probat/engine"
)

// Server exposes Probat Engine operations as MCP tools over stdio or any io.Reader/io.Writer.
// It can run against an in-process *engine.Engine or proxy to a remote Probat HTTP server.
type Server struct {
	eng       *engine.Engine
	remoteURL string
	httpCli   *http.Client
	scope     probat.Scope
}

// NewServer creates an MCP Server bound to an in-process *engine.Engine and authenticated Scope.
func NewServer(eng *engine.Engine, defaultScope probat.Scope) *Server {
	return &Server{eng: eng, scope: defaultScope}
}

// NewRemoteServer creates an MCP Server that proxies tool calls to a remote Probat HTTP URL.
func NewRemoteServer(baseURL string, defaultScope probat.Scope) *Server {
	return &Server{
		remoteURL: strings.TrimRight(baseURL, "/"),
		httpCli:   &http.Client{Timeout: 30 * time.Second},
		scope:     defaultScope,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: err.Error()}})
			continue
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		resp := s.Handle(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// Handle processes a single JSON-RPC 2.0 MCP request.
func (s *Server) Handle(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "probat", "version": "0.1.0"},
			},
		}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolCatalog()},
		}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}}
		}
		out, err := s.callTool(ctx, p.Name, p.Arguments)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]string{{"type": "text", "text": err.Error()}},
				},
			}
		}
		raw, _ := json.MarshalIndent(out, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{{"type": "text", "text": string(raw)}},
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	if s.remoteURL != "" {
		return s.callRemoteTool(ctx, name, raw)
	}
	switch name {
	case "probat.register_evidence":
		var in struct {
			ID         string            `json:"id"`
			SourceURI  string            `json:"source_uri"`
			RawContent string            `json:"raw_content"`
			Trust      probat.TrustLevel `json:"trust"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.eng.RegisterEvidence(ctx, probat.Evidence{
			ID:         in.ID,
			Scope:      s.scope,
			SourceURI:  in.SourceURI,
			RawContent: in.RawContent,
			Trust:      in.Trust,
		})
	case "probat.revoke_evidence":
		var in struct {
			EvidenceID string `json:"evidence_id"`
			RevokingID string `json:"revoking_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.eng.RevokeEvidence(ctx, s.scope, in.EvidenceID, in.RevokingID); err != nil {
			return nil, err
		}
		return map[string]string{"status": "revoked"}, nil
	case "probat.register_claim":
		var in struct {
			ID            string            `json:"id"`
			EvidenceID    string            `json:"evidence_id"`
			Text          string            `json:"text"`
			VerbatimQuote string            `json:"verbatim_quote"`
			Trust         probat.TrustLevel `json:"trust"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.eng.RegisterClaim(ctx, probat.Claim{
			ID:            in.ID,
			Scope:         s.scope,
			EvidenceID:    in.EvidenceID,
			Text:          in.Text,
			VerbatimQuote: in.VerbatimQuote,
			Trust:         in.Trust,
		})
	case "probat.commit_artifact":
		var in engine.CommitArtifactRequest
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.eng.CommitArtifact(ctx, s.scope, in)
	case "probat.propose":
		var prop probat.Proposal
		if err := json.Unmarshal(raw, &prop); err != nil {
			return nil, err
		}
		return s.eng.Propose(ctx, s.scope, prop)
	case "probat.approve":
		var in struct {
			DecisionID            string `json:"decision_id"`
			Approved              bool   `json:"approved"`
			ExpectedChallengeHash string `json:"expected_challenge_hash"`
			Reason                string `json:"reason"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		// Never trust caller-supplied actor_id from tool arguments; bind strictly to session scope.
		return s.eng.Approve(ctx, s.scope, engine.ApprovalInput{
			DecisionID:            in.DecisionID,
			Approved:              in.Approved,
			ExpectedChallengeHash: in.ExpectedChallengeHash,
			Reason:                in.Reason,
		})
	case "probat.list_pending_approvals":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &in)
		}
		return s.eng.ListDecisions(ctx, s.scope, in.WorkID, probat.DecisionEscalated)
	case "probat.get_decision":
		var in struct {
			DecisionID string `json:"decision_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.eng.GetDecision(ctx, s.scope, in.DecisionID)
	case "probat.record_outcome":
		var out probat.Outcome
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		if err := s.eng.RecordOutcome(ctx, s.scope, out); err != nil {
			return nil, err
		}
		return map[string]string{"status": "recorded"}, nil
	case "probat.list_ledger":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.eng.ListLedger(ctx, s.scope, in.WorkID)
	case "probat.export_bundle":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.eng.ExportBundle(ctx, s.scope, in.WorkID)
	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

func (s *Server) callRemoteTool(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	switch name {
	case "probat.register_evidence":
		return s.doHTTP(ctx, http.MethodPost, "/v1/works/default/evidence", raw)
	case "probat.revoke_evidence":
		var in struct {
			WorkID     string `json:"work_id"`
			EvidenceID string `json:"evidence_id"`
			RevokingID string `json:"revoking_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		workID := in.WorkID
		if workID == "" {
			workID = "default"
		}
		body, _ := json.Marshal(map[string]string{"revoking_id": in.RevokingID})
		return s.doHTTP(ctx, http.MethodPost, "/v1/works/"+url.PathEscape(workID)+"/evidence/"+url.PathEscape(in.EvidenceID)+"/revoke", body)
	case "probat.register_claim":
		return s.doHTTP(ctx, http.MethodPost, "/v1/works/default/claims", raw)
	case "probat.commit_artifact":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodPost, "/v1/works/"+url.PathEscape(in.WorkID)+"/artifacts", raw)
	case "probat.propose":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodPost, "/v1/works/"+url.PathEscape(in.WorkID)+"/proposals", raw)
	case "probat.approve":
		var in struct {
			DecisionID string `json:"decision_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodPost, "/v1/decisions/"+url.PathEscape(in.DecisionID)+"/approve", raw)
	case "probat.list_pending_approvals":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &in)
		}
		path := "/v1/decisions?status=escalated"
		if in.WorkID != "" {
			path += "&work_id=" + url.QueryEscape(in.WorkID)
		}
		return s.doHTTP(ctx, http.MethodGet, path, nil)
	case "probat.get_decision":
		var in struct {
			DecisionID string `json:"decision_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodGet, "/v1/decisions/"+url.PathEscape(in.DecisionID), nil)
	case "probat.record_outcome":
		var in struct {
			DecisionID string `json:"decision_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodPost, "/v1/decisions/"+url.PathEscape(in.DecisionID)+"/outcome", raw)
	case "probat.list_ledger":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodGet, "/v1/works/"+url.PathEscape(in.WorkID)+"/ledger", nil)
	case "probat.export_bundle":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodGet, "/v1/works/"+url.PathEscape(in.WorkID)+"/audit", nil)
	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

func (s *Server) doHTTP(ctx context.Context, method, path string, body []byte) (any, error) {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.remoteURL+path, r)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Tenant-ID", s.scope.TenantID)
	if s.scope.SpaceID != "" {
		req.Header.Set("X-Space-ID", s.scope.SpaceID)
	}
	if s.scope.ActorID != "" {
		req.Header.Set("X-Actor-ID", s.scope.ActorID)
	}
	resp, err := s.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("probat http %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	var out any
	if err := json.Unmarshal(respBody, &out); err != nil {
		return string(respBody), nil
	}
	return out, nil
}

func toolCatalog() []toolSpec {
	obj := func(props map[string]any, req ...string) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": req}
	}
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	return []toolSpec{
		{Name: "probat.register_evidence", Description: "Register SHA-256 anchored primary evidence", InputSchema: obj(map[string]any{"source_uri": str("Source URI"), "raw_content": str("Evidence text")}, "source_uri", "raw_content")},
		{Name: "probat.revoke_evidence", Description: "Revoke evidence and invalidate dependent pending approvals", InputSchema: obj(map[string]any{"evidence_id": str("Evidence ID"), "revoking_id": str("Superseding or revoking ID")}, "evidence_id", "revoking_id")},
		{Name: "probat.register_claim", Description: "Anchor a Claim to an Evidence source by verbatim quote", InputSchema: obj(map[string]any{"evidence_id": str("Evidence ID"), "text": str("Claim text"), "verbatim_quote": str("Exact quote in evidence")}, "evidence_id", "text", "verbatim_quote")},
		{Name: "probat.commit_artifact", Description: "Verify citations, mask/seal PII, version deliverable, and log to ledger", InputSchema: obj(map[string]any{"work_id": str("Work ID"), "name": str("Artifact name"), "content": str("Artifact content")}, "work_id", "name", "content")},
		{Name: "probat.propose", Description: "Evaluate a proposal against evidence, authority, and deterministic gates", InputSchema: obj(map[string]any{"work_id": str("Work ID"), "action": str("Action name")}, "work_id", "action")},
		{Name: "probat.approve", Description: "Confirm or reject an escalated decision bound to session scope and ChallengeHash", InputSchema: obj(map[string]any{"decision_id": str("Decision ID")}, "decision_id")},
		{Name: "probat.list_pending_approvals", Description: "List escalated decisions awaiting human confirmation", InputSchema: obj(map[string]any{"work_id": str("Optional Work ID filter")})},
		{Name: "probat.get_decision", Description: "Retrieve a Decision by ID", InputSchema: obj(map[string]any{"decision_id": str("Decision ID")}, "decision_id")},
		{Name: "probat.record_outcome", Description: "Record observed post-execution outcome", InputSchema: obj(map[string]any{"decision_id": str("Decision ID"), "status": str("Outcome status")}, "decision_id", "status")},
		{Name: "probat.list_ledger", Description: "List hash-chained LedgerEntries for a WorkID", InputSchema: obj(map[string]any{"work_id": str("Work ID")}, "work_id")},
		{Name: "probat.export_bundle", Description: "Export signed offline-verifiable AuditBundle for a WorkID", InputSchema: obj(map[string]any{"work_id": str("Work ID")}, "work_id")},
	}
}
