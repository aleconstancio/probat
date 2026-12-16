// Package mcp implements a stdlib-only Model Context Protocol (MCP) JSON-RPC 2.0
// server and zero-trust transparent proxy exposing Probat's commit-boundary
// evidence, approval, revocation, and signed audit-bundle operations.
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

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
)

// Server exposes Probat Engine operations as 5 atomic MCP tools over stdio
// (either in-process against *engine.Engine or proxying to a remote Probat HTTP URL).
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
				"serverInfo":      map[string]any{"name": "probat", "version": "2.0.0"},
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
	case "probat.evidence":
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
	case "probat.revoke":
		var in struct {
			EvidenceID string `json:"evidence_id"`
			RevokingID string `json:"revoking_id"`
			MandateID  string `json:"mandate_id"`
			WorkID     string `json:"work_id"`
			Reason     string `json:"reason"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if in.MandateID != "" {
			if err := s.eng.RevokeMandate(ctx, s.scope, in.MandateID, in.WorkID, in.Reason); err != nil {
				return nil, err
			}
			return map[string]string{"status": "mandate_revoked", "mandate_id": in.MandateID}, nil
		}
		if err := s.eng.RevokeEvidence(ctx, s.scope, in.EvidenceID, in.RevokingID); err != nil {
			return nil, err
		}
		return map[string]string{"status": "evidence_revoked", "evidence_id": in.EvidenceID}, nil
	case "probat.export_bundle":
		var in struct {
			WorkID string `json:"work_id"`
			Format string `json:"format"` // "bundle" (default) or "dsse"
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if strings.EqualFold(in.Format, "dsse") {
			return s.eng.ExportDSSE(ctx, s.scope, in.WorkID)
		}
		return s.eng.ExportBundle(ctx, s.scope, in.WorkID)
	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

func (s *Server) callRemoteTool(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	switch name {
	case "probat.evidence":
		return s.doHTTP(ctx, http.MethodPost, "/v1/evidences", raw)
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
			DecisionID            string `json:"decision_id"`
			Approved              bool   `json:"approved"`
			ExpectedChallengeHash string `json:"expected_challenge_hash"`
			Reason                string `json:"reason"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		body, _ := json.Marshal(engine.ApprovalInput{
			DecisionID:            in.DecisionID,
			Approved:              in.Approved,
			ExpectedChallengeHash: in.ExpectedChallengeHash,
			Reason:                in.Reason,
		})
		return s.doHTTP(ctx, http.MethodPost, "/v1/decisions/"+url.PathEscape(in.DecisionID)+"/approve", body)
	case "probat.revoke":
		var in struct {
			EvidenceID string `json:"evidence_id"`
			RevokingID string `json:"revoking_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		body, _ := json.Marshal(map[string]string{"revoking_id": in.RevokingID})
		return s.doHTTP(ctx, http.MethodPost, "/v1/evidences/"+url.PathEscape(in.EvidenceID)+"/revoke", body)
	case "probat.export_bundle":
		var in struct {
			WorkID string `json:"work_id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return s.doHTTP(ctx, http.MethodGet, "/v1/works/"+url.PathEscape(in.WorkID)+"/bundle", nil)
	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

func (s *Server) doHTTP(ctx context.Context, method, path string, body []byte) (any, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.remoteURL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Tenant-ID", s.scope.TenantID)
	if s.scope.SpaceID != "" {
		req.Header.Set("X-Space-ID", s.scope.SpaceID)
	}
	if s.scope.ActorID != "" {
		req.Header.Set("X-Actor-ID", s.scope.ActorID)
	}
	if s.scope.DelegatedBy != "" {
		req.Header.Set("X-Delegated-By", s.scope.DelegatedBy)
	}
	if s.scope.MandateID != "" {
		req.Header.Set("X-Mandate-ID", s.scope.MandateID)
	}

	resp, err := s.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("probat HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var out any
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return string(respBytes), nil
	}
	return out, nil
}

func toolCatalog() []toolSpec {
	return []toolSpec{
		{
			Name:        "probat.evidence",
			Description: "Register an immutable primary Evidence source anchored by SHA-256 and TrustLevel.",
			InputSchema: map[string]any{"type": "object", "required": []string{"source_uri", "raw_content"}},
		},
		{
			Name:        "probat.propose",
			Description: "Adjudicate a Proposal deterministically at the commit boundary (IFC, policy, delegation, anti-TOCTOU ChallengeHash).",
			InputSchema: map[string]any{"type": "object", "required": []string{"work_id", "action"}},
		},
		{
			Name:        "probat.approve",
			Description: "Approve or reject an escalated Decision bound to its exact ChallengeHash (enforces separation of duties).",
			InputSchema: map[string]any{"type": "object", "required": []string{"decision_id", "approved"}},
		},
		{
			Name:        "probat.revoke",
			Description: "Revoke cited Evidence (invalidates pending approvals) or a MandateID (cascading kill-switch across sub-agents).",
			InputSchema: map[string]any{"type": "object"},
		},
		{
			Name:        "probat.export_bundle",
			Description: "Export a signed, offline-verifiable AuditBundle or DSSE/in-toto attestation envelope (format: bundle | dsse).",
			InputSchema: map[string]any{"type": "object", "required": []string{"work_id"}},
		},
	}
}
