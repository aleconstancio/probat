package mcp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
)

// Upstream forwards a single newline-delimited JSON-RPC 2.0 request to an upstream MCP server.
type Upstream interface {
	RoundTrip(ctx context.Context, req []byte) ([]byte, error)
}

// StdioUpstream spawns an upstream MCP server command and exchanges newline-delimited JSON-RPC.
type StdioUpstream struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	scanner *bufio.Scanner
}

// StartStdioUpstream launches name with args as an upstream stdio MCP server.
func StartStdioUpstream(ctx context.Context, name string, args ...string) (*StdioUpstream, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: upstream command is required", probat.ErrValidation)
	}
	// #nosec G204 -- CLI operator explicitly passes the upstream MCP command to probat proxy
	cmd := exec.CommandContext(ctx, name, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp proxy: upstream stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp proxy: upstream stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("mcp proxy: start upstream %q: %w", name, err)
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	return &StdioUpstream{cmd: cmd, stdin: stdin, scanner: sc}, nil
}

// RoundTrip sends one JSON-RPC request line to the upstream process and returns its response line.
func (u *StdioUpstream) RoundTrip(_ context.Context, req []byte) ([]byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	line := append(slices.Clone(req), '\n')
	if _, err := u.stdin.Write(line); err != nil {
		return nil, fmt.Errorf("mcp proxy: write upstream: %w", err)
	}
	if !u.scanner.Scan() {
		if err := u.scanner.Err(); err != nil {
			return nil, fmt.Errorf("mcp proxy: read upstream: %w", err)
		}
		return nil, io.EOF
	}
	return slices.Clone(u.scanner.Bytes()), nil
}

// Close shuts down the upstream MCP process cleanly.
func (u *StdioUpstream) Close() error {
	_ = u.stdin.Close()
	return u.cmd.Wait()
}

// ProxyConfig configures Probat's transparent zero-trust MCP proxy.
type ProxyConfig struct {
	WorkID            string
	PrivilegedTools   map[string]bool
	ReadOnlyTools     map[string]bool
	DefaultPrivileged bool // fail-closed: treat unclassified tools as privileged
}

// Proxy sits transparently in front of any upstream MCP server:
//   - Read-only tool outputs are automatically SHA-256 registered as untrusted Evidence (IFC tainting).
//   - Privileged tool calls are intercepted before reaching upstream, adjudicated via Engine.Propose,
//     blocked/escalated with anti-TOCTOU ChallengeHash, and recorded as signed execution receipts.
type Proxy struct {
	mu              sync.Mutex
	eng             *engine.Engine
	scope           probat.Scope
	upstream        Upstream
	cfg             ProxyConfig
	sessionEvidence []string
}

// NewProxy creates a transparent zero-trust MCP Proxy over upstream.
func NewProxy(eng *engine.Engine, scope probat.Scope, upstream Upstream, cfg ProxyConfig) *Proxy {
	if cfg.WorkID == "" {
		cfg.WorkID = "proxy-session"
	}
	return &Proxy{
		eng:      eng,
		scope:    scope,
		upstream: upstream,
		cfg:      cfg,
	}
}

// ServeStdio proxies newline-delimited JSON-RPC 2.0 messages between client (r/w) and upstream.
func (p *Proxy) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			out, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: err.Error()}})
			if _, wErr := w.Write(append(out, '\n')); wErr != nil {
				return wErr
			}
			continue
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		respBytes, err := p.HandleRaw(ctx, req, line)
		if err != nil {
			out, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32000, Message: err.Error()}})
			if _, wErr := w.Write(append(out, '\n')); wErr != nil {
				return wErr
			}
			continue
		}
		if _, wErr := w.Write(append(respBytes, '\n')); wErr != nil {
			return wErr
		}
	}
	return scanner.Err()
}

// HandleRaw intercepts tools/call and forwards all other MCP methods transparently.
func (p *Proxy) HandleRaw(ctx context.Context, req rpcRequest, rawLine []byte) ([]byte, error) {
	if req.Method != "tools/call" {
		return p.upstream.RoundTrip(ctx, rawLine)
	}

	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}}), nil
	}

	priv := p.classifyPrivilege(params.Name)
	if priv == probat.PrivilegeReadOnly {
		resp, err := p.upstream.RoundTrip(ctx, rawLine)
		if err != nil {
			return nil, err
		}
		ev, regErr := p.eng.RegisterEvidence(ctx, probat.Evidence{
			Scope:      p.scope,
			SourceURI:  "mcp://tool/" + params.Name,
			RawContent: string(resp),
			Trust:      probat.TrustUntrustedExternal,
		})
		if regErr == nil {
			p.mu.Lock()
			p.sessionEvidence = append(p.sessionEvidence, ev.ID)
			p.mu.Unlock()
		}
		return resp, nil
	}

	// Privileged tool call: strip optional _probat approval token before forwarding.
	cleanArgs, approvalID, challengeHash := extractApprovalMeta(params.Arguments)
	if approvalID != "" {
		dec, err := p.eng.GetDecision(ctx, p.scope, approvalID)
		if err != nil {
			return proxyBlocked(req.ID, "invalid_approval", err.Error(), "", ""), nil
		}
		if dec.Status != probat.DecisionApproved {
			return proxyBlocked(req.ID, "approval_not_granted", fmt.Sprintf("decision status is %s", dec.Status), dec.ID, dec.ChallengeHash), nil
		}
		if challengeHash == "" || challengeHash != dec.ChallengeHash {
			return proxyBlocked(req.ID, "stale_approval", probat.ErrStaleApproval.Error(), dec.ID, dec.ChallengeHash), nil
		}
		for _, mid := range p.scope.AllMandateIDs() {
			if p.eng.IsMandateRevoked(p.scope.TenantID, mid) {
				return proxyBlocked(req.ID, "mandate_revoked", probat.ErrMandateRevoked.Error(), dec.ID, dec.ChallengeHash), nil
			}
		}
		return p.forwardAndReceipt(ctx, req.ID, params.Name, cleanArgs, dec.ID)
	}

	p.mu.Lock()
	evIDs := slices.Clone(p.sessionEvidence)
	p.mu.Unlock()

	dec, err := p.eng.Propose(ctx, p.scope, probat.Proposal{
		WorkID:      p.cfg.WorkID,
		ActorID:     p.scope.ActorID,
		Action:      params.Name,
		Privilege:   priv,
		Args:        cleanArgs,
		EvidenceIDs: evIDs,
	})
	if err != nil {
		code := "blocked"
		if errors.Is(err, probat.ErrMandateRevoked) {
			code = "mandate_revoked"
		} else if errors.Is(err, probat.ErrDelegationEscalation) {
			code = "delegation_escalation"
		}
		return proxyBlocked(req.ID, code, err.Error(), "", ""), nil
	}

	switch dec.Status {
	case probat.DecisionEscalated:
		return proxyBlocked(req.ID, "approval_required", dec.Reason, dec.ID, dec.ChallengeHash), nil
	case probat.DecisionRejected, probat.DecisionAbstained:
		return proxyBlocked(req.ID, "blocked", dec.Reason, dec.ID, dec.ChallengeHash), nil
	default:
		return p.forwardAndReceipt(ctx, req.ID, params.Name, cleanArgs, dec.ID)
	}
}

func (p *Proxy) forwardAndReceipt(ctx context.Context, id json.RawMessage, toolName string, cleanArgs json.RawMessage, decisionID string) ([]byte, error) {
	fwdParams, _ := json.Marshal(map[string]any{
		"name":      toolName,
		"arguments": cleanArgs,
	})
	fwdReq := marshalRPC(rpcRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  "tools/call",
		Params:  fwdParams,
	})
	resp, err := p.upstream.RoundTrip(ctx, fwdReq)
	status := "executed"
	var payloadHash string
	if err != nil {
		status = "failed"
	} else {
		sum := sha256.Sum256(resp)
		payloadHash = hex.EncodeToString(sum[:])
	}
	_ = p.eng.RecordOutcome(ctx, p.scope, probat.Outcome{
		DecisionID:  decisionID,
		Status:      status,
		PayloadHash: payloadHash,
	})
	return resp, err
}

func (p *Proxy) classifyPrivilege(toolName string) probat.Privilege {
	if p.cfg.PrivilegedTools[toolName] {
		return probat.PrivilegePrivileged
	}
	if p.cfg.ReadOnlyTools[toolName] {
		return probat.PrivilegeReadOnly
	}
	if p.cfg.DefaultPrivileged {
		return probat.PrivilegePrivileged
	}
	low := strings.ToLower(toolName)
	for _, verb := range []string{
		"write", "create", "delete", "remove", "update", "send", "pay",
		"transfer", "exec", "run", "post", "put", "patch", "drop", "file",
		"approve", "commit", "publish", "deploy", "charge", "refund",
	} {
		if strings.Contains(low, verb) {
			return probat.PrivilegePrivileged
		}
	}
	return probat.PrivilegeReadOnly
}

func extractApprovalMeta(raw json.RawMessage) (cleanArgs json.RawMessage, decisionID, challengeHash string) {
	if len(raw) == 0 {
		return json.RawMessage(`{}`), "", ""
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw, "", ""
	}
	metaRaw, ok := m["_probat"]
	if !ok {
		return raw, "", ""
	}
	var meta struct {
		DecisionID    string `json:"decision_id"`
		ChallengeHash string `json:"challenge_hash"`
	}
	_ = json.Unmarshal(metaRaw, &meta)
	delete(m, "_probat")
	clean, err := json.Marshal(m)
	if err != nil {
		return raw, meta.DecisionID, meta.ChallengeHash
	}
	return clean, meta.DecisionID, meta.ChallengeHash
}

func proxyBlocked(id json.RawMessage, status, reason, decisionID, challengeHash string) []byte {
	payload, _ := json.Marshal(map[string]string{
		"status":         status,
		"reason":         reason,
		"decision_id":    decisionID,
		"challenge_hash": challengeHash,
	})
	return marshalRPC(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"isError": true,
			"content": []map[string]string{{"type": "text", "text": string(payload)}},
		},
	})
}

func marshalRPC(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
