package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
)

// ScopeResolver extracts the authenticated probat.Scope from an HTTP request.
// Requests must fail closed with 401 when ScopeResolver is nil or returns an error.
type ScopeResolver func(r *http.Request) (probat.Scope, error)

// ServerConfig configures the httpapi Server.
type ServerConfig struct {
	ScopeResolver ScopeResolver
	Engine        *engine.Engine
}

// Server serves Probat accountability sidecar endpoints over stdlib net/http.
type Server struct {
	cfg ServerConfig
	mux *http.ServeMux
}

// NewServer creates an http.Handler wired with all /v1 routes and /healthz.
func NewServer(cfg ServerConfig) *Server {
	s := &Server{
		cfg: cfg,
		mux: http.NewServeMux(),
	}
	s.routes()
	return s
}

// ServeHTTP delegates to the configured ServeMux.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Probat Decision, Evidence, Claim, Artifact & Signed Ledger API
	s.mux.HandleFunc("POST /v1/works", s.withScope(s.handleCreateWork))
	s.mux.HandleFunc("GET /v1/works", s.withScope(s.handleListWorks))
	s.mux.HandleFunc("GET /v1/works/{id}", s.withScope(s.handleGetWork))
	s.mux.HandleFunc("POST /v1/works/{id}/evidence", s.withScope(s.handleRegisterEvidence))
	s.mux.HandleFunc("GET /v1/works/{id}/evidence", s.withScope(s.handleListEvidences))
	s.mux.HandleFunc("POST /v1/works/{id}/evidence/{evidence_id}/revoke", s.withScope(s.handleRevokeWorkEvidence))
	s.mux.HandleFunc("POST /v1/works/{id}/claims", s.withScope(s.handleRegisterClaim))
	s.mux.HandleFunc("GET /v1/works/{id}/claims", s.withScope(s.handleListClaims))
	s.mux.HandleFunc("POST /v1/works/{id}/artifacts", s.withScope(s.handleCommitArtifact))
	s.mux.HandleFunc("GET /v1/works/{id}/artifacts", s.withScope(s.handleListWorkArtifacts))
	s.mux.HandleFunc("POST /v1/artifacts/{id}/unseal", s.withScope(s.handleUnsealArtifact))
	s.mux.HandleFunc("POST /v1/works/{id}/proposals", s.withScope(s.handlePropose))
	s.mux.HandleFunc("GET /v1/decisions", s.withScope(s.handleListDecisions))
	s.mux.HandleFunc("GET /v1/decisions/{id}", s.withScope(s.handleGetDecision))
	s.mux.HandleFunc("POST /v1/decisions/{id}/approve", s.withScope(s.handleApproveDecision))
	s.mux.HandleFunc("POST /v1/decisions/{id}/outcome", s.withScope(s.handleRecordOutcome))
	s.mux.HandleFunc("GET /v1/works/{id}/ledger", s.withScope(s.handleWorkLedger))
	s.mux.HandleFunc("GET /v1/works/{id}/audit", s.withScope(s.handleWorkAudit))
	s.mux.HandleFunc("DELETE /v1/subjects/{id}", s.withScope(s.handleShredSubject))
}

func (s *Server) withScope(next func(http.ResponseWriter, *http.Request, probat.Scope)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.ScopeResolver == nil {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "scope resolver not configured")
			return
		}
		scope, err := s.cfg.ScopeResolver(r)
		if err != nil || scope.TenantID == "" {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid tenant scope required")
			return
		}
		next(w, r, scope)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"code":    code,
		"message": msg,
	})
}

func mapError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, probat.ErrNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
	case errors.Is(err, probat.ErrConflict), errors.Is(err, probat.ErrAlreadyExists),
		errors.Is(err, probat.ErrStaleApproval), errors.Is(err, probat.ErrSelfApproval),
		errors.Is(err, probat.ErrInvalidState):
		writeError(w, http.StatusConflict, "CONFLICT", err.Error())
	case errors.Is(err, probat.ErrBlocked):
		writeError(w, http.StatusForbidden, "BLOCKED", err.Error())
	case errors.Is(err, probat.ErrValidation):
		writeError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
	}
}
