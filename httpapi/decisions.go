package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
)

func (s *Server) handleCreateWork(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var work probat.Work
	if err := json.NewDecoder(r.Body).Decode(&work); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	work.Scope = scope
	out, err := s.cfg.Engine.CreateWork(r.Context(), work)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleListWorks(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	out, err := s.cfg.Engine.ListWorks(r.Context(), scope)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetWork(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	out, err := s.cfg.Engine.GetWork(r.Context(), scope, r.PathValue("id"))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRegisterEvidence(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var ev probat.Evidence
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	ev.Scope = scope
	out, err := s.cfg.Engine.RegisterEvidence(r.Context(), ev)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleListEvidences(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	out, err := s.cfg.Engine.ListEvidences(r.Context(), scope)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeWorkEvidence(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		RevokingID string `json:"revoking_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if err := s.cfg.Engine.RevokeEvidence(r.Context(), scope, r.PathValue("evidence_id"), body.RevokingID); err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleRegisterClaim(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var clm probat.Claim
	if err := json.NewDecoder(r.Body).Decode(&clm); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	clm.Scope = scope
	out, err := s.cfg.Engine.RegisterClaim(r.Context(), clm)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleListClaims(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	out, err := s.cfg.Engine.ListClaims(r.Context(), scope, r.URL.Query().Get("evidence_id"))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCommitArtifact(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req engine.CommitArtifactRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	req.WorkID = r.PathValue("id")
	res, err := s.cfg.Engine.CommitArtifact(r.Context(), scope, req)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleListWorkArtifacts(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	out, err := s.cfg.Engine.ListArtifacts(r.Context(), scope, r.PathValue("id"))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUnsealArtifact(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		MaskedContent string `json:"masked_content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	content, err := s.cfg.Engine.UnsealArtifact(r.Context(), scope, r.PathValue("id"), body.MaskedContent)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"content": content})
}

func (s *Server) handlePropose(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var prop probat.Proposal
	if err := json.NewDecoder(r.Body).Decode(&prop); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	prop.WorkID = r.PathValue("id")
	dec, err := s.cfg.Engine.Propose(r.Context(), scope, prop)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, dec)
}

func (s *Server) handleListDecisions(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	q := r.URL.Query()
	out, err := s.cfg.Engine.ListDecisions(r.Context(), scope, q.Get("work_id"), probat.DecisionStatus(q.Get("status")))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetDecision(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	dec, err := s.cfg.Engine.GetDecision(r.Context(), scope, r.PathValue("id"))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dec)
}

func (s *Server) handleApproveDecision(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var in engine.ApprovalInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	in.DecisionID = r.PathValue("id")
	dec, err := s.cfg.Engine.Approve(r.Context(), scope, in)
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dec)
}

func (s *Server) handleRecordOutcome(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var out probat.Outcome
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	out.DecisionID = r.PathValue("id")
	if err := s.cfg.Engine.RecordOutcome(r.Context(), scope, out); err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

func (s *Server) handleWorkLedger(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	entries, err := s.cfg.Engine.ListLedger(r.Context(), scope, r.PathValue("id"))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleWorkAudit(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	bundle, err := s.cfg.Engine.ExportBundle(r.Context(), scope, r.PathValue("id"))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleShredSubject(w http.ResponseWriter, r *http.Request, scope probat.Scope) {
	if s.cfg.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "probat engine not configured")
		return
	}
	shredded, err := s.cfg.Engine.ShredSubject(r.Context(), scope, r.PathValue("id"))
	if err != nil {
		mapError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"shredded": shredded})
}
