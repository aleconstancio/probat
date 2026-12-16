// Package enginepg implements engine.Store backed by PostgreSQL with
// fail-closed FORCE ROW LEVEL SECURITY.
package enginepg

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/guard"
	"github.com/aleconstancio/probat/v2/internal/sqlutil"
	"github.com/aleconstancio/probat/v2/migrations"
)

// PostgresStore is a PostgreSQL-backed engine.Store and guard.SubjectKeyStore enforcing tenant RLS.
type PostgresStore struct {
	db *sql.DB
}

var (
	_ engine.Store          = (*PostgresStore)(nil)
	_ guard.SubjectKeyStore = (*PostgresStore)(nil)
)

// NewPostgresStore wraps db (caller owns lifecycle).
func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

// EnsureSchema applies the 000003_decision_ledger DDL idempotently.
func (s *PostgresStore) EnsureSchema(ctx context.Context) error {
	ddl, err := migrations.DecisionLedgerUpSQL()
	if err != nil {
		return fmt.Errorf("enginepg: load ddl: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("enginepg: apply ddl: %w", err)
	}
	return nil
}

// SaveWork upserts a Work row within a tenant-scoped transaction.
func (s *PostgresStore) SaveWork(ctx context.Context, w probat.Work) error {
	return sqlutil.RunInTenantTx(ctx, s.db, w.Scope.TenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO probat_works (tenant_id, id, space_id, actor_id, title, status, created_at, updated_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			 ON CONFLICT (tenant_id, id) DO UPDATE SET
			   title = EXCLUDED.title,
			   status = EXCLUDED.status,
			   updated_at = EXCLUDED.updated_at`,
			w.Scope.TenantID, w.ID, w.Scope.SpaceID, w.Scope.ActorID, w.Title, w.Status, w.CreatedAt, w.UpdatedAt,
		)
		return err
	})
}

// GetWork loads a Work row for (tenantID, workID).
func (s *PostgresStore) GetWork(ctx context.Context, tenantID, workID string) (probat.Work, error) {
	var w probat.Work
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var spaceID, actorID string
		err := tx.QueryRowContext(ctx,
			`SELECT id, space_id, actor_id, title, status, created_at, updated_at
			 FROM probat_works WHERE tenant_id = $1 AND id = $2`,
			tenantID, workID,
		).Scan(&w.ID, &spaceID, &actorID, &w.Title, &w.Status, &w.CreatedAt, &w.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: work %q not found", probat.ErrNotFound, workID)
		}
		if err != nil {
			return err
		}
		w.Scope = probat.Scope{TenantID: tenantID, SpaceID: spaceID, ActorID: actorID}
		return nil
	})
	return w, err
}

// ListWorks returns all Works for tenantID.
func (s *PostgresStore) ListWorks(ctx context.Context, tenantID string) ([]probat.Work, error) {
	var out []probat.Work
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id, space_id, actor_id, title, status, created_at, updated_at
			 FROM probat_works WHERE tenant_id = $1 ORDER BY updated_at DESC`,
			tenantID,
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var w probat.Work
			var spaceID, actorID string
			if err := rows.Scan(&w.ID, &spaceID, &actorID, &w.Title, &w.Status, &w.CreatedAt, &w.UpdatedAt); err != nil {
				return err
			}
			w.Scope = probat.Scope{TenantID: tenantID, SpaceID: spaceID, ActorID: actorID}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// SaveEvidence inserts an Evidence row within a tenant-scoped transaction.
func (s *PostgresStore) SaveEvidence(ctx context.Context, ev probat.Evidence) error {
	var authJSON []byte
	if ev.Authority != nil {
		var err error
		authJSON, err = json.Marshal(ev.Authority)
		if err != nil {
			return err
		}
	}
	return sqlutil.RunInTenantTx(ctx, s.db, ev.Scope.TenantID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO probat_evidences (
				tenant_id, id, space_id, actor_id, source_uri, content_sha256,
				raw_content, trust_level, authority, captured_at, revoked_by
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (tenant_id, id) DO NOTHING`,
			ev.Scope.TenantID, ev.ID, ev.Scope.SpaceID, ev.Scope.ActorID, ev.SourceURI,
			ev.ContentSHA256, ev.RawContent, int16(ev.Trust), nullJSON(authJSON), ev.CapturedAt, ev.RevokedBy,
		)
		if err != nil {
			return fmt.Errorf("enginepg: save evidence: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return probat.ErrAlreadyExists
		}
		return nil
	})
}

// GetEvidence loads an Evidence row for (tenantID, evidenceID).
func (s *PostgresStore) GetEvidence(ctx context.Context, tenantID, evidenceID string) (probat.Evidence, error) {
	var ev probat.Evidence
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var spaceID, actorID string
		var trust int16
		var authRaw []byte
		row := tx.QueryRowContext(ctx,
			`SELECT id, space_id, actor_id, source_uri, content_sha256, raw_content,
			        trust_level, authority, captured_at, revoked_by
			 FROM probat_evidences WHERE tenant_id = $1 AND id = $2`,
			tenantID, evidenceID,
		)
		if scanErr := row.Scan(&ev.ID, &spaceID, &actorID, &ev.SourceURI, &ev.ContentSHA256,
			&ev.RawContent, &trust, &authRaw, &ev.CapturedAt, &ev.RevokedBy); scanErr != nil {
			if errors.Is(scanErr, sql.ErrNoRows) {
				return fmt.Errorf("%w: evidence %q not found", probat.ErrNotFound, evidenceID)
			}
			return scanErr
		}
		ev.Scope = probat.Scope{TenantID: tenantID, SpaceID: spaceID, ActorID: actorID}
		if trust < 0 || trust > 255 {
			return fmt.Errorf("%w: invalid trust level %d", probat.ErrValidation, trust)
		}
		ev.Trust = probat.TrustLevel(trust)
		if len(authRaw) > 0 {
			var a probat.Authority
			if err := json.Unmarshal(authRaw, &a); err != nil {
				return err
			}
			ev.Authority = &a
		}
		return nil
	})
	return ev, err
}

// ListEvidences returns all Evidences for tenantID.
func (s *PostgresStore) ListEvidences(ctx context.Context, tenantID string) ([]probat.Evidence, error) {
	var out []probat.Evidence
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id, space_id, actor_id, source_uri, content_sha256, raw_content,
			        trust_level, authority, captured_at, revoked_by
			 FROM probat_evidences WHERE tenant_id = $1 ORDER BY captured_at DESC`,
			tenantID,
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var ev probat.Evidence
			var spaceID, actorID string
			var trust int16
			var authRaw []byte
			if err := rows.Scan(&ev.ID, &spaceID, &actorID, &ev.SourceURI, &ev.ContentSHA256,
				&ev.RawContent, &trust, &authRaw, &ev.CapturedAt, &ev.RevokedBy); err != nil {
				return err
			}
			ev.Scope = probat.Scope{TenantID: tenantID, SpaceID: spaceID, ActorID: actorID}
			if trust < 0 || trust > 255 {
				return fmt.Errorf("%w: invalid trust level %d", probat.ErrValidation, trust)
			}
			ev.Trust = probat.TrustLevel(trust)
			if len(authRaw) > 0 {
				var a probat.Authority
				if err := json.Unmarshal(authRaw, &a); err != nil {
					return err
				}
				ev.Authority = &a
			}
			out = append(out, ev)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeEvidence marks an Evidence row as revoked by revokingID.
func (s *PostgresStore) RevokeEvidence(ctx context.Context, tenantID, evidenceID, revokingID string) error {
	return sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE probat_evidences SET revoked_by = $3 WHERE tenant_id = $1 AND id = $2`,
			tenantID, evidenceID, revokingID,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return probat.ErrNotFound
		}
		return nil
	})
}

// SaveClaim inserts a Claim row within a tenant-scoped transaction.
func (s *PostgresStore) SaveClaim(ctx context.Context, clm probat.Claim) error {
	var authJSON []byte
	if clm.Authority != nil {
		var err error
		authJSON, err = json.Marshal(clm.Authority)
		if err != nil {
			return err
		}
	}
	return sqlutil.RunInTenantTx(ctx, s.db, clm.Scope.TenantID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO probat_claims (
				tenant_id, id, evidence_id, text, verbatim_quote, byte_start, byte_end,
				trust_level, authority, valid_from, valid_until, status
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT (tenant_id, id) DO NOTHING`,
			clm.Scope.TenantID, clm.ID, clm.EvidenceID, clm.Text, clm.VerbatimQuote,
			clm.ByteStart, clm.ByteEnd, int16(clm.Trust), nullJSON(authJSON),
			nullTime(clm.ValidFrom), clm.ValidUntil, string(clm.Status),
		)
		if err != nil {
			return fmt.Errorf("enginepg: save claim: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return probat.ErrAlreadyExists
		}
		return nil
	})
}

// GetClaim loads a Claim row for (tenantID, claimID).
func (s *PostgresStore) GetClaim(ctx context.Context, tenantID, claimID string) (probat.Claim, error) {
	var clm probat.Claim
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var trust int16
		var authRaw []byte
		var validFrom sql.NullTime
		var validUntil sql.NullTime
		var status string
		row := tx.QueryRowContext(ctx,
			`SELECT id, evidence_id, text, verbatim_quote, byte_start, byte_end,
			        trust_level, authority, valid_from, valid_until, status
			 FROM probat_claims WHERE tenant_id = $1 AND id = $2`,
			tenantID, claimID,
		)
		if scanErr := row.Scan(&clm.ID, &clm.EvidenceID, &clm.Text, &clm.VerbatimQuote,
			&clm.ByteStart, &clm.ByteEnd, &trust, &authRaw, &validFrom, &validUntil, &status); scanErr != nil {
			if errors.Is(scanErr, sql.ErrNoRows) {
				return fmt.Errorf("%w: claim %q not found", probat.ErrNotFound, claimID)
			}
			return scanErr
		}
		clm.Scope = probat.Scope{TenantID: tenantID}
		if trust < 0 || trust > 255 {
			return fmt.Errorf("%w: invalid trust level %d", probat.ErrValidation, trust)
		}
		clm.Trust = probat.TrustLevel(trust)
		clm.Status = probat.ClaimStatus(status)
		if validFrom.Valid {
			clm.ValidFrom = validFrom.Time
		}
		if validUntil.Valid {
			t := validUntil.Time
			clm.ValidUntil = &t
		}
		if len(authRaw) > 0 {
			var a probat.Authority
			if err := json.Unmarshal(authRaw, &a); err != nil {
				return err
			}
			clm.Authority = &a
		}
		return nil
	})
	return clm, err
}

// ListClaims returns all Claims for tenantID, optionally filtered by evidenceID.
func (s *PostgresStore) ListClaims(ctx context.Context, tenantID, evidenceID string) ([]probat.Claim, error) {
	var out []probat.Claim
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		query := `SELECT id, evidence_id, text, verbatim_quote, byte_start, byte_end,
		                 trust_level, authority, valid_from, valid_until, status
		          FROM probat_claims WHERE tenant_id = $1`
		args := []any{tenantID}
		if evidenceID != "" {
			query += ` AND evidence_id = $2`
			args = append(args, evidenceID)
		}
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var clm probat.Claim
			var trust int16
			var authRaw []byte
			var validFrom, validUntil sql.NullTime
			var status string
			if err := rows.Scan(&clm.ID, &clm.EvidenceID, &clm.Text, &clm.VerbatimQuote,
				&clm.ByteStart, &clm.ByteEnd, &trust, &authRaw, &validFrom, &validUntil, &status); err != nil {
				return err
			}
			clm.Scope = probat.Scope{TenantID: tenantID}
			if trust < 0 || trust > 255 {
				return fmt.Errorf("%w: invalid trust level %d", probat.ErrValidation, trust)
			}
			clm.Trust = probat.TrustLevel(trust)
			clm.Status = probat.ClaimStatus(status)
			if validFrom.Valid {
				clm.ValidFrom = validFrom.Time
			}
			if validUntil.Valid {
				t := validUntil.Time
				clm.ValidUntil = &t
			}
			if len(authRaw) > 0 {
				var a probat.Authority
				if err := json.Unmarshal(authRaw, &a); err != nil {
					return err
				}
				clm.Authority = &a
			}
			out = append(out, clm)
		}
		return rows.Err()
	})
	return out, err
}

// NextArtifactVersion returns max(version)+1 for (tenantID, workID, name).
func (s *PostgresStore) NextArtifactVersion(ctx context.Context, tenantID, workID, name string) (int, error) {
	ver := 1
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var maxVer sql.NullInt64
		if err := tx.QueryRowContext(ctx,
			`SELECT MAX(version) FROM probat_artifacts WHERE tenant_id = $1 AND work_id = $2 AND name = $3`,
			tenantID, workID, name,
		).Scan(&maxVer); err != nil {
			return err
		}
		if maxVer.Valid {
			ver = int(maxVer.Int64) + 1
		}
		return nil
	})
	return ver, err
}

// SaveArtifact inserts an ArtifactRef row.
func (s *PostgresStore) SaveArtifact(ctx context.Context, tenantID, workID string, ref probat.ArtifactRef) error {
	return s.SaveArtifactRecord(ctx, tenantID, engine.ArtifactRecord{Ref: ref, WorkID: workID})
}

// SaveArtifactRecord inserts an ArtifactRef row with optional LGPD subject ID and sealed tokens.
func (s *PostgresStore) SaveArtifactRecord(ctx context.Context, tenantID string, rec engine.ArtifactRecord) error {
	srcJSON, err := json.Marshal(rec.Ref.SourceIDs)
	if err != nil {
		return err
	}
	return sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO probat_artifacts (
				tenant_id, work_id, id, name, media_type, version, content_sha256,
				size_bytes, trust_level, status, source_ids, subject_id, sealed_tokens, created_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			tenantID, rec.WorkID, rec.Ref.ID, rec.Ref.Name, rec.Ref.MediaType, rec.Ref.Version,
			rec.Ref.ContentSHA256, rec.Ref.SizeBytes, int16(rec.Ref.Trust), string(rec.Ref.Status),
			srcJSON, rec.SubjectID, rec.SealedTokens, rec.Ref.CreatedAt,
		)
		return err
	})
}

// GetArtifact loads an ArtifactRecord by (tenantID, artifactID).
func (s *PostgresStore) GetArtifact(ctx context.Context, tenantID, artifactID string) (engine.ArtifactRecord, error) {
	var rec engine.ArtifactRecord
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var trust int16
		var status string
		var srcRaw []byte
		err := tx.QueryRowContext(ctx,
			`SELECT work_id, id, name, media_type, version, content_sha256, size_bytes,
			        trust_level, status, source_ids, subject_id, sealed_tokens, created_at
			 FROM probat_artifacts
			 WHERE tenant_id = $1 AND id = $2`,
			tenantID, artifactID,
		).Scan(&rec.WorkID, &rec.Ref.ID, &rec.Ref.Name, &rec.Ref.MediaType, &rec.Ref.Version,
			&rec.Ref.ContentSHA256, &rec.Ref.SizeBytes, &trust, &status, &srcRaw,
			&rec.SubjectID, &rec.SealedTokens, &rec.Ref.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: artifact %q not found", probat.ErrNotFound, artifactID)
		}
		if err != nil {
			return err
		}
		if trust < 0 || trust > 255 {
			return fmt.Errorf("%w: invalid trust level %d", probat.ErrValidation, trust)
		}
		rec.Ref.Trust = probat.TrustLevel(trust)
		rec.Ref.Status = probat.ArtifactStatus(status)
		if len(srcRaw) > 0 {
			_ = json.Unmarshal(srcRaw, &rec.Ref.SourceIDs)
		}
		return nil
	})
	return rec, err
}

// ListArtifacts returns all ArtifactRefs for (tenantID, workID).
func (s *PostgresStore) ListArtifacts(ctx context.Context, tenantID, workID string) ([]probat.ArtifactRef, error) {
	var out []probat.ArtifactRef
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id, name, media_type, version, content_sha256, size_bytes,
			        trust_level, status, source_ids, created_at
			 FROM probat_artifacts
			 WHERE tenant_id = $1 AND work_id = $2
			 ORDER BY created_at ASC, version ASC`,
			tenantID, workID,
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var ref probat.ArtifactRef
			var trust int16
			var status string
			var srcRaw []byte
			if err := rows.Scan(&ref.ID, &ref.Name, &ref.MediaType, &ref.Version,
				&ref.ContentSHA256, &ref.SizeBytes, &trust, &status, &srcRaw, &ref.CreatedAt); err != nil {
				return err
			}
			if trust < 0 || trust > 255 {
				return fmt.Errorf("%w: invalid trust level %d", probat.ErrValidation, trust)
			}
			ref.Trust = probat.TrustLevel(trust)
			ref.Status = probat.ArtifactStatus(status)
			if len(srcRaw) > 0 {
				_ = json.Unmarshal(srcRaw, &ref.SourceIDs)
			}
			out = append(out, ref)
		}
		return rows.Err()
	})
	return out, err
}

// SaveProposal persists a Proposal row.
func (s *PostgresStore) SaveProposal(ctx context.Context, tenantID string, prop probat.Proposal) error {
	payload, err := json.Marshal(prop)
	if err != nil {
		return err
	}
	return sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO probat_proposals (tenant_id, id, work_id, actor_id, action, payload)
			 VALUES ($1,$2,$3,$4,$5,$6)
			 ON CONFLICT (tenant_id, id) DO NOTHING`,
			tenantID, prop.ID, prop.WorkID, prop.ActorID, prop.Action, payload,
		)
		return err
	})
}

// GetProposal loads a Proposal by (tenantID, proposalID).
func (s *PostgresStore) GetProposal(ctx context.Context, tenantID, proposalID string) (probat.Proposal, error) {
	var prop probat.Proposal
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var payload []byte
		err := tx.QueryRowContext(ctx,
			`SELECT payload FROM probat_proposals WHERE tenant_id = $1 AND id = $2`,
			tenantID, proposalID,
		).Scan(&payload)
		if errors.Is(err, sql.ErrNoRows) {
			return probat.ErrNotFound
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(payload, &prop)
	})
	return prop, err
}

// SaveDecision upserts a Decision row.
func (s *PostgresStore) SaveDecision(ctx context.Context, dec probat.Decision) error {
	payload, err := json.Marshal(dec)
	if err != nil {
		return err
	}
	return sqlutil.RunInTenantTx(ctx, s.db, dec.Scope.TenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO probat_decisions (
				tenant_id, id, work_id, proposal_id, status, challenge_hash, payload, created_at, updated_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (tenant_id, id) DO UPDATE SET
				status = EXCLUDED.status,
				payload = EXCLUDED.payload,
				updated_at = EXCLUDED.updated_at`,
			dec.Scope.TenantID, dec.ID, dec.WorkID, dec.ProposalID,
			string(dec.Status), dec.ChallengeHash, payload, dec.CreatedAt, dec.UpdatedAt,
		)
		return err
	})
}

// GetDecision loads a Decision by (tenantID, decisionID).
func (s *PostgresStore) GetDecision(ctx context.Context, tenantID, decisionID string) (probat.Decision, error) {
	var dec probat.Decision
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var payload []byte
		err := tx.QueryRowContext(ctx,
			`SELECT payload FROM probat_decisions WHERE tenant_id = $1 AND id = $2`,
			tenantID, decisionID,
		).Scan(&payload)
		if errors.Is(err, sql.ErrNoRows) {
			return probat.ErrNotFound
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(payload, &dec)
	})
	return dec, err
}

// ListDecisions returns Decisions for tenantID, optionally filtered by workID and status.
func (s *PostgresStore) ListDecisions(ctx context.Context, tenantID, workID string, status probat.DecisionStatus) ([]probat.Decision, error) {
	var out []probat.Decision
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT payload FROM probat_decisions
			 WHERE tenant_id = $1
			   AND ($2 = '' OR work_id = $2)
			   AND ($3 = '' OR status = $3)
			 ORDER BY updated_at DESC`,
			tenantID, workID, string(status),
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var payload []byte
			if err := rows.Scan(&payload); err != nil {
				return err
			}
			var dec probat.Decision
			if err := json.Unmarshal(payload, &dec); err != nil {
				return err
			}
			out = append(out, dec)
		}
		return rows.Err()
	})
	return out, err
}

// GetSubjectKey loads the wrapped DEK for (tenantID, subjectID).
func (s *PostgresStore) GetSubjectKey(ctx context.Context, tenantID, subjectID string) ([]byte, error) {
	var key []byte
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx,
			`SELECT wrapped_dek FROM probat_subject_keys WHERE tenant_id = $1 AND subject_id = $2`,
			tenantID, subjectID,
		).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: subject key shredded or missing", probat.ErrNotFound)
		}
		return err
	})
	return key, err
}

// SaveSubjectKey persists the wrapped DEK for (tenantID, subjectID).
func (s *PostgresStore) SaveSubjectKey(ctx context.Context, tenantID, subjectID string, key []byte) error {
	return sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO probat_subject_keys (tenant_id, subject_id, wrapped_dek)
			 VALUES ($1,$2,$3)
			 ON CONFLICT (tenant_id, subject_id) DO NOTHING`,
			tenantID, subjectID, key,
		)
		return err
	})
}

// DeleteSubjectKey permanently destroys the wrapped DEK for (tenantID, subjectID).
func (s *PostgresStore) DeleteSubjectKey(ctx context.Context, tenantID, subjectID string) (bool, error) {
	var deleted bool
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM probat_subject_keys WHERE tenant_id = $1 AND subject_id = $2`,
			tenantID, subjectID,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		deleted = n > 0
		return nil
	})
	return deleted, err
}

func nullJSON(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func nullTime(t interface{ IsZero() bool }) any {
	if t.IsZero() {
		return nil
	}
	return t
}
