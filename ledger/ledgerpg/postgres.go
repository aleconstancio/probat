// Package ledgerpg implements ledger.Store backed by PostgreSQL with
// fail-closed FORCE ROW LEVEL SECURITY and an append-only immutability trigger.
package ledgerpg

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/internal/sqlutil"
	"github.com/aleconstancio/probat/v2/ledger"
	"github.com/aleconstancio/probat/v2/migrations"
)

// PostgresStore is a PostgreSQL-backed append-only hash-chained ledger.Store.
type PostgresStore struct {
	db     *sql.DB
	signer probat.Signer
	now    func() time.Time
}

var _ ledger.Store = (*PostgresStore)(nil)

// NewPostgresStore wraps db and signs appended entries with signer (optional).
func NewPostgresStore(db *sql.DB, signer probat.Signer) *PostgresStore {
	return &PostgresStore{
		db:     db,
		signer: signer,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// EnsureSchema applies the 000003_decision_ledger DDL idempotently.
func (s *PostgresStore) EnsureSchema(ctx context.Context) error {
	ddl, err := migrations.DecisionLedgerUpSQL()
	if err != nil {
		return fmt.Errorf("ledgerpg: load ddl: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("ledgerpg: apply ddl: %w", err)
	}
	return nil
}

// Append locks the latest chain head for (TenantID, WorkID), computes Seq, PrevHash,
// JCS Hash, and optional Signature, and inserts into work_ledger atomically.
func (s *PostgresStore) Append(ctx context.Context, entry probat.LedgerEntry) (probat.LedgerEntry, error) {
	if entry.TenantID == "" || entry.WorkID == "" || entry.Kind == "" {
		return probat.LedgerEntry{}, fmt.Errorf("%w: tenant_id, work_id, and kind are required", probat.ErrValidation)
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.now()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}

	err := sqlutil.RunInTenantTx(ctx, s.db, entry.TenantID, func(tx *sql.Tx) error {
		var lastSeq int64
		var lastHash string
		row := tx.QueryRowContext(ctx,
			`SELECT seq, hash FROM work_ledger WHERE tenant_id = $1 AND work_id = $2 ORDER BY seq DESC LIMIT 1 FOR UPDATE`,
			entry.TenantID, entry.WorkID,
		)
		if scanErr := row.Scan(&lastSeq, &lastHash); scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
			return fmt.Errorf("ledgerpg: read chain head: %w", scanErr)
		}

		entry.Seq = lastSeq + 1
		entry.PrevHash = lastHash

		digest, err := ledger.EntryDigest(entry)
		if err != nil {
			return err
		}
		entry.Hash = hex.EncodeToString(digest[:])

		if s.signer != nil {
			sig, signErr := s.signer.Sign(ctx, digest)
			if signErr != nil {
				return fmt.Errorf("ledgerpg: sign entry: %w", signErr)
			}
			entry.Signature = hex.EncodeToString(sig)
			entry.KeyID = s.signer.KeyID()
		}

		_, err = tx.ExecContext(ctx,
			`INSERT INTO work_ledger (
				tenant_id, work_id, seq, prev_hash, hash, signature, key_id,
				kind, decision_id, artifact_id, challenge_hash, payload_ref, actor_id, created_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			entry.TenantID, entry.WorkID, entry.Seq, entry.PrevHash, entry.Hash,
			entry.Signature, entry.KeyID, entry.Kind, entry.DecisionID, entry.ArtifactID,
			entry.ChallengeHash, entry.PayloadRef, entry.ActorID, entry.CreatedAt,
		)
		if err != nil {
			return fmt.Errorf("ledgerpg: insert entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return probat.LedgerEntry{}, err
	}
	return entry, nil
}

// List returns the ordered ledger entries for (tenantID, workID).
func (s *PostgresStore) List(ctx context.Context, tenantID, workID string) ([]probat.LedgerEntry, error) {
	if tenantID == "" || workID == "" {
		return nil, fmt.Errorf("%w: tenant_id and work_id are required", probat.ErrValidation)
	}
	var out []probat.LedgerEntry
	err := sqlutil.RunInTenantTx(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT seq, prev_hash, hash, signature, key_id, tenant_id, work_id,
			        kind, decision_id, artifact_id, challenge_hash, payload_ref, actor_id, created_at
			 FROM work_ledger
			 WHERE tenant_id = $1 AND work_id = $2
			 ORDER BY seq ASC`,
			tenantID, workID,
		)
		if err != nil {
			return fmt.Errorf("ledgerpg: list: %w", err)
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var e probat.LedgerEntry
			if err := rows.Scan(
				&e.Seq, &e.PrevHash, &e.Hash, &e.Signature, &e.KeyID,
				&e.TenantID, &e.WorkID, &e.Kind, &e.DecisionID, &e.ArtifactID,
				&e.ChallengeHash, &e.PayloadRef, &e.ActorID, &e.CreatedAt,
			); err != nil {
				return fmt.Errorf("ledgerpg: scan: %w", err)
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
