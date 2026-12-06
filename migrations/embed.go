// Package migrations embeds Probat PostgreSQL decision ledger and RLS schemas.
package migrations

import "embed"

// FS holds the ordered SQL migration files.
//
//go:embed *.sql
var FS embed.FS

// DecisionLedgerUpSQL returns the idempotent PostgreSQL DDL for Probat's durable decision,
// evidence, claim, artifact, subject key, and append-only hash-chained ledger tables with FORCE RLS.
func DecisionLedgerUpSQL() (string, error) {
	b, err := FS.ReadFile("000003_decision_ledger.up.sql")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
