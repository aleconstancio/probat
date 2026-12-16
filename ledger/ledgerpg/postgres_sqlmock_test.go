package ledgerpg_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/ledger"
	"github.com/aleconstancio/probat/v2/ledger/ledgerpg"
)

func TestPostgresStoreAppendAndList(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	signer, err := ledger.GenerateEd25519Signer()
	if err != nil {
		t.Fatal(err)
	}
	store := ledgerpg.NewPostgresStore(db, signer)

	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT seq, hash FROM work_ledger").
		WithArgs("t1", "w1").
		WillReturnError(sql.ErrNoRows)
	mock.ExpectExec("INSERT INTO work_ledger").
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	entry, err := store.Append(context.Background(), probat.LedgerEntry{
		TenantID:  "t1",
		WorkID:    "w1",
		Kind:      "proposal.escalated",
		ActorID:   "agent-1",
		CreatedAt: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if entry.Seq != 1 || entry.Hash == "" || entry.Signature == "" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
