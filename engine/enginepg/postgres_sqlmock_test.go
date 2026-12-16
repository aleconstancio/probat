package enginepg_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/engine/enginepg"
)

func TestPostgresStoreWorkArtifactAndSubjectKey(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	store := enginepg.NewPostgresStore(db)
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

	// SaveWork + GetWork
	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO probat_works").WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	if saveErr := store.SaveWork(context.Background(), probat.Work{
		ID:        "w1",
		Scope:     probat.Scope{TenantID: "t1", ActorID: "a1"},
		Title:     "Matter 1",
		Status:    "open",
		CreatedAt: now,
		UpdatedAt: now,
	}); saveErr != nil {
		t.Fatalf("SaveWork: %v", saveErr)
	}

	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT id, space_id, actor_id, title, status, created_at, updated_at FROM probat_works").
		WithArgs("t1", "w1").
		WillReturnRows(sqlmock.NewRows([]string{"id", "space_id", "actor_id", "title", "status", "created_at", "updated_at"}).
			AddRow("w1", "", "a1", "Matter 1", "open", now, now))
	mock.ExpectCommit()

	w, err := store.GetWork(context.Background(), "t1", "w1")
	if err != nil || w.Title != "Matter 1" {
		t.Fatalf("GetWork: %v %+v", err, w)
	}

	// SaveArtifactRecord + GetArtifact
	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO probat_artifacts").WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	if saveErr := store.SaveArtifactRecord(context.Background(), "t1", engine.ArtifactRecord{
		WorkID:       "w1",
		SubjectID:    "subj-1",
		SealedTokens: []byte("sealed-bytes"),
		Ref: probat.ArtifactRef{
			ID:            "art-1",
			Name:          "doc.md",
			MediaType:     "text/markdown",
			Version:       1,
			ContentSHA256: "abc",
			SizeBytes:     10,
			Trust:         probat.TrustUntrustedExternal,
			Status:        probat.ArtifactVerified,
			SourceIDs:     []string{"ev-1"},
			CreatedAt:     now,
		},
	}); saveErr != nil {
		t.Fatalf("SaveArtifactRecord: %v", saveErr)
	}

	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT work_id, id, name, media_type, version, content_sha256").
		WithArgs("t1", "art-1").
		WillReturnRows(sqlmock.NewRows([]string{
			"work_id", "id", "name", "media_type", "version", "content_sha256",
			"size_bytes", "trust_level", "status", "source_ids", "subject_id", "sealed_tokens", "created_at",
		}).AddRow("w1", "art-1", "doc.md", "text/markdown", 1, "abc", int64(10), int16(10), "verified", []byte(`["ev-1"]`), "subj-1", []byte("sealed-bytes"), now))
	mock.ExpectCommit()

	rec, err := store.GetArtifact(context.Background(), "t1", "art-1")
	if err != nil || rec.SubjectID != "subj-1" || string(rec.SealedTokens) != "sealed-bytes" {
		t.Fatalf("GetArtifact: %v %+v", err, rec)
	}

	// SubjectKeyStore: Save + Get + Delete
	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO probat_subject_keys").WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	if saveErr := store.SaveSubjectKey(context.Background(), "t1", "subj-1", []byte("wrapped")); saveErr != nil {
		t.Fatalf("SaveSubjectKey: %v", saveErr)
	}

	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT wrapped_dek FROM probat_subject_keys").
		WithArgs("t1", "subj-1").
		WillReturnError(sql.ErrNoRows)
	mock.ExpectRollback()

	if _, getErr := store.GetSubjectKey(context.Background(), "t1", "subj-1"); getErr == nil {
		t.Fatal("expected error for missing subject key")
	}

	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("DELETE FROM probat_subject_keys").WithArgs("t1", "subj-1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	deleted, err := store.DeleteSubjectKey(context.Background(), "t1", "subj-1")
	if err != nil || !deleted {
		t.Fatalf("DeleteSubjectKey: deleted=%v err=%v", deleted, err)
	}

	// ListDecisions
	decPayload, _ := json.Marshal(probat.Decision{ID: "dec-1", WorkID: "w1", Status: probat.DecisionEscalated})
	mock.ExpectBegin()
	mock.ExpectExec("SELECT set_config").WithArgs("t1").WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT payload FROM probat_decisions").
		WithArgs("t1", "w1", "escalated").
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).AddRow(decPayload))
	mock.ExpectCommit()

	decs, err := store.ListDecisions(context.Background(), "t1", "w1", probat.DecisionEscalated)
	if err != nil || len(decs) != 1 || decs[0].ID != "dec-1" {
		t.Fatalf("ListDecisions: %v %+v", err, decs)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
