package probat_test

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/aleconstancio/probat/v2"
)

func TestScopeContextPropagation(t *testing.T) {
	if _, ok := probat.ScopeFrom(context.Background()); ok {
		t.Fatal("expected no scope in background context")
	}
	if err := (probat.Scope{}).Validate(); err == nil {
		t.Fatal("expected empty scope validation error")
	}
	want := probat.Scope{
		TenantID:    "t1",
		SpaceID:     "s1",
		ActorID:     "u1",
		AgentID:     "a1",
		DelegatedBy: "partner-1",
		MandateID:   "m-1",
	}
	ctx := probat.WithScope(context.Background(), want)
	got, ok := probat.ScopeFrom(ctx)
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got (%+v, %v), want (%+v, true)", got, ok, want)
	}
}

func TestMinTrustMonotonic(t *testing.T) {
	if got := probat.MinTrust(probat.TrustHumanArbitrated, probat.TrustUntrustedExternal); got != probat.TrustUntrustedExternal {
		t.Fatalf("MinTrust = %v, want untrusted_external", got)
	}
}

func TestAuthorityValidAt(t *testing.T) {
	from := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	auth := probat.Authority{
		Issuer:        "STF",
		Jurisdiction:  "BR",
		Level:         "constitutional",
		Treatment:     probat.TreatmentBinding,
		EffectiveFrom: from,
		EffectiveTo:   to,
	}
	if !auth.ValidAt(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("expected authority to be valid within effective window")
	}
	if auth.ValidAt(time.Date(2024, 12, 31, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("expected authority to be invalid before EffectiveFrom")
	}
	auth.Treatment = probat.TreatmentOverruled
	if auth.ValidAt(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("expected overruled authority to be invalid")
	}
}

func TestApplyPatch(t *testing.T) {
	doc := json.RawMessage(`{"title":"Draft","meta":{"status":"open"}}`)
	patched, err := probat.ApplyPatch(doc, []probat.PatchOp{
		{Op: probat.PatchReplace, Path: "/title", Value: json.RawMessage(`"Final"`)},
		{Op: probat.PatchAdd, Path: "/meta/owner", Value: json.RawMessage(`"u1"`)},
		{Op: probat.PatchRemove, Path: "/meta/status"},
	})
	if err != nil {
		t.Fatalf("ApplyPatch error: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(patched, &m); err != nil {
		t.Fatal(err)
	}
	if m["title"] != "Final" {
		t.Fatalf("title = %v, want Final", m["title"])
	}
	meta := m["meta"].(map[string]any)
	if meta["owner"] != "u1" {
		t.Fatalf("owner = %v, want u1", meta["owner"])
	}
	if _, exists := meta["status"]; exists {
		t.Fatal("expected status removed")
	}
}

func TestEventRoundTrip(t *testing.T) {
	ev, err := probat.NewEvent(probat.EventProposalEvaluated, probat.DonePayload{RunID: "run-1", Text: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := probat.DecodeEvent[probat.DonePayload](ev)
	if err != nil {
		t.Fatal(err)
	}
	if got.Text != "ok" {
		t.Fatalf("got %q, want ok", got.Text)
	}
}
