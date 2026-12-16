package jcs_test

import (
	"testing"

	"github.com/aleconstancio/probat/v2/jcs"
)

func TestCanonicalizeJSON(t *testing.T) {
	in := []byte(`{
		"z": [3, 2, 1],
		"a": {"b": true, "a": null, "n": 1.000},
		"empty": ""
	}`)
	got, err := jcs.CanonicalizeJSON(in)
	if err != nil {
		t.Fatalf("CanonicalizeJSON: %v", err)
	}
	want := `{"a":{"a":null,"b":true,"n":1},"empty":"","z":[3,2,1]}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestCanonicalizeDeterminism(t *testing.T) {
	a := map[string]any{"b": "hello\n", "a": 42}
	b := map[string]any{"a": 42, "b": "hello\n"}
	ha, err := jcs.SHA256(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := jcs.SHA256(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Fatalf("canonical hashes differ: %x != %x", ha, hb)
	}
}
