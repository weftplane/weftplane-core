package store

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestUUIDv7Shape(t *testing.T) {
	id := UUIDv7()
	if len(id) != 36 || id[14] != '7' {
		t.Fatalf("uuid %q: want v7 shape", id)
	}
	if got := id[19]; got != '8' && got != '9' && got != 'a' && got != 'b' {
		t.Errorf("variant nibble %q", got)
	}
}

func TestCanonicalJSONSortedCompact(t *testing.T) {
	got, err := CanonicalJSON([]byte(`{"b":1,"a":[true,null,{"z":"x","y":2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":[true,null,{"y":2,"z":"x"}],"b":1}`; string(got) != want {
		t.Errorf("canonical = %s, want %s", got, want)
	}
	// Number literal preserved.
	if got, _ = CanonicalJSON([]byte(`{"n":1.500}`)); !bytes.Equal(got, []byte(`{"n":1.500}`)) {
		t.Errorf("number literal mangled: %s", got)
	}
	if _, err := CanonicalJSON([]byte(`nope`)); err == nil {
		t.Error("accepted non-JSON payload")
	}
}

func TestAuditHashDeterministicAndChain(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 123456000, time.UTC)
	mk := func(prev []byte) *AuditEntry {
		return &AuditEntry{
			ID: UUIDv7(), Time: now, ActorType: "user", ActorID: "018f-usr",
			Action: "release.create", RequestID: "req-1",
			Payload: []byte(`{"artifact":{"digest":"sha256:aa"}}`), PrevHash: prev,
		}
	}
	a, b := mk(zeroHash), mk(zeroHash)
	if !bytesEqual(auditEntryHash(a), auditEntryHash(b)) {
		t.Error("hash not deterministic for identical input")
	}
	c := mk(auditEntryHash(a))
	if bytesEqual(auditEntryHash(a), auditEntryHash(c)) {
		t.Error("prev_hash not covered by the chain hash")
	}
	// Outcome columns are excluded: mutating them must not change entry_hash.
	h1 := auditEntryHash(a)
	a.Outcome, a.CompletedAt = "success", ptrTime(now.Add(time.Minute))
	if !bytesEqual(auditEntryHash(a), h1) {
		t.Error("outcome columns leaked into the chain hash")
	}
	// JSON-key order of the payload must not matter (canonicalized first).
	d := mk(zeroHash)
	d.Payload = []byte(`{"digest":"sha256:aa","artifact":{}}`)
	d.Payload, _ = CanonicalJSON(d.Payload)
	a2 := mk(zeroHash)
	a2.Payload, _ = CanonicalJSON([]byte(`{"artifact":{},"digest":"sha256:aa"}`))
	if !bytesEqual(auditEntryHash(a2), auditEntryHash(d)) {
		t.Error("payload key order changed the hash")
	}
}

func TestHashInputShape(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	got := hashInputBytes(now, "user", "", "release.create", "", "", "req-1", "", []byte(`{}`))
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatal(err)
	}
	if m["time"] != "2026-11-18T12:00:00Z" || m["actor_id"] != nil || m["decision_id"] != nil {
		t.Errorf("hash input shape: %s", got)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }
