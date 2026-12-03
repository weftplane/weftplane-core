package store

// Audit read-surface tests: §5.1 keyset paging + filters over the
// hash-chained log, the §5.1 cursor codec, and the §7.7 anchor timestamp.

import (
	"context"
	"encoding/base64"
	"testing"
	"time"
)

func TestAuditCursorCodec(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 0, 0, 123456000, time.UTC)
	enc := encodeAuditCursor(now, "0192045b-8f67-7455-8deb-96d129787099")
	k, id, err := decodeAuditCursor(enc)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !k.Equal(now) || id != "0192045b-8f67-7455-8deb-96d129787099" {
		t.Errorf("roundtrip: %v %q", k, id)
	}

	for name, cur := range map[string]string{
		"not base64":      "!!!not-a-cursor!!!",
		"not json":        base64.RawURLEncoding.EncodeToString([]byte("garbage")),
		"empty id":        base64.RawURLEncoding.EncodeToString([]byte(`{"k":"2026-11-22T10:00:00Z","i":"","d":"next"}`)),
		"non-uuid id":     base64.RawURLEncoding.EncodeToString([]byte(`{"k":"2026-11-22T10:00:00Z","i":"garbage-id","d":"next"}`)),
		"wrong direction": base64.RawURLEncoding.EncodeToString([]byte(`{"k":"2026-11-22T10:00:00Z","i":"0192","d":"prev"}`)),
		"bad time":        base64.RawURLEncoding.EncodeToString([]byte(`{"k":"yesterday","i":"0192","d":"next"}`)),
	} {
		if _, _, err := decodeAuditCursor(cur); err != ErrInvalidCursor {
			t.Errorf("%s: err = %v, want ErrInvalidCursor", name, err)
		}
	}
}

func TestPGAuditListFiltersPagingAnchors(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	ws1, err := st.CreateWorkspace(ctx, uniqueName("al-ws1"), "AL One", "user", "", "req_al1", nil, nil, &AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create ws1: %v", err)
	}
	ws2, err := st.CreateWorkspace(ctx, uniqueName("al-ws2"), "AL Two", "user", "", "req_al2", nil, nil, &AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create ws2: %v", err)
	}

	base := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	mk := func(id string, wsID, action string, at time.Time) {
		if err := st.Append(ctx, &AuditEntry{
			ID: id, Time: at, ActorType: "user", WorkspaceID: wsID,
			Action: action, RequestID: "req_" + id, Payload: []byte("{}"),
		}); err != nil {
			t.Fatalf("append %s: %v", id, err)
		}
	}
	mk(UUIDv7(), ws1.ID, "test.al.alpha", base)
	mk(UUIDv7(), ws1.ID, "test.al.beta", base.Add(time.Minute))
	mk(UUIDv7(), ws1.ID, "test.al.alpha", base.Add(2*time.Minute))
	mk(UUIDv7(), ws2.ID, "test.al.alpha", base.Add(3*time.Minute))
	mk(UUIDv7(), "", "test.al.alpha", base.Add(4*time.Minute))

	// Workspace scope: only ws1 rows, workspace name resolved, newest first.
	items, _, total, err := st.ListAudit(ctx, AuditFilter{WorkspaceID: ws1.ID})
	if err != nil {
		t.Fatalf("list ws1: %v", err)
	}
	if total < 4 { // three explicit + the workspace-create record
		t.Errorf("ws1 total = %d, want >= 4", total)
	}
	for _, it := range items {
		if it.WorkspaceName != ws1.Name {
			t.Errorf("row %s workspace = %q, want %q", it.ID, it.WorkspaceName, ws1.Name)
		}
	}
	// The explicit trio must be present in the ws1 page (newest-first is
	// asserted directly on the alpha set below).
	var beta bool
	for _, it := range items {
		if it.Action == "test.al.beta" {
			beta = true
		}
	}
	if !beta {
		t.Error("beta row missing from ws1 page")
	}

	// Action filter + platform leg (unscoped): all four alpha rows, newest
	// first, platform row carries no workspace name.
	items, _, total, err = st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha"})
	if err != nil {
		t.Fatalf("list alpha: %v", err)
	}
	if total != 4 || len(items) != 4 {
		t.Fatalf("alpha: %d items / total %d, want 4/4", len(items), total)
	}
	if items[0].WorkspaceName != "" || items[1].WorkspaceName != ws2.Name ||
		items[2].WorkspaceName != ws1.Name || items[3].WorkspaceName != ws1.Name {
		t.Errorf("workspace resolution: %q %q %q %q",
			items[0].WorkspaceName, items[1].WorkspaceName, items[2].WorkspaceName, items[3].WorkspaceName)
	}
	if !items[0].Time.After(items[3].Time) {
		t.Error("not newest-first")
	}
	if items[0].RequestID != "req_"+items[0].ID {
		t.Errorf("request id: %q", items[0].RequestID)
	}

	// Since filter: alphas at T+2m and later.
	items, _, total, err = st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha", Since: base.Add(2 * time.Minute)})
	if err != nil {
		t.Fatalf("list since: %v", err)
	}
	if total != 3 || len(items) != 3 || items[0].Time.Before(base.Add(2*time.Minute)) {
		t.Errorf("since: %d items / total %d", len(items), total)
	}

	// Paging: page1 [T+4m, T+3m], cursor resumes at [T+2m, T0]; total is
	// page-independent.
	page1, next, total, err := st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha", Limit: 2})
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if len(page1) != 2 || next == "" || total != 4 {
		t.Fatalf("page1: %d items, next %q, total %d", len(page1), next, total)
	}
	page2, next2, total2, err := st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha", Limit: 2, Cursor: next})
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if len(page2) != 2 || next2 != "" || total2 != 4 {
		t.Errorf("page2: %d items, next %q, total %d", len(page2), next2, total2)
	}
	if page2[0].ID == page1[0].ID || page2[0].ID == page1[1].ID {
		t.Errorf("cursor did not advance: p1 %s/%s, p2 starts %s", page1[0].ID, page1[1].ID, page2[0].ID)
	}
	// A full page that is also the end must not hand a cursor.
	_, nextFull, _, err := st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha", Limit: 4})
	if err != nil {
		t.Fatalf("full page: %v", err)
	}
	if nextFull != "" {
		t.Errorf("end-of-stream full page handed a cursor %q", nextFull)
	}
	// A full page with a successor must hand one.
	_, nextMid, _, err := st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha", Limit: 3})
	if err != nil {
		t.Fatalf("mid page: %v", err)
	}
	if nextMid == "" {
		t.Error("full page with successor handed no cursor")
	}
	// Limit clamps: 0 → default 50 (returns all 4), 501 → 500 cap (no error).
	if n, _, _, err := st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha", Limit: 0}); err != nil || len(n) != 4 {
		t.Errorf("default limit: %d items, err %v", len(n), err)
	}
	if n, _, _, err := st.ListAudit(ctx, AuditFilter{Action: "test.al.alpha", Limit: 501}); err != nil || len(n) != 4 {
		t.Errorf("clamped limit: %d items, err %v", len(n), err)
	}
}

func TestPGAuditLastAnchor(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	var n int
	if err := st.Pool.QueryRow(ctx, `select count(*) from events.audit_anchors`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	t0, err := st.LastAuditAnchor(ctx)
	if err != nil {
		t.Fatalf("last anchor: %v", err)
	}
	if n == 0 && !t0.IsZero() {
		t.Errorf("empty anchors table returned %v, want zero", t0)
	}

	head, err := st.Verify(ctx)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	anchored := time.Date(2026, 11, 22, 11, 0, 0, 0, time.UTC).UTC()
	if _, err := st.Pool.Exec(ctx,
		`insert into events.audit_anchors (id, anchored_at, head_id, head_hash, verified_rows)
		 values ($1::uuid, $2::timestamptz, $3::uuid, $4, $5)`,
		UUIDv7(), anchored, UUIDv7(), head.HeadHash, head.VerifiedRows); err != nil {
		t.Fatalf("insert anchor: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from events.audit_anchors where anchored_at = $1::timestamptz`, anchored)
	})

	got, err := st.LastAuditAnchor(ctx)
	if err != nil {
		t.Fatalf("last anchor after insert: %v", err)
	}
	if !got.Equal(anchored) {
		t.Errorf("last anchor = %v, want %v", got, anchored)
	}
}
