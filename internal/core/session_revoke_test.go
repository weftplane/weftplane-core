package core

// §5.2 DELETE /v1/auth/sessions/{sessionId} drill against the real store:
// own-session revoke, the admin-only foreign path, the SidDenylist feed,
// and the §6.8 write-ahead audit row. Reuses the f4Store harness (skipped
// with -short or without docker, like the F4 suite).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

type revokeFixture struct {
	s       *Server
	userA   string
	userB   string
	adminID string
	sessA   string
	sessB   string
}

func newRevokeFixture(t *testing.T) *revokeFixture {
	t.Helper()
	st := f4Store(t)
	ctx := context.Background()

	upsert := func(subject string) string {
		u, err := st.UpsertUser(ctx, "https://test.revoke", subject, nil, nil)
		if err != nil {
			t.Fatalf("upsert %s: %v", subject, err)
		}
		return u.ID
	}
	session := func(userID, tag string) string {
		sess, err := st.CreateSession(ctx, userID, "cli", nil, nil,
			auth.TokenHash("refresh-"+tag), time.Hour)
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		return sess.ID
	}
	f := &revokeFixture{
		s:       &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second)},
		userA:   upsert(t.Name() + "-a"),
		userB:   upsert(t.Name() + "-b"),
		adminID: upsert(t.Name() + "-admin"),
	}
	f.sessA = session(f.userA, t.Name()+"-a")
	f.sessB = session(f.userB, t.Name()+"-b")
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,'platform','admin','user',$2::uuid,$2::uuid)`,
		store.UUIDv7(), f.adminID); err != nil {
		t.Fatalf("admin binding: %v", err)
	}
	return f
}

func revokeRequest(t *testing.T, s *Server, principal, sessionID string) *httptest.ResponseRecorder {
	t.Helper()
	p := Principal{Type: rbac.SubjectUser, ID: principal}
	if principal == "sa" {
		p = Principal{Type: rbac.SubjectServiceAccount, ID: store.UUIDv7(), TokenID: store.UUIDv7()}
	}
	r := httptest.NewRequest(http.MethodDelete, "/v1/auth/sessions/"+sessionID, nil)
	r.SetPathValue("sessionId", sessionID)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
	w := httptest.NewRecorder()
	s.handleSessionRevoke(w, r)
	return w
}

func TestRevokeOwnSession(t *testing.T) {
	f := newRevokeFixture(t)
	if w := revokeRequest(t, f.s, f.userA, f.sessA); w.Code != http.StatusNoContent {
		t.Fatalf("own revoke: status %d: %s", w.Code, w.Body.String())
	}
	// The denylist feed must now carry the revoked sid (within its window).
	denied, err := f.s.st.RevokedSessionIDs(context.Background(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := denied[f.sessA]; !ok {
		t.Fatal("revoked session missing from the SidDenylist feed")
	}
	assertRevokeAudit(t, f.s, f.sessA, "success")
}

func TestRevokeForeignSessionForbidden(t *testing.T) {
	f := newRevokeFixture(t)
	if w := revokeRequest(t, f.s, f.userB, f.sessA); w.Code != http.StatusForbidden {
		t.Fatalf("foreign revoke by plain user: %d", w.Code)
	}
	// SAs can never match iam.* actions.
	if w := revokeRequest(t, f.s, "sa", f.sessA); w.Code != http.StatusForbidden {
		t.Fatalf("foreign revoke by SA: %d", w.Code)
	}
}

func TestRevokeForeignSessionAdminAllowed(t *testing.T) {
	f := newRevokeFixture(t)
	if w := revokeRequest(t, f.s, f.adminID, f.sessB); w.Code != http.StatusNoContent {
		t.Fatalf("admin revoke: status %d: %s", w.Code, w.Body.String())
	}
	assertRevokeAudit(t, f.s, f.sessB, "success")
	var reason string
	if err := f.s.st.Pool.QueryRow(context.Background(),
		`select revoke_reason from iam.sessions where id = $1::uuid`, f.sessB).Scan(&reason); err != nil || reason != "admin_revoked" {
		t.Fatalf("revoke_reason = %q (err %v)", reason, err)
	}
}

func TestRevokeUnknownAndMalformed(t *testing.T) {
	f := newRevokeFixture(t)
	if w := revokeRequest(t, f.s, f.userA, store.UUIDv7()); w.Code != http.StatusNotFound {
		t.Fatalf("unknown session: %d", w.Code)
	}
	if w := revokeRequest(t, f.s, f.userA, "../../etc"); w.Code != http.StatusNotFound {
		t.Fatalf("malformed id: %d", w.Code)
	}
	// Idempotent DELETE: a second revoke of the same session still 204s.
	if w := revokeRequest(t, f.s, f.userA, f.sessA); w.Code != http.StatusNoContent {
		t.Fatalf("second revoke: %d", w.Code)
	}
}

func assertRevokeAudit(t *testing.T, s *Server, sessionID, outcome string) {
	t.Helper()
	var count int
	if err := s.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.audit_log
		  where action = 'session.revoke' and resource_id = $1 and outcome = $2`,
		sessionID, outcome).Scan(&count); err != nil || count == 0 {
		t.Fatalf("no %s session.revoke audit row for %s (err %v)", outcome, sessionID, err)
	}
}
