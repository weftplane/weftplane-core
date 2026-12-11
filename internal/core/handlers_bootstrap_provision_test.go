package core

// §7.5 first-run provisioning at the HTTP boundary: the bootstrap session
// response carries the provisioning outcome, provision=false keeps the
// legacy shape, and adopt-on-rerun is idempotent. The global "default"
// workspace makes these tests order-sensitive unless reset first.

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/store"
)

// resetDefaultWS removes the global default workspace and its children so
// each provisioning test starts from a known-empty state.
func resetDefaultWS(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	stmts := []string{
		`delete from iam.role_bindings
		  where workspace_id in (select id from iam.workspaces where name = 'default')`,
		`delete from iam.projects
		  where workspace_id in (select id from iam.workspaces where name = 'default')`,
		`delete from iam.workspaces where name = 'default'`,
	}
	for _, q := range stmts {
		if _, err := st.Pool.Exec(ctx, q); err != nil {
			t.Fatalf("reset default workspace: %v", err)
		}
	}
}

// stageBootstrapToken stages a fresh single-use bootstrap token and returns
// its plaintext.
func stageBootstrapToken(t *testing.T, st *store.Store, ttl time.Duration) string {
	t.Helper()
	tok := BootstrapPrefix + strings.ReplaceAll(store.UUIDv7(), "-", "")
	if _, _, err := st.CreateBootstrapToken(context.Background(), auth.TokenHash(tok), ttl); err != nil {
		t.Fatalf("stage bootstrap token: %v", err)
	}
	return tok
}

func TestBootstrapSessionProvisionsDefault(t *testing.T) {
	f := newIAMFixture(t, nil)
	resetDefaultWS(t, f.st)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer

	tok := stageBootstrapToken(t, f.st, time.Hour)
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli"}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
	}
	m := iamJSON(t, w)
	prov, ok := m["provisioned"].(map[string]any)
	if !ok {
		t.Fatalf("provisioned missing: %s", w.Body.String())
	}
	ws, _ := prov["workspace"].(map[string]any)
	if ws["name"] != "default" || ws["status"] != "created" || ws["id"] == "" {
		t.Errorf("workspace = %v, want {name:default, id:<uuid>, status:created}", prov["workspace"])
	}
	proj, _ := prov["project"].(map[string]any)
	if proj["name"] != "default" || proj["status"] != "created" || proj["id"] == "" {
		t.Errorf("project = %v, want {name:default, id:<uuid>, status:created}", prov["project"])
	}
	bind, _ := prov["binding"].(map[string]any)
	if bind["role"] != "admin" || bind["scope"] != "workspace" || bind["status"] != "created" {
		t.Errorf("binding = %v, want {role:admin, scope:workspace, status:created}", prov["binding"])
	}
	if report, ok := prov["report"].([]any); !ok || len(report) != 3 {
		t.Errorf("report = %v, want 3 outcome lines", prov["report"])
	}

	principal, _ := m["principal"].(map[string]any)
	uid, _ := principal["id"].(string)
	if uid == "" {
		t.Fatalf("principal id missing: %s", w.Body.String())
	}

	var wsID string
	if err := f.st.Pool.QueryRow(context.Background(),
		`select id::text from iam.workspaces where name = 'default' and status = 'active'`).Scan(&wsID); err != nil {
		t.Fatalf("default workspace: %v", err)
	}
	if ws["id"] != wsID {
		t.Errorf("provisioned workspace id = %v, want %q", ws["id"], wsID)
	}
	var n int
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from iam.projects where workspace_id = $1::uuid and name = 'default'`, wsID).Scan(&n); err != nil || n != 1 {
		t.Errorf("default project = %d (err %v)", n, err)
	}
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from iam.role_bindings
		  where scope = 'workspace' and workspace_id = $1::uuid
		    and role_name = 'admin' and subject_type = 'user' and subject_id = $2::uuid`,
		wsID, uid).Scan(&n); err != nil || n != 1 {
		t.Errorf("workspace admin binding = %d (err %v)", n, err)
	}

	// The write-ahead provisioning rows — including the platform-admin grant
	// — settle to outcome=success under the bootstrap request id.
	reqID := w.Header().Get("X-Request-Id")
	if reqID == "" {
		t.Fatalf("no X-Request-Id on the bootstrap response")
	}
	var audited, failed int
	if err := f.st.Pool.QueryRow(context.Background(), `
		select count(*), count(*) filter (where outcome <> 'success')
		  from events.audit_log
		 where request_id = $1 and action in ('workspace.create','project.create','binding.create')`,
		reqID).Scan(&audited, &failed); err != nil || audited != 4 || failed != 0 {
		t.Errorf("provisioning audits = %d (%d not success, err %v), want 4/0", audited, failed, err)
	}
}

func TestBootstrapSessionAdoptsOnRerun(t *testing.T) {
	f := newIAMFixture(t, nil)
	resetDefaultWS(t, f.st)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer
	ctx := context.Background()

	ws, err := f.st.CreateWorkspace(ctx, "default", "Default", "user", store.UUIDv7(), "req-seed", nil, nil,
		&store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()})
	if err != nil {
		t.Fatalf("seed workspace: %v", err)
	}
	if _, err := f.st.CreateProject(ctx, ws.ID, ws.Name, "default",
		&store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()}); err != nil {
		t.Fatalf("seed project: %v", err)
	}

	tok := stageBootstrapToken(t, f.st, time.Hour)
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli"}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
	}
	prov, _ := iamJSON(t, w)["provisioned"].(map[string]any)
	wsOut, _ := prov["workspace"].(map[string]any)
	projOut, _ := prov["project"].(map[string]any)
	bindOut, _ := prov["binding"].(map[string]any)
	if wsOut["status"] != "existing" || projOut["status"] != "existing" || bindOut["status"] != "created" {
		t.Errorf("first run = %v, want workspace/project existing + binding created", prov)
	}
	if wsOut["id"] != ws.ID {
		t.Errorf("adopted workspace id = %v, want %q", wsOut["id"], ws.ID)
	}

	// A second fresh token finds every row present.
	tok2 := stageBootstrapToken(t, f.st, time.Hour)
	w = iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok2+`","client":"cli"}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("second bootstrap: %d %s", w.Code, w.Body.String())
	}
	prov2, _ := iamJSON(t, w)["provisioned"].(map[string]any)
	wsOut2, _ := prov2["workspace"].(map[string]any)
	projOut2, _ := prov2["project"].(map[string]any)
	bindOut2, _ := prov2["binding"].(map[string]any)
	if wsOut2["status"] != "existing" || projOut2["status"] != "existing" || bindOut2["status"] != "existing" {
		t.Errorf("rerun = %v, want all existing", prov2)
	}
	var n int
	if err := f.st.Pool.QueryRow(ctx,
		`select count(*) from iam.role_bindings
		  where scope = 'workspace' and workspace_id = $1::uuid
		    and role_name = 'admin' and subject_type = 'user'`, ws.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("workspace admin bindings = %d (err %v), want exactly 1", n, err)
	}
}

func TestBootstrapSessionProvisionFalse(t *testing.T) {
	f := newIAMFixture(t, nil)
	resetDefaultWS(t, f.st)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer

	tok := stageBootstrapToken(t, f.st, time.Hour)
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli","provision":false}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
	}
	if _, present := iamJSON(t, w)["provisioned"]; present {
		t.Errorf("provisioned must be omitted entirely when provision=false: %s", w.Body.String())
	}
	var n int
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from iam.workspaces where name = 'default'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("default workspace = %d (err %v), want absent", n, err)
	}
}

// TestBootstrapSessionProvisionFalseSettlesGrantAudit proves the legacy
// path's binding.create write-ahead row is settled to success by the handler
// after the transaction commits (not left pending).
func TestBootstrapSessionProvisionFalseSettlesGrantAudit(t *testing.T) {
	f := newIAMFixture(t, nil)
	resetDefaultWS(t, f.st)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer
	ctx := context.Background()

	// Drop the singleton platform grant so this login creates a fresh one.
	if _, err := f.st.Pool.Exec(ctx, `
		delete from iam.role_bindings
		 where scope = 'platform' and subject_type = 'user' and role_name = 'admin'
		   and subject_id in (select id from iam.users where issuer = $1 and subject = $2)`,
		"https://bootstrap.weftplane.internal", "bootstrap-admin"); err != nil {
		t.Fatalf("clear platform grant: %v", err)
	}
	t.Cleanup(func() {
		// Restore the singleton grant if the login below failed to create it.
		_, _ = f.st.Pool.Exec(context.Background(), `
			insert into iam.role_bindings (id, scope, role_name, subject_type, subject_id, created_by)
			select $1::uuid, 'platform', 'admin', 'user', u.id, u.id
			  from iam.users u
			 where u.issuer = $2 and u.subject = $3
			   and not exists (
			     select 1 from iam.role_bindings b
			      where b.scope = 'platform' and b.subject_type = 'user'
			        and b.subject_id = u.id and b.role_name = 'admin')`,
			store.UUIDv7(), "https://bootstrap.weftplane.internal", "bootstrap-admin")
	})

	tok := stageBootstrapToken(t, f.st, time.Hour)
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli","provision":false}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
	}
	reqID := w.Header().Get("X-Request-Id")
	var audited, failed int
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*), count(*) filter (where outcome <> 'success')
		  from events.audit_log
		 where request_id = $1 and action = 'binding.create'`, reqID).Scan(&audited, &failed); err != nil || audited != 1 || failed != 0 {
		t.Errorf("binding.create audits = %d (%d not success, err %v), want 1/0", audited, failed, err)
	}
}

// TestBootstrapSessionDisabledUser403 proves a disabled bootstrap account is
// refused with 403 and the token burn rolls back (the token stays usable).
func TestBootstrapSessionDisabledUser403(t *testing.T) {
	f := newIAMFixture(t, nil)
	resetDefaultWS(t, f.st)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer
	ctx := context.Background()

	// The bootstrap admin is a package-wide singleton: disable it, then
	// restore it for the other tests in this shared container.
	var uid string
	if err := f.st.Pool.QueryRow(ctx,
		`select id::text from iam.users where issuer = $1 and subject = $2`,
		"https://bootstrap.weftplane.internal", "bootstrap-admin").Scan(&uid); err != nil {
		t.Fatalf("bootstrap user: %v", err)
	}
	if _, err := f.st.SetUserStatus(ctx, uid, "disabled", &store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()}); err != nil {
		t.Fatalf("disable bootstrap user: %v", err)
	}
	t.Cleanup(func() {
		if _, err := f.st.SetUserStatus(context.Background(), uid, "active", &store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()}); err != nil {
			t.Errorf("restore bootstrap user: %v", err)
		}
	})

	tok := stageBootstrapToken(t, f.st, time.Hour)
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli"}`, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled bootstrap = %d, want 403: %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); !strings.Contains(m["type"].(string), "user-disabled") {
		t.Errorf("problem type = %v, want user-disabled", m["type"])
	}
	var used bool
	if err := f.st.Pool.QueryRow(ctx,
		`select used_at is not null from iam.bootstrap_tokens where token_hash = $1`,
		auth.TokenHash(tok)).Scan(&used); err != nil {
		t.Fatalf("token state: %v", err)
	}
	if used {
		t.Error("token burned despite the disabled-account rollback")
	}
}

// TestBootstrapSessionProvisionFalseDisabled403 covers the legacy opt-out
// path: the disabled-account guard is not bypassed when provision=false, and
// the token burn rolls back with it.
func TestBootstrapSessionProvisionFalseDisabled403(t *testing.T) {
	f := newIAMFixture(t, nil)
	resetDefaultWS(t, f.st)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer
	ctx := context.Background()

	// Establish the singleton bootstrap user first (the legacy path creates
	// it), then disable it for the assertion below.
	first := stageBootstrapToken(t, f.st, time.Hour)
	if w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+first+`","client":"cli","provision":false}`, ""); w.Code != http.StatusCreated {
		t.Fatalf("initial bootstrap: %d %s", w.Code, w.Body.String())
	}

	var uid string
	if err := f.st.Pool.QueryRow(ctx,
		`select id::text from iam.users where issuer = $1 and subject = $2`,
		"https://bootstrap.weftplane.internal", "bootstrap-admin").Scan(&uid); err != nil {
		t.Fatalf("bootstrap user: %v", err)
	}
	if _, err := f.st.SetUserStatus(ctx, uid, "disabled", &store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()}); err != nil {
		t.Fatalf("disable bootstrap user: %v", err)
	}
	t.Cleanup(func() {
		if _, err := f.st.SetUserStatus(context.Background(), uid, "active", &store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()}); err != nil {
			t.Errorf("restore bootstrap user: %v", err)
		}
	})

	tok := stageBootstrapToken(t, f.st, time.Hour)
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli","provision":false}`, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled bootstrap provision=false = %d, want 403: %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); !strings.Contains(m["type"].(string), "user-disabled") {
		t.Errorf("problem type = %v, want user-disabled", m["type"])
	}
	var used bool
	if err := f.st.Pool.QueryRow(ctx,
		`select used_at is not null from iam.bootstrap_tokens where token_hash = $1`,
		auth.TokenHash(tok)).Scan(&used); err != nil {
		t.Fatalf("token state: %v", err)
	}
	if used {
		t.Error("token burned despite the disabled-account rollback")
	}
}

func TestBootstrapSessionBurnedAndExpired401(t *testing.T) {
	f := newIAMFixture(t, nil)
	resetDefaultWS(t, f.st)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer

	tok := stageBootstrapToken(t, f.st, time.Hour)
	if w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli"}`, ""); w.Code != http.StatusCreated {
		t.Fatalf("first bootstrap: %d %s", w.Code, w.Body.String())
	}
	if w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+tok+`","client":"cli"}`, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("reused token = %d, want 401", w.Code)
	}

	expired := stageBootstrapToken(t, f.st, -time.Minute)
	if w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+expired+`","client":"cli"}`, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("expired token = %d, want 401", w.Code)
	}
}
