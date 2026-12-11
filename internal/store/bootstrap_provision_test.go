package store

// §7.5 first-run provisioning: the burn, the bootstrap admin, workspace
// "default", project "default", and the workspace admin binding commit in
// one transaction — any failure rolls the burn back so the token survives
// a crashed first run.

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// resetDefaultWorkspace removes the global "default" workspace and
// everything hanging off it so provisioning tests are order-independent
// (the shared container makes "default" a package-wide singleton). The
// bootstrap user and its platform binding are deliberately left alone —
// they are idempotent and not part of the workspace fixture.
func resetDefaultWorkspace(t *testing.T, st *Store) {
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

func TestPGBootstrapSessionProvisioned(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	resetDefaultWorkspace(t, st)

	hash := tokenHash("boot-prov-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash, time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	reqID := "req-" + UUIDv7()
	u, sess, prov, err := st.BootstrapSessionProvisioned(ctx, hash, "cli", nil, tokenHash("brt-"+UUIDv7()), time.Hour, reqID)
	if err != nil {
		t.Fatalf("provisioned bootstrap: %v", err)
	}
	if sess.UserID != u.ID {
		t.Errorf("session user = %s, want %s", sess.UserID, u.ID)
	}
	if prov.Workspace.Status != "created" || prov.Project.Status != "created" || prov.Binding.Status != "created" {
		t.Errorf("statuses = %+v, want created/created/created", prov)
	}
	if prov.Workspace.Name != "default" || prov.Workspace.ID == "" {
		t.Errorf("workspace = %+v, want name default + id", prov.Workspace)
	}
	if prov.Project.Name != "default" || prov.Project.ID == "" {
		t.Errorf("project = %+v, want name default + id", prov.Project)
	}
	if prov.Binding.Role != "admin" || prov.Binding.Scope != "workspace" || prov.Binding.ID == "" {
		t.Errorf("binding = %+v, want admin/workspace + id", prov.Binding)
	}
	if len(prov.Report) != 3 {
		t.Errorf("report = %v, want 3 outcome lines", prov.Report)
	}
	if len(prov.Audits) != 4 {
		t.Fatalf("audits = %d, want 4 (platform binding.create, workspace.create, project.create, workspace binding.create)", len(prov.Audits))
	}
	platformAudited := false
	for _, a := range prov.Audits {
		if a.ID == "" {
			t.Errorf("audit %q has no assigned id", a.Action)
		}
		if a.Action == "binding.create" && bytes.Contains(a.Payload, []byte(`"scope":"platform"`)) {
			platformAudited = true
		}
	}
	if !platformAudited {
		t.Errorf("platform-admin grant was not audited: %+v", prov.Audits)
	}

	// The workspace and project exist with the deterministic namespace.
	var wsID, wsName string
	if err := st.Pool.QueryRow(ctx,
		`select id::text, name from iam.workspaces where name = 'default'`).Scan(&wsID, &wsName); err != nil {
		t.Fatalf("default workspace: %v", err)
	}
	if wsName != "default" {
		t.Errorf("workspace name = %q", wsName)
	}
	if prov.Workspace.ID != wsID {
		t.Errorf("workspace id = %q, want %q", prov.Workspace.ID, wsID)
	}
	var projNamespace string
	if err := st.Pool.QueryRow(ctx,
		`select namespace from iam.projects where workspace_id = $1::uuid and name = 'default'`, wsID).
		Scan(&projNamespace); err != nil {
		t.Fatalf("default project: %v", err)
	}
	if want := ProjectNamespace("default", "default"); projNamespace != want {
		t.Errorf("namespace = %q, want %q", projNamespace, want)
	}

	// Exactly one workspace admin binding and one platform admin binding.
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.role_bindings
		  where scope = 'workspace' and workspace_id = $1::uuid
		    and role_name = 'admin' and subject_type = 'user' and subject_id = $2::uuid`,
		wsID, u.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("workspace admin bindings = %d (err %v)", n, err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.role_bindings
		  where scope = 'platform' and role_name = 'admin' and subject_type = 'user' and subject_id = $1::uuid`,
		u.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("platform admin bindings = %d (err %v)", n, err)
	}

	// The four write-ahead rows landed under the handler's request id.
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from events.audit_log
		  where request_id = $1 and action in ('workspace.create','project.create','binding.create')`,
		reqID).Scan(&n); err != nil || n != 4 {
		t.Errorf("audit rows = %d (err %v), want 4", n, err)
	}

	// A second run with a fresh token adopts the existing rows and skips
	// duplicate audit writes.
	hash2 := tokenHash("boot-prov2-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash2, time.Hour); err != nil {
		t.Fatalf("create token 2: %v", err)
	}
	_, _, prov2, err := st.BootstrapSessionProvisioned(ctx, hash2, "cli", nil, tokenHash("brt2-"+UUIDv7()), time.Hour, "req-"+UUIDv7())
	if err != nil {
		t.Fatalf("adopting bootstrap: %v", err)
	}
	if prov2.Workspace.Status != "existing" || prov2.Project.Status != "existing" || prov2.Binding.Status != "existing" {
		t.Errorf("rerun statuses = %+v, want existing/existing/existing", prov2)
	}
	if len(prov2.Audits) != 0 {
		t.Errorf("rerun audits = %d, want 0", len(prov2.Audits))
	}
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.workspaces where name = 'default'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("workspace rows = %d (err %v), want 1", n, err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.projects where workspace_id = $1::uuid and name = 'default'`, wsID).Scan(&n); err != nil || n != 1 {
		t.Errorf("project rows = %d (err %v), want 1", n, err)
	}

	// Burned and expired tokens are the uniform unknown and provision
	// nothing.
	if _, _, _, err := st.BootstrapSessionProvisioned(ctx, hash2, "cli", nil, tokenHash("brt3-"+UUIDv7()), time.Hour, "req-"+UUIDv7()); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("reused token = %v, want ErrUnknownToken", err)
	}
	expired := tokenHash("boot-exp-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, expired, -time.Minute); err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	if _, _, _, err := st.BootstrapSessionProvisioned(ctx, expired, "cli", nil, tokenHash("brt4-"+UUIDv7()), time.Hour, "req-"+UUIDv7()); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("expired token = %v, want ErrUnknownToken", err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.bootstrap_tokens where token_hash = $1 and used_at is not null`,
		expired).Scan(&n); err != nil || n != 0 {
		t.Errorf("expired token burned (n=%d, err=%v)", n, err)
	}
}

// TestPGBootstrapSessionProvisionedRollback forces a failure after the
// burn (a duplicate refresh hash violates iam.sessions' unique constraint)
// and proves the burn — and every provisioning write — rolled back, so
// the same token still works on retry.
func TestPGBootstrapSessionProvisionedRollback(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	resetDefaultWorkspace(t, st)

	// Occupy a refresh hash with an unrelated session.
	u, err := st.UpsertUser(ctx, "https://rollback.example", "rb-"+UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	dupHash := tokenHash("dup-" + UUIDv7())
	if _, err := st.CreateSession(ctx, u.ID, "cli", nil, nil, dupHash, time.Hour); err != nil {
		t.Fatalf("seed session: %v", err)
	}

	hash := tokenHash("boot-rb-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash, time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	_, _, _, err = st.BootstrapSessionProvisioned(ctx, hash, "cli", nil, dupHash, time.Hour, "req-"+UUIDv7())
	assertUniqueViolation(t, err)

	var used bool
	if err := st.Pool.QueryRow(ctx,
		`select used_at is not null from iam.bootstrap_tokens where token_hash = $1`, hash).Scan(&used); err != nil {
		t.Fatalf("token state: %v", err)
	}
	if used {
		t.Fatal("token was burned despite the rollback")
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.workspaces where name = 'default'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("default workspace survived the rollback: n=%d err=%v", n, err)
	}

	// The token remains usable: retry with a fresh refresh hash succeeds.
	_, _, prov, err := st.BootstrapSessionProvisioned(ctx, hash, "cli", nil, tokenHash("ok-"+UUIDv7()), time.Hour, "req-"+UUIDv7())
	if err != nil {
		t.Fatalf("retry after rollback: %v", err)
	}
	if prov.Workspace.Status != "created" || prov.Project.Status != "created" || prov.Binding.Status != "created" {
		t.Errorf("retry statuses = %+v, want created/created/created", prov)
	}
}

// TestPGBootstrapSessionProvisionedDisabledUser proves a disabled bootstrap
// account is refused before a session opens, and the token burn rolls back
// with the rest of the transaction (the token stays usable).
func TestPGBootstrapSessionProvisionedDisabledUser(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	resetDefaultWorkspace(t, st)

	// The bootstrap admin is a package-wide singleton: seed it, disable it,
	// and restore it for the other tests in this shared container.
	u, err := st.UpsertUser(ctx, bootstrapIssuer, bootstrapSubject, nil, nil)
	if err != nil {
		t.Fatalf("seed bootstrap user: %v", err)
	}
	if _, err := st.SetUserStatus(ctx, u.ID, "disabled", &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); err != nil {
		t.Fatalf("disable bootstrap user: %v", err)
	}
	t.Cleanup(func() {
		if _, err := st.SetUserStatus(context.Background(), u.ID, "active", &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); err != nil {
			t.Errorf("restore bootstrap user: %v", err)
		}
	})

	hash := tokenHash("boot-disabled-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash, time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	if _, _, _, err := st.BootstrapSessionProvisioned(ctx, hash, "cli", nil, tokenHash("dis-"+UUIDv7()), time.Hour, "req-"+UUIDv7()); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("disabled bootstrap = %v, want ErrUserDisabled", err)
	}

	var used bool
	if err := st.Pool.QueryRow(ctx,
		`select used_at is not null from iam.bootstrap_tokens where token_hash = $1`, hash).Scan(&used); err != nil {
		t.Fatalf("token state: %v", err)
	}
	if used {
		t.Error("token burned despite the disabled-account rollback")
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.workspaces where name = 'default'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("default workspace = %d (err %v), want none after rollback", n, err)
	}
}

// TestPGBootstrapSessionProvisionedRevivesSuspended proves bootstrap adopts
// a suspended/soft-deleted default workspace and project and revives them to
// active rather than stranding the install on a dead workspace.
func TestPGBootstrapSessionProvisionedRevivesSuspended(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	resetDefaultWorkspace(t, st)

	wsID := UUIDv7()
	if _, err := st.Pool.Exec(ctx, `
		insert into iam.workspaces (id, name, display_name, status, deleted_at)
		values ($1::uuid, 'default', 'Default', 'suspended', now())`, wsID); err != nil {
		t.Fatalf("seed suspended workspace: %v", err)
	}
	projID := UUIDv7()
	if _, err := st.Pool.Exec(ctx, `
		insert into iam.projects (id, workspace_id, name, namespace, status, deleted_at)
		values ($1::uuid, $2::uuid, 'default', $3, 'suspended', now())`,
		projID, wsID, ProjectNamespace("default", "default")); err != nil {
		t.Fatalf("seed suspended project: %v", err)
	}

	hash := tokenHash("boot-revive-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash, time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	_, _, prov, err := st.BootstrapSessionProvisioned(ctx, hash, "cli", nil, tokenHash("rev-"+UUIDv7()), time.Hour, "req-"+UUIDv7())
	if err != nil {
		t.Fatalf("provisioned bootstrap: %v", err)
	}
	if prov.Workspace.Status != "existing" || prov.Workspace.ID != wsID {
		t.Errorf("workspace = %+v, want existing %s", prov.Workspace, wsID)
	}
	if prov.Project.Status != "existing" || prov.Project.ID != projID {
		t.Errorf("project = %+v, want existing %s", prov.Project, projID)
	}

	var status string
	var deleted bool
	if err := st.Pool.QueryRow(ctx,
		`select status, deleted_at is not null from iam.workspaces where id = $1::uuid`, wsID).
		Scan(&status, &deleted); err != nil || status != "active" || deleted {
		t.Errorf("workspace after adopt: status=%q deleted=%v err=%v, want active/live", status, deleted, err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select status, deleted_at is not null from iam.projects where id = $1::uuid`, projID).
		Scan(&status, &deleted); err != nil || status != "active" || deleted {
		t.Errorf("project after adopt: status=%q deleted=%v err=%v, want active/live", status, deleted, err)
	}
}

// TestPGBootstrapSessionNoProvision proves the opt-out path keeps the
// pre-provisioning behavior: user + platform admin + session only.
func TestPGBootstrapSessionNoProvision(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	resetDefaultWorkspace(t, st)

	hash := tokenHash("boot-skip-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash, time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	if _, _, _, err := st.BootstrapSession(ctx, hash, "cli", nil, tokenHash("skip-"+UUIDv7()), time.Hour, ""); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.workspaces where name = 'default'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("default workspace = %d (err %v), want absent with provision=false semantics", n, err)
	}
}

// TestPGBootstrapSessionNoProvisionAuditsGrant proves the legacy path's
// platform-admin grant gets its own write-ahead binding.create row when it
// is created — the provisioning path's audit behavior, mirrored.
func TestPGBootstrapSessionNoProvisionAuditsGrant(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	// Drop the singleton bootstrap user's platform grant so this call
	// creates a fresh one (it re-creates exactly one).
	if _, err := st.Pool.Exec(ctx, `
		delete from iam.role_bindings
		 where scope = 'platform' and subject_type = 'user' and role_name = 'admin'
		   and subject_id in (select id from iam.users where issuer = $1 and subject = $2)`,
		bootstrapIssuer, bootstrapSubject); err != nil {
		t.Fatalf("clear platform grant: %v", err)
	}
	// A mid-test failure must not leave the shared container without the
	// singleton grant: restore it unless the bootstrap below recreated one.
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(), `
			insert into iam.role_bindings (id, scope, role_name, subject_type, subject_id, created_by)
			select $1::uuid, 'platform', 'admin', 'user', u.id, u.id
			  from iam.users u
			 where u.issuer = $2 and u.subject = $3
			   and not exists (
			     select 1 from iam.role_bindings b
			      where b.scope = 'platform' and b.subject_type = 'user'
			        and b.subject_id = u.id and b.role_name = 'admin')`,
			UUIDv7(), bootstrapIssuer, bootstrapSubject)
	})

	hash := tokenHash("boot-audit-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash, time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	requestID := "req-" + UUIDv7()
	u, _, au, err := st.BootstrapSession(ctx, hash, "cli", nil, tokenHash("audit-"+UUIDv7()), time.Hour, requestID)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if au == nil {
		t.Fatalf("no binding.create audit returned for the created grant")
	}
	if au.Action != "binding.create" || au.ResourceType != "role_binding" ||
		au.RequestID != requestID || au.ID == "" {
		t.Errorf("audit = %+v", au)
	}
	var outcome string
	if err := st.Pool.QueryRow(ctx,
		`select outcome from events.audit_log where id = $1::uuid`, au.ID).Scan(&outcome); err != nil || outcome != "pending" {
		t.Errorf("audit row outcome = %q (%v), want pending write-ahead", outcome, err)
	}
	var n int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from iam.role_bindings
		 where scope = 'platform' and subject_type = 'user' and role_name = 'admin' and subject_id = $1::uuid`,
		u.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("platform binding = %d (%v), want 1", n, err)
	}
}
