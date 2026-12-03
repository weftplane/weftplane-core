package store

// §5.2 management-surface store tests (real SQL, real constraints): the
// the namespace mint, the project lifecycle, binding scope-strictness,
// custom-role versioning and 409-on-referenced, user-disable session
// revocation, group-membership idempotence, and the SA delete cascade.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func wsSeed(t *testing.T, st *Store, prefix string) Workspace {
	t.Helper()
	var a AuditEntry
	a.ActorType = "user"
	ws, err := st.CreateWorkspace(context.Background(), uniqueName(prefix), prefix+" display", "user", "", "req", nil, nil, &a)
	if err != nil {
		t.Fatalf("seed workspace: %v", err)
	}
	return ws
}

func auditFor() *AuditEntry { return &AuditEntry{ActorType: "user"} }

func auditCount(t *testing.T, st *Store, action, resourceType, resourceID string) int {
	t.Helper()
	var n int
	if err := st.Pool.QueryRow(context.Background(),
		`select count(*) from events.audit_log
		  where action = $1 and resource_type = $2 and resource_id = $3`,
		action, resourceType, resourceID).Scan(&n); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	return n
}

func assertUniqueViolation(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected a unique violation, got nil")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("err = %v, want unique violation 23505", err)
	}
}

func TestProjectNamespaceMint(t *testing.T) {
	a, b := ProjectNamespace("acme", "web"), ProjectNamespace("acme", "web")
	if a != b {
		t.Fatalf("mint not deterministic: %q vs %q", a, b)
	}
	sum := sha256.Sum256([]byte("acme\x00web"))
	wantSuffix := ""
	for _, c := range sum[:4] {
		wantSuffix += string("0123456789abcdef"[c>>4]) + string("0123456789abcdef"[c&0xf])
	}
	if a != "wp-acme-web-"+wantSuffix {
		t.Errorf("namespace = %q, want wp-acme-web-%s", a, wantSuffix)
	}
	if got := ProjectNamespace("wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww", "pppppppppppppppppppppppppppppppp"); len(got) != 63 {
		t.Errorf("truncated namespace len = %d, want 63", len(got))
	}
}

func TestPGProjectLifecycle(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	ws := wsSeed(t, st, "p52life")

	p, err := st.CreateProject(ctx, ws.ID, ws.Name, "app", auditFor())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if p.Status != "active" || p.Namespace != ProjectNamespace(ws.Name, "app") {
		t.Errorf("created = %+v", p)
	}
	if got, err := st.GetProjectByName(ctx, ws.ID, "app"); err != nil || got.ID != p.ID {
		t.Errorf("get by name = %+v, %v", got, err)
	}
	if got, err := st.GetProjectByNamespace(ctx, ws.ID, p.Namespace); err != nil || got.ID != p.ID {
		t.Errorf("get by namespace = %+v, %v", got, err)
	}
	if n := auditCount(t, st, "project.create", "project", p.ID); n != 1 {
		t.Errorf("project.create audit rows = %d, want 1", n)
	}

	suspended, err := st.PatchProjectStatus(ctx, ws.ID, "app", "suspended", auditFor())
	if err != nil || suspended.Status != "suspended" {
		t.Errorf("patch = %+v, %v", suspended, err)
	}
	if n := auditCount(t, st, "project.update", "project", p.ID); n != 1 {
		t.Errorf("project.update audit rows = %d, want 1", n)
	}

	if err := st.SoftDeleteProject(ctx, ws.ID, "app", auditFor()); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := st.GetProjectByName(ctx, ws.ID, "app"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete err = %v, want ErrNotFound", err)
	}
	if n := auditCount(t, st, "project.delete", "project", p.ID); n != 1 {
		t.Errorf("project.delete audit rows = %d, want 1", n)
	}

	// The soft-deleted row keeps the unique (workspace, name) and the
	// minted namespace, so a same-name recreate is a constraint violation.
	_, err = st.CreateProject(ctx, ws.ID, ws.Name, "app", auditFor())
	assertUniqueViolation(t, err)
}

func TestPGListProjectsCursor(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	ws := wsSeed(t, st, "p52list")

	for _, name := range []string{"alpha", "beta", "gamma"} {
		if _, err := st.CreateProject(ctx, ws.ID, ws.Name, name, auditFor()); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}

	page1, next, total, err := st.ListProjects(ctx, ws.ID, "", 2)
	if err != nil || total != 3 || len(page1) != 2 || next == "" {
		t.Fatalf("page1 = %d items, next %q, total %d, err %v", len(page1), next, total, err)
	}
	// newest first: gamma, beta.
	if page1[0].Name != "gamma" || page1[1].Name != "beta" {
		t.Errorf("page1 order = [%s, %s], want [gamma beta]", page1[0].Name, page1[1].Name)
	}

	page2, next2, total2, err := st.ListProjects(ctx, ws.ID, next, 2)
	if err != nil || len(page2) != 1 || page2[0].Name != "alpha" || next2 != "" {
		t.Errorf("page2 = %+v, next %q, total %d, err %v", page2, next2, total2, err)
	}

	if _, _, _, err := st.ListProjects(ctx, ws.ID, "not-a-cursor", 2); !errors.Is(err, ErrInvalidCursor) {
		t.Errorf("garbage cursor err = %v, want ErrInvalidCursor", err)
	}
}

func TestPGBindingScopeStrictness(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	ws := wsSeed(t, st, "p52bind")
	other := wsSeed(t, st, "p52bind2")

	subject := UUIDv7()
	row, err := st.CreateBinding(ctx, BindingCreate{
		Scope: "workspace", WorkspaceID: ws.ID,
		RoleName: "viewer", SubjectType: "user", SubjectID: subject, CreatedBy: subject,
	}, auditFor())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if row.Scope != "workspace" || row.RoleName == nil || *row.RoleName != "viewer" ||
		row.Workspace == nil || *row.Workspace != ws.Name {
		t.Errorf("rendered row = %+v", row)
	}
	if n := auditCount(t, st, "binding.create", "role_binding", row.ID); n != 1 {
		t.Errorf("binding.create audit rows = %d, want 1", n)
	}

	// A delete outside the route's scope or tenancy is ErrNotFound — no
	// existence leak.
	if err := st.DeleteBinding(ctx, row.ID, "platform", "", "", auditFor()); !errors.Is(err, ErrNotFound) {
		t.Errorf("wrong-scope delete err = %v", err)
	}
	if err := st.DeleteBinding(ctx, row.ID, "workspace", other.ID, "", auditFor()); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-tenant delete err = %v", err)
	}
	if err := st.DeleteBinding(ctx, row.ID, "workspace", ws.ID, "", auditFor()); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if n := auditCount(t, st, "binding.delete", "role_binding", row.ID); n != 1 {
		t.Errorf("binding.delete audit rows = %d, want 1", n)
	}

	// Platform scope lists only platform bindings.
	pb, err := st.CreateBinding(ctx, BindingCreate{
		Scope: "platform", RoleName: "admin",
		SubjectType: "user", SubjectID: subject, CreatedBy: subject,
	}, auditFor())
	if err != nil {
		t.Fatalf("platform binding: %v", err)
	}
	items, next, total, err := st.ListBindingsByScope(ctx, "platform", "", "", "", 50)
	if err != nil || total < 1 || next != "" {
		t.Fatalf("platform list: %d items, total %d, next %q, err %v", len(items), total, next, err)
	}
	found := false
	for _, b := range items {
		if b.ID == pb.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("platform list missing %s", pb.ID)
	}
	if wsItems, _, total, err := st.ListBindingsByScope(ctx, "workspace", ws.ID, "", "", 50); err != nil || total != 0 || len(wsItems) != 0 {
		t.Errorf("ws list after delete = %d items, total %d, err %v", len(wsItems), total, err)
	}
}

func TestPGCustomRoleLifecycle(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	ws := wsSeed(t, st, "p52role")
	other := wsSeed(t, st, "p52role2")

	rules1, _ := json.Marshal([]map[string]string{{"action": "release.write", "effect": "allow"}})
	role, err := st.CreateCustomRole(ctx, ws.ID, uniqueName("role"), rules1, auditFor())
	if err != nil || role.Version != 1 {
		t.Fatalf("create = %+v, %v", role, err)
	}

	rules2, _ := json.Marshal([]map[string]string{{"action": "artifact.read", "effect": "deny"}})
	newName := uniqueName("role2")
	updated, err := st.PatchCustomRole(ctx, ws.ID, role.ID, &newName, rules2, auditFor())
	if err != nil || updated.Version != 2 || updated.Name != newName {
		t.Fatalf("patch = %+v, %v", updated, err)
	}
	if got, err := st.GetCustomRole(ctx, ws.ID, role.ID); err != nil || got.Version != 2 || got.Name != newName {
		t.Fatalf("get = %+v, %v", got, err)
	} else {
		var gotRules, wantRules []map[string]any
		if json.Unmarshal(got.Rules, &gotRules) != nil || json.Unmarshal(rules2, &wantRules) != nil ||
			!reflect.DeepEqual(gotRules, wantRules) {
			t.Errorf("rules after patch = %s, want %s", got.Rules, rules2)
		}
	}
	// Cross-tenant reads are ErrNotFound — no existence leak.
	if _, err := st.GetCustomRole(ctx, other.ID, role.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-tenant get err = %v", err)
	}

	// Referenced roles refuse to die (§5.2 documents the 409).
	subject := UUIDv7()
	b, err := st.CreateBinding(ctx, BindingCreate{
		Scope: "workspace", WorkspaceID: ws.ID,
		CustomRoleID: role.ID, SubjectType: "user", SubjectID: subject, CreatedBy: subject,
	}, auditFor())
	if err != nil {
		t.Fatalf("binding: %v", err)
	}
	if err := st.DeleteCustomRole(ctx, ws.ID, role.ID, auditFor()); !errors.Is(err, ErrRoleInUse) {
		t.Errorf("referenced delete err = %v, want ErrRoleInUse", err)
	}
	if err := st.DeleteBinding(ctx, b.ID, "workspace", ws.ID, "", auditFor()); err != nil {
		t.Fatalf("unbind: %v", err)
	}
	if err := st.DeleteCustomRole(ctx, ws.ID, role.ID, auditFor()); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := st.DeleteCustomRole(ctx, ws.ID, role.ID, auditFor()); !errors.Is(err, ErrNotFound) {
		t.Errorf("double delete err = %v", err)
	}

	for _, action := range []string{"role.create", "role.update", "role.delete"} {
		if n := auditCount(t, st, action, "custom_role", role.ID); n != 1 {
			t.Errorf("%s audit rows = %d, want 1", action, n)
		}
	}
}

func TestPGSetUserStatusRevokesSessions(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	u, err := st.UpsertUser(ctx, "https://p52.test", uniqueName("u52"), nil, nil)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	sess, err := st.CreateSession(ctx, u.ID, "cli", nil, nil, tokenHash(uniqueName("refresh-p52")), time.Hour)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	if _, err := st.SessionGroups(ctx, sess.ID); err != nil {
		t.Fatalf("live session rejected: %v", err)
	}

	if _, err := st.SetUserStatus(ctx, u.ID, "disabled", auditFor()); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := st.SessionGroups(ctx, sess.ID); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("session after disable err = %v, want ErrUnknownToken", err)
	}
	// Re-enable does not resurrect revoked sessions.
	if _, err := st.SetUserStatus(ctx, u.ID, "active", auditFor()); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if _, err := st.SessionGroups(ctx, sess.ID); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("session after re-enable err = %v, want ErrUnknownToken", err)
	}
	if _, err := st.SetUserStatus(ctx, UUIDv7(), "disabled", auditFor()); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user err = %v", err)
	}
	if n := auditCount(t, st, "user.update", "user", u.ID); n != 2 {
		t.Errorf("user.update audit rows = %d, want 2", n)
	}
}

func TestPGGroupMembership(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	g, err := st.CreateGroup(ctx, uniqueName("grp"), auditFor())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if g.Source != "local" || g.ExternalID == nil || *g.ExternalID != g.Name {
		t.Errorf("group = %+v", g)
	}
	if _, err := st.CreateGroup(ctx, g.Name, auditFor()); err == nil {
		t.Errorf("duplicate local group name accepted")
	} else {
		assertUniqueViolation(t, err)
	}

	u, err := st.UpsertUser(ctx, "https://p52.test", uniqueName("u52g"), nil, nil)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := st.AddGroupMember(ctx, g.ID, UUIDv7(), auditFor()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user err = %v", err)
	}
	if err := st.AddGroupMember(ctx, UUIDv7(), u.ID, auditFor()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown group err = %v", err)
	}
	if err := st.AddGroupMember(ctx, g.ID, u.ID, auditFor()); err != nil {
		t.Fatalf("add: %v", err)
	}
	// Idempotent replay: 204-equivalent, and no second audit record.
	if err := st.AddGroupMember(ctx, g.ID, u.ID, auditFor()); err != nil {
		t.Fatalf("replay add: %v", err)
	}
	if n := auditCount(t, st, "group.member.add", "group", g.ID); n != 1 {
		t.Errorf("group.member.add audit rows = %d, want 1", n)
	}

	removed, err := st.RemoveGroupMember(ctx, g.ID, u.ID, auditFor())
	if err != nil || !removed {
		t.Fatalf("remove = %v, %v", removed, err)
	}
	removed, err = st.RemoveGroupMember(ctx, g.ID, u.ID, auditFor())
	if err != nil || removed {
		t.Errorf("replay remove = %v, %v — want (false, nil)", removed, err)
	}
	if n := auditCount(t, st, "group.member.remove", "group", g.ID); n != 1 {
		t.Errorf("group.member.remove audit rows = %d, want 1", n)
	}
}

func TestPGServiceAccountLifecycle(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	ws := wsSeed(t, st, "p52sa")

	desc := "ci bot"
	sa, err := st.CreateServiceAccount(ctx, ws.ID, uniqueName("sa"), &desc, UUIDv7(), auditFor())
	if err != nil || sa.Status != "active" || sa.Description == nil || *sa.Description != desc {
		t.Fatalf("create = %+v, %v", sa, err)
	}

	expires := time.Now().Add(24 * time.Hour)
	if _, err := st.CreateAPIToken(ctx, sa.ID, "t1", tokenHash(uniqueName("wfp_p52_a")), "wfp_p52_a", expires); err != nil {
		t.Fatalf("mint: %v", err)
	}
	if _, err := st.CreateAPIToken(ctx, sa.ID, "t2", tokenHash(uniqueName("wfp_p52_b")), "wfp_p52_b", expires); err != nil {
		t.Fatalf("mint: %v", err)
	}
	toks, err := st.ListSATokens(ctx, sa.ID, 0)
	if err != nil || len(toks) != 2 {
		t.Fatalf("list = %d tokens, %v", len(toks), err)
	}

	sa2, err := st.CreateServiceAccount(ctx, ws.ID, uniqueName("sa2"), nil, UUIDv7(), auditFor())
	if err != nil {
		t.Fatalf("create sa2: %v", err)
	}
	// A token outside the path's SA is ErrNotFound — no existence leak.
	if _, err := st.RevokeServiceAccountToken(ctx, sa2.ID, toks[0].ID, auditFor()); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-SA revoke err = %v, want ErrNotFound", err)
	}
	if revoked, err := st.RevokeServiceAccountToken(ctx, sa.ID, toks[0].ID, auditFor()); err != nil || !revoked {
		t.Errorf("revoke = %v, %v", revoked, err)
	}
	if n := auditCount(t, st, "token.revoke", "api_token", toks[0].ID); n != 1 {
		t.Errorf("token.revoke audit rows = %d, want 1", n)
	}
	if toks, err := st.ListSATokens(ctx, sa.ID, 0); err != nil || len(toks) != 1 {
		t.Errorf("list after revoke = %d, %v", len(toks), err)
	}

	if err := st.DeleteServiceAccount(ctx, ws.ID, sa.ID, auditFor()); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := st.GetServiceAccount(ctx, ws.ID, sa.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete err = %v", err)
	}
	if _, err := st.GetServiceAccount(ctx, ws.ID, UUIDv7()); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing SA err = %v", err)
	}
	if n := auditCount(t, st, "service_account.delete", "service_account", sa.ID); n != 1 {
		t.Errorf("service_account.delete audit rows = %d, want 1", n)
	}
}

func TestPGListUsersCursor(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if _, err := st.UpsertUser(ctx, "https://p52list.test", uniqueName("u52l"), nil, nil); err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}

	page1, next, total, err := st.ListUsers(ctx, "", 2)
	if err != nil || len(page1) != 2 || next == "" || total < 3 {
		t.Fatalf("page1 = %d items, next %q, total %d, err %v", len(page1), next, total, err)
	}
	page2, next2, _, err := st.ListUsers(ctx, next, 2)
	if err != nil || len(page2) == 0 {
		t.Errorf("page2 = %d items, err %v", len(page2), err)
	}
	_ = next2 // may or may not be empty — the table is shared across tests
}

func TestPGGetCustomRoleByID(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	ws := wsSeed(t, st, "p52byid")

	rules, _ := json.Marshal([]map[string]string{{"action": "release.write", "effect": "allow"}})
	role, err := st.CreateCustomRole(ctx, ws.ID, uniqueName("role"), rules, auditFor())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got, err := st.GetCustomRoleByID(ctx, role.ID); err != nil || got.ID != role.ID || got.WorkspaceID != ws.ID {
		t.Errorf("by id = %+v, %v", got, err)
	}
	if _, err := st.GetCustomRoleByID(ctx, UUIDv7()); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing err = %v", err)
	}
}
