package core

// F6 registration handler tests, served through the real mux (the
// iamFixture wiring): PA-only surface, the token is shown once but
// staged burnable, and body validation matches the ClusterCreate spec.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/store"
)

func TestClusterCreatePAOnly(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()

	w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"prod-west","labels":{"env":"prod"}}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	m := iamJSON(t, w)
	if m["status"] != "registered" {
		t.Errorf("status = %v, want registered", m["status"])
	}
	if lbl, ok := m["labels"].(map[string]any); !ok || lbl["env"] != "prod" {
		t.Errorf("labels = %v", m["labels"])
	}
	token, _ := m["bootstrapToken"].(string)
	if len(token) <= len(agentBootstrapTokenPrefix) || token[:len(agentBootstrapTokenPrefix)] != agentBootstrapTokenPrefix {
		t.Fatalf("bootstrapToken = %q", token)
	}
	// The staged token resolves at §5.2 Register (hash match), so the
	// one-time burn path is live immediately.
	cluster, err := f.st.TokenCluster(ctx, auth.TokenHash(token))
	if err != nil || cluster.Name != "prod-west" {
		t.Errorf("TokenCluster: cluster=%+v err=%v", cluster, err)
	}

	// Workspace-scope admin is not a PA: denied on this surface.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"nope"}`, f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin register = %d, want 403", w.Code)
	}
	// No principal at all → 401.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"nope"}`, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated register = %d, want 401", w.Code)
	}

	// Names are unique: the retry after a lost response is a 409, not a
	// second token.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"prod-west"}`, f.pa); w.Code != http.StatusConflict {
		t.Errorf("dup register = %d, want 409", w.Code)
	}

	if w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":""}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("blank name = %d, want 400", w.Code)
	}
	// ':' would collide with the /v1/clusters/{name}:rotate-token suffix and
	// hijack the rotate URL; '/', '%', '?', '#' collide with URL path/query
	// delimiters (a name containing them is accepted yet unroutable);
	// control characters are unsafe everywhere.
	for _, bad := range []string{"x:rotate-token", "foo/bar", "x%2Fy", "x?y", "x#y", "bad\u0001name"} {
		if w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"`+bad+`"}`, f.pa); w.Code != http.StatusBadRequest {
			t.Errorf("name %q = %d, want 400", bad, w.Code)
		}
	}
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"x/../y"}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("path-traversal name = %d, want 400", w.Code)
	}
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"x","labels":[]}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("non-object labels = %d, want 400", w.Code)
	}

	// labels: null registers with the '{}' coalesce.
	w = iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"null-labels","labels":null}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("null labels: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); !func() bool { _, ok := m["labels"].(map[string]any); return ok }() {
		t.Errorf("labels = %v, want {}", m["labels"])
	}
}

// GET /v1/clusters is the agent-connectivity view: PA-only (the same
// platform-iam family as registration), a bare [{id,name,status,lastSeen}]
// array, lastSeen null until first contact.
func TestClusterListPAOnly(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()

	name := uniqueName("list-cl")
	if _, err := f.st.RegisterCluster(ctx, name, json.RawMessage(`{"env":"prod"}`)); err != nil {
		t.Fatalf("seed cluster: %v", err)
	}

	w := iamDo(f, t, http.MethodGet, "/v1/clusters", "", f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	var items []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
		t.Fatalf("decode %d: %v: %s", w.Code, err, w.Body.String())
	}
	var found map[string]any
	for _, it := range items {
		if it["name"] == name {
			found = it
		}
	}
	if found == nil {
		t.Fatalf("seeded cluster %q absent from %s", name, w.Body.String())
	}
	if found["id"] == "" || found["status"] != "registered" {
		t.Errorf("item = %v, want id + registered status", found)
	}
	if _, hasLabels := found["labels"]; hasLabels {
		t.Errorf("item %v must not carry registry internals (labels)", found)
	}
	if ls, ok := found["lastSeen"]; !ok || ls != nil {
		t.Errorf("lastSeen = %v, want explicit null before first contact", found["lastSeen"])
	}

	if w := iamDo(f, t, http.MethodGet, "/v1/clusters", "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin list = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodGet, "/v1/clusters", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated list = %d, want 401", w.Code)
	}
}

// GET /v1/clusters/{name} renders registry identity, labels, and the last
// sighting; unknown names are 404 and the surface is PA-only.
func TestClusterGetPAOnly(t *testing.T) {
	f := newIAMFixture(t, nil)
	name := uniqueName("get-cl")

	w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"`+name+`","labels":{"env":"prod"}}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	w = iamDo(f, t, http.MethodGet, "/v1/clusters/"+name, "", f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("detail: %d %s", w.Code, w.Body.String())
	}
	m := iamJSON(t, w)
	if m["name"] != name || m["status"] != "registered" {
		t.Errorf("detail = %v", m)
	}
	if lbl, ok := m["labels"].(map[string]any); !ok || lbl["env"] != "prod" {
		t.Errorf("labels = %v", m["labels"])
	}
	if _, ok := m["createdAt"].(string); !ok {
		t.Errorf("createdAt = %v", m["createdAt"])
	}
	if ls, ok := m["lastSeen"]; !ok || ls != nil {
		t.Errorf("lastSeen = %v, want explicit null", m["lastSeen"])
	}

	if w := iamDo(f, t, http.MethodGet, "/v1/clusters/"+uniqueName("absent"), "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("missing detail = %d, want 404", w.Code)
	}
	if w := iamDo(f, t, http.MethodGet, "/v1/clusters/"+name, "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin detail = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodGet, "/v1/clusters/"+name, "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated detail = %d, want 401", w.Code)
	}
}

// DELETE retires the cluster, revokes its unused token, is idempotent, and
// removes the row from the list view; rotation is refused afterwards.
func TestClusterDeleteIdempotent(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	name := uniqueName("del-cl")

	w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"`+name+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	token, _ := iamJSON(t, w)["bootstrapToken"].(string)
	if token == "" {
		t.Fatalf("no bootstrap token: %s", w.Body.String())
	}

	if w := iamDo(f, t, http.MethodDelete, "/v1/clusters/"+name, "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin delete = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodDelete, "/v1/clusters/"+name, "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated delete = %d, want 401", w.Code)
	}
	if w := iamDo(f, t, http.MethodDelete, "/v1/clusters/"+name, "", f.pa); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}

	w = iamDo(f, t, http.MethodGet, "/v1/clusters/"+name, "", f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("detail after delete: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); m["status"] != "retired" {
		t.Errorf("status after delete = %v, want retired", m["status"])
	}

	// The unused bootstrap token is dead.
	if _, err := f.st.BurnAgentBootstrapToken(ctx, auth.TokenHash(token)); !errors.Is(err, store.ErrUnknownToken) {
		t.Errorf("token after delete = %v, want ErrUnknownToken", err)
	}

	// Idempotent second delete.
	if w := iamDo(f, t, http.MethodDelete, "/v1/clusters/"+name, "", f.pa); w.Code != http.StatusNoContent {
		t.Errorf("second delete = %d, want 204", w.Code)
	}
	// Rotation after retirement is a 404.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters/"+name+":rotate-token", "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("rotate after delete = %d, want 404", w.Code)
	}
	// Missing cluster is a 404.
	if w := iamDo(f, t, http.MethodDelete, "/v1/clusters/"+uniqueName("absent"), "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("missing delete = %d, want 404", w.Code)
	}

	// The list excludes retired rows.
	w = iamDo(f, t, http.MethodGet, "/v1/clusters", "", f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	var items []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	for _, it := range items {
		if it["name"] == name {
			t.Errorf("retired cluster %q still listed", name)
		}
	}
}

// POST /v1/clusters/{name}:rotate-token revokes the prior unused token and
// returns the replacement exactly once; old credentials die immediately.
func TestClusterRotateToken(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	name := uniqueName("rot-cl")

	w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"`+name+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	oldToken, _ := iamJSON(t, w)["bootstrapToken"].(string)

	if w := iamDo(f, t, http.MethodPost, "/v1/clusters/"+name+":rotate-token", "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin rotate = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters/"+name+":rotate-token", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated rotate = %d, want 401", w.Code)
	}
	w = iamDo(f, t, http.MethodPost, "/v1/clusters/"+name+":rotate-token", "", f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
	}
	m := iamJSON(t, w)
	newToken, _ := m["bootstrapToken"].(string)
	if len(newToken) <= len(agentBootstrapTokenPrefix) || newToken[:len(agentBootstrapTokenPrefix)] != agentBootstrapTokenPrefix {
		t.Errorf("rotated token = %q", newToken)
	}
	if _, ok := m["expiresAt"].(string); !ok {
		t.Errorf("expiresAt = %v", m["expiresAt"])
	}

	if _, err := f.st.BurnAgentBootstrapToken(ctx, auth.TokenHash(oldToken)); !errors.Is(err, store.ErrUnknownToken) {
		t.Errorf("old token = %v, want ErrUnknownToken", err)
	}
	got, err := f.st.GetClusterByName(ctx, name)
	if err != nil {
		t.Fatalf("cluster: %v", err)
	}
	if id, err := f.st.BurnAgentBootstrapToken(ctx, auth.TokenHash(newToken)); err != nil || id != got.ID {
		t.Errorf("new token burn = %q %v, want %q", id, err, got.ID)
	}

	if w := iamDo(f, t, http.MethodPost, "/v1/clusters/"+uniqueName("absent")+":rotate-token", "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("missing rotate = %d, want 404", w.Code)
	}
}

// Identity mappings: upsert, list, URL-decoded delete, and principal
// validation (active users only) — all PA-only.
func TestIdentityMappingHandlers(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	name := uniqueName("idmap-cl")
	if _, err := f.st.RegisterCluster(ctx, name, nil); err != nil {
		t.Fatalf("register: %v", err)
	}
	alice, err := f.st.UpsertUser(ctx, "https://idmap.example", "alice-"+store.UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("user alice: %v", err)
	}
	bob, err := f.st.UpsertUser(ctx, "https://idmap.example", "bob-"+store.UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("user bob: %v", err)
	}

	principal := "system:serviceaccount:default:demo-" + store.UUIDv7()
	base := "/v1/clusters/" + name + "/identity_mappings"
	w := iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"`+principal+`","principalId":"`+alice.ID+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("upsert: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); m["k8sPrincipal"] != principal || m["principalId"] != alice.ID {
		t.Errorf("upsert body = %v", m)
	}

	// A different user is a global conflict, not an overwrite: mappings are
	// global by k8s principal (Gate ignores cluster_name).
	w = iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"`+principal+`","principalId":"`+bob.ID+`"}`, f.pa)
	if w.Code != http.StatusConflict {
		t.Fatalf("different user = %d, want 409: %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); !strings.Contains(m["type"].(string), "identity-mapping-conflict") {
		t.Errorf("problem type = %v, want identity-mapping-conflict", m["type"])
	}

	// The same user on another cluster is idempotent (provenance rows).
	cluster2 := uniqueName("idmap-cl2")
	if _, err := f.st.RegisterCluster(ctx, cluster2, nil); err != nil {
		t.Fatalf("register cluster2: %v", err)
	}
	base2 := "/v1/clusters/" + cluster2 + "/identity_mappings"
	w = iamDo(f, t, http.MethodPost, base2,
		`{"k8sPrincipal":"`+principal+`","principalId":"`+alice.ID+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("cross-cluster same user = %d, want 201: %s", w.Code, w.Body.String())
	}

	w = iamDo(f, t, http.MethodGet, base, "", f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(rows) != 1 || rows[0]["k8sPrincipal"] != principal {
		t.Errorf("list = %v", rows)
	}

	// DELETE removes the principal's rows on EVERY cluster, not just this
	// one. ServeMux decodes the URL-escaped principal before PathValue.
	delPath := base + "/" + strings.ReplaceAll(principal, ":", "%3A")
	if w := iamDo(f, t, http.MethodDelete, delPath, "", f.pa); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if w := iamDo(f, t, http.MethodDelete, delPath, "", f.pa); w.Code != http.StatusNoContent {
		t.Errorf("idempotent delete = %d, want 204", w.Code)
	}
	w = iamDo(f, t, http.MethodGet, base, "", f.pa)
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 0 {
		t.Errorf("list after delete = %v (err %v)", rows, err)
	}
	w = iamDo(f, t, http.MethodGet, base2, "", f.pa)
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 0 {
		t.Errorf("cluster2 list after global delete = %v (err %v)", rows, err)
	}

	// Only an active iam.users row is mappable.
	w = iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"nobody","principalId":"`+store.UUIDv7()+`"}`, f.pa)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("unknown principal = %d, want 422", w.Code)
	}
	if m := iamJSON(t, w); !strings.Contains(m["type"].(string), "invalid-principal") {
		t.Errorf("problem type = %v, want invalid-principal", m["type"])
	}
	if _, err := f.st.SetUserStatus(ctx, bob.ID, "disabled", &store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()}); err != nil {
		t.Fatalf("disable bob: %v", err)
	}
	w = iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"nobody","principalId":"`+bob.ID+`"}`, f.pa)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("disabled principal = %d, want 422", w.Code)
	}

	// Service-account ids are never iam.users rows: refused explicitly.
	sa, err := f.st.CreateServiceAccount(ctx, f.ws.ID, uniqueName("idmap-sa"), nil, store.UUIDv7(),
		&store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()})
	if err != nil {
		t.Fatalf("create service account: %v", err)
	}
	w = iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"sa-`+store.UUIDv7()+`","principalId":"`+sa.ID+`"}`, f.pa)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("service-account principal = %d, want 422", w.Code)
	}

	// Body validation.
	if w := iamDo(f, t, http.MethodPost, base, `{"k8sPrincipal":"","principalId":"`+alice.ID+`"}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("blank principal = %d, want 400", w.Code)
	}
	if w := iamDo(f, t, http.MethodPost, base, `{"k8sPrincipal":"x","principalId":"not-a-uuid"}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("bad uuid = %d, want 400", w.Code)
	}

	// Missing cluster is a 404 on every verb.
	absent := "/v1/clusters/" + uniqueName("absent") + "/identity_mappings"
	if w := iamDo(f, t, http.MethodGet, absent, "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("missing cluster list = %d, want 404", w.Code)
	}
	if w := iamDo(f, t, http.MethodPost, absent, `{"k8sPrincipal":"x","principalId":"`+alice.ID+`"}`, f.pa); w.Code != http.StatusNotFound {
		t.Errorf("missing cluster upsert = %d, want 404", w.Code)
	}
	if w := iamDo(f, t, http.MethodDelete, absent+"/x", "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("missing cluster delete = %d, want 404", w.Code)
	}

	// PA-only.
	if w := iamDo(f, t, http.MethodGet, base, "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin list = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"x","principalId":"`+alice.ID+`"}`, f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin upsert = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodDelete, base+"/x", "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin delete = %d, want 403", w.Code)
	}
}

// Malformed rotate actions are 404s with no side effects: neither the
// unsuffixed segment nor a near-miss suffix may revoke or mint a token.
func TestClusterRotateMalformedNoSideEffects(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	name := uniqueName("rot-mal")

	w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"`+name+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	cluster, err := f.st.GetClusterByName(ctx, name)
	if err != nil {
		t.Fatalf("cluster: %v", err)
	}

	// No action suffix: POST /v1/clusters/{clusterAction} matches but the
	// handler cannot split a known action.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters/"+name, "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("unsuffixed action = %d, want 404", w.Code)
	}
	// Near-miss suffix: not the documented action.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters/"+name+":rotate-tokenx", "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("near-miss suffix = %d, want 404", w.Code)
	}

	// No side effects: the registration token is still live and no rotate
	// audit row was written for the cluster.
	var live, audits int
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*) from iam.agent_bootstrap_tokens
		 where cluster_id = $1::uuid and revoked_at is null and used_at is null`, cluster.ID).Scan(&live); err != nil || live != 1 {
		t.Errorf("live tokens = %d (err %v), want the untouched registration token", live, err)
	}
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log
		 where action = 'cluster.rotate_token' and resource_id = $1`, cluster.ID).Scan(&audits); err != nil || audits != 0 {
		t.Errorf("rotate audit rows = %d (err %v), want 0", audits, err)
	}
}

// A 204 DELETE with an Idempotency-Key settles instead of staying in flight:
// the retry replays 204 (no body) rather than 409. Exercised through the
// identity-mapping delete, the idempotent-wrapped 204 route.
func TestIdentityMappingDeleteIdempotencyKeyReplays204(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	name := uniqueName("del-idem")
	if _, err := f.st.RegisterCluster(ctx, name, nil); err != nil {
		t.Fatalf("register: %v", err)
	}
	alice, err := f.st.UpsertUser(ctx, "https://idem.example", "alice-"+store.UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("user: %v", err)
	}
	principal := "system:serviceaccount:default:idem-" + store.UUIDv7()
	if _, err := f.st.UpsertIdentityMapping(ctx, name, principal, alice.ID, store.UUIDv7(),
		&store.AuditEntry{ActorType: "user", ActorID: store.UUIDv7()}); err != nil {
		t.Fatalf("seed mapping: %v", err)
	}

	key := "del-" + store.UUIDv7()
	path := "/v1/clusters/" + name + "/identity_mappings/" + principal
	target := "/v1/clusters/" + name + "/identity_mappings/" + strings.ReplaceAll(principal, ":", "%3A")

	w := iamDoIdem(f, t, http.MethodDelete, target, "", f.pa, key)
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("delete: %d %q, want 204 with no body", w.Code, w.Body.String())
	}
	w = iamDoIdem(f, t, http.MethodDelete, target, "", f.pa, key)
	if w.Code != http.StatusNoContent {
		t.Errorf("replay = %d, want 204 (not 409 in-flight)", w.Code)
	}
	if w.Body.Len() != 0 {
		t.Errorf("replay body = %q, want empty", w.Body.String())
	}

	h := idempotencyScope(key, f.pa, http.MethodDelete, path)
	var status int
	var body string
	if err := f.st.Pool.QueryRow(ctx,
		`select response_status, response_body::text from iam.idempotency_keys where key_hash = $1`,
		h[:]).Scan(&status, &body); err != nil {
		t.Fatalf("idempotency row: %v", err)
	}
	if status != http.StatusNoContent || body != "null" {
		t.Errorf("settled row = status %d body %q, want 204/null", status, body)
	}
}

// A rotate-token replay must not leak the one-time token: the persisted
// response body blanks it (SHA-256 at rest), so the replayed 201 carries
// bootstrapToken "" while the live response carried the real token.
func TestClusterRotateTokenReplayOmitsToken(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	name := uniqueName("rot-idem")

	w := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name, `{"name":"`+name+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	cluster, err := f.st.GetClusterByName(ctx, name)
	if err != nil {
		t.Fatalf("cluster: %v", err)
	}

	key := "rot-" + store.UUIDv7()
	path := "/v1/clusters/" + name + ":rotate-token"
	w = iamDoIdem(f, t, http.MethodPost, path, "", f.pa, key)
	if w.Code != http.StatusCreated {
		t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
	}
	liveToken, _ := iamJSON(t, w)["bootstrapToken"].(string)
	if liveToken == "" {
		t.Fatalf("live rotate response carried no token: %s", w.Body.String())
	}

	// Retry with the same key: the handler must not run; the replayed body
	// omits the token.
	w = iamDoIdem(f, t, http.MethodPost, path, "", f.pa, key)
	if w.Code != http.StatusCreated {
		t.Fatalf("replay: %d %s", w.Code, w.Body.String())
	}
	m := iamJSON(t, w)
	if tok, _ := m["bootstrapToken"].(string); tok != "" {
		t.Errorf("replayed bootstrapToken = %q, want empty", tok)
	}
	if _, ok := m["expiresAt"].(string); !ok {
		t.Errorf("replay dropped expiresAt: %v", m)
	}

	// The persisted replay body never holds the plaintext token.
	h := idempotencyScope(key, f.pa, http.MethodPost, path)
	var body string
	if err := f.st.Pool.QueryRow(ctx,
		`select response_body::text from iam.idempotency_keys where key_hash = $1`,
		h[:]).Scan(&body); err != nil {
		t.Fatalf("idempotency row: %v", err)
	}
	if strings.Contains(body, liveToken) {
		t.Errorf("persisted replay body contains the plaintext token")
	}
	var persisted map[string]any
	if err := json.Unmarshal([]byte(body), &persisted); err != nil {
		t.Fatalf("decode persisted body: %v: %s", err, body)
	}
	if tok, _ := persisted["bootstrapToken"].(string); tok != "" {
		t.Errorf("persisted bootstrapToken = %q, want empty", tok)
	}

	// The replay minted nothing: exactly one live token remains, and it is
	// the one the live response handed out.
	var live int
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*) from iam.agent_bootstrap_tokens
		 where cluster_id = $1::uuid and revoked_at is null and used_at is null`, cluster.ID).Scan(&live); err != nil || live != 1 {
		t.Errorf("live tokens = %d (err %v), want 1", live, err)
	}
	if id, err := f.st.BurnAgentBootstrapToken(ctx, auth.TokenHash(liveToken)); err != nil || id != cluster.ID {
		t.Errorf("live token burn = %q %v, want %q", id, err, cluster.ID)
	}
}

// Bootstrap pickup trims the submitted token (the staged side trims too)
// and explains a prefix-less 401 instead of an unexplained rejection.
func TestBootstrapSessionTrimAndPrefix401(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	ts, err := NewSignerForTest() // the pickup mints the session's access token
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer

	staged := BootstrapPrefix + strings.Repeat("f", 43)
	if _, _, err := f.st.CreateBootstrapToken(ctx, auth.TokenHash(staged), time.Hour); err != nil {
		t.Fatalf("stage token: %v", err)
	}

	// A trailing-newline submission (pasted value) must resolve the row.
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+staged+`\n","client":"cli"}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("trimmed pickup: %d %s", w.Code, w.Body.String())
	}

	// A prefix-less token gets the descriptive 401.
	fresh := strings.Repeat("9", 48)
	w = iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+fresh+`","client":"cli"}`, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bare token pickup = %d, want 401", w.Code)
	}
	m := iamJSON(t, w)
	if !strings.Contains(m["type"].(string), "invalid-bootstrap-token") {
		t.Errorf("problem type = %v, want invalid-bootstrap-token", m["type"])
	}
	detail, _ := m["detail"].(string)
	if !strings.Contains(detail, BootstrapPrefix) {
		t.Errorf("detail %q must name the required %s prefix", detail, BootstrapPrefix)
	}
}
