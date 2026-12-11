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

	w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"prod-west","labels":{"env":"prod"}}`, f.pa)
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
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"nope"}`, f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin register = %d, want 403", w.Code)
	}
	// No principal at all → 401.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"nope"}`, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated register = %d, want 401", w.Code)
	}

	// Names are unique: the retry after a lost response is a 409, not a
	// second token.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"prod-west"}`, f.pa); w.Code != http.StatusConflict {
		t.Errorf("dup register = %d, want 409", w.Code)
	}

	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":""}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("blank name = %d, want 400", w.Code)
	}
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"x","labels":[]}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("non-object labels = %d, want 400", w.Code)
	}

	// labels: null registers with the '{}' coalesce.
	w = iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"null-labels","labels":null}`, f.pa)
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

	w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"`+name+`","labels":{"env":"prod"}}`, f.pa)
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

	w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"`+name+`"}`, f.pa)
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

	w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"`+name+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	oldToken, _ := iamJSON(t, w)["bootstrapToken"].(string)

	if w := iamDo(f, t, http.MethodPost, "/v1/clusters/"+name+":rotate-token", "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin rotate = %d, want 403", w.Code)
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

	principal := "system:serviceaccount:default:demo"
	base := "/v1/clusters/" + name + "/identity_mappings"
	w := iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"`+principal+`","principalId":"`+alice.ID+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("upsert: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); m["k8sPrincipal"] != principal || m["principalId"] != alice.ID {
		t.Errorf("upsert body = %v", m)
	}

	// Upsert overwrites the target user.
	w = iamDo(f, t, http.MethodPost, base,
		`{"k8sPrincipal":"`+principal+`","principalId":"`+bob.ID+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("overwrite: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); m["principalId"] != bob.ID {
		t.Errorf("overwrite body = %v", m)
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

	// ServeMux decodes the URL-escaped principal before PathValue.
	delPath := base + "/system%3Aserviceaccount%3Adefault%3Ademo"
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
