package core

// §5.2 management-surface handler tests. Served through the real mux so
// route patterns, wrapper chains (authenticated → idempotent), and the
// resolve→authorize ordering are exercised; per-fixture workspaces keep
// rows distinct in the shared f4 container. Principals are injected via
// context (bearer authn is deliberately not mounted).

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type iamFixture struct {
	s       *Server
	handler http.Handler
	st      *store.Store
	ws      store.Workspace
	admin   string // workspace-scope admin
	viewer  string // workspace-scope viewer (reads only)
	pa      string // platform-scope admin
}

func newIAMFixture(t *testing.T, quota []byte) *iamFixture {
	t.Helper()
	st := f4Store(t)
	ctx := context.Background()
	f := &iamFixture{admin: store.UUIDv7(), viewer: store.UUIDv7(), pa: store.UUIDv7()}
	ws, err := st.CreateWorkspace(ctx, uniqueName("iam-ws"), "IAM WS", "user", "", "req_iam", quota, nil, &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	f.ws = ws
	f.st = st
	bindWS(t, st, ws.ID, f.admin, "admin")
	bindWS(t, st, ws.ID, f.viewer, "viewer")
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,null::uuid,'platform','admin','user',$2::uuid,$2::uuid)`,
		store.UUIDv7(), f.pa); err != nil {
		t.Fatalf("platform admin binding: %v", err)
	}
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatalf("bump rbac version: %v", err)
	}
	testCipher, err := newWebhookCipher([]byte("iam-fixture-webhook-key"))
	if err != nil {
		t.Fatal(err)
	}
	f.s = &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), webhookCipher: testCipher, log: nil}
	mux := http.NewServeMux()
	f.s.routes(mux)
	f.handler = httpx.Middleware(defaultCachePrefixes()...)(httpx.Recover(nil)(mux))
	return f
}

func bindWS(t *testing.T, st *store.Store, wsID, userID, role string) {
	t.Helper()
	if _, err := st.Pool.Exec(context.Background(),
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace',$3,'user',$4::uuid,$4::uuid)`,
		store.UUIDv7(), wsID, role, userID); err != nil {
		t.Fatalf("%s binding: %v", role, err)
	}
}

func iamDo(f *iamFixture, t *testing.T, method, path, body, userID string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	if userID != "" {
		r = r.WithContext(context.WithValue(r.Context(), principalKey{},
			Principal{Type: rbac.SubjectUser, ID: userID}))
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// iamDoIdem is iamDo with an Idempotency-Key header, exercising the real
// claim/complete store path through the fixture's mux.
func iamDoIdem(f *iamFixture, t *testing.T, method, path, body, userID, key string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	if userID != "" {
		r = r.WithContext(context.WithValue(r.Context(), principalKey{},
			Principal{Type: rbac.SubjectUser, ID: userID}))
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Idempotency-Key", key)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// TestSessionCreateReplayOmitsCredentials proves POST /v1/auth/sessions is
// idempotency-wrapped but its persisted replay body carries no credentials:
// accessToken/refreshToken are blanked before storage, so a replayed login
// returns the same 201 with empty credential fields. A client that lost the
// live response must re-authenticate without the key.
func TestSessionCreateReplayOmitsCredentials(t *testing.T) {
	f := newIAMFixture(t, nil)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "sess-key-1"
	const iss = "https://idp.sessions.test"
	const aud = "weftplane-cli"
	f.s.idp = &OIDCVerifier{
		Issuer: iss, Audience: aud, client: http.DefaultClient,
		now: time.Now, ttl: time.Hour, fetched: time.Now(),
		keys: map[string]verifiedKey{kid: {alg: "RS256", rsa: &key.PublicKey}},
	}

	idToken := mintIDToken(t, key, kid, nil, map[string]any{
		"iss": iss, "sub": "idem-" + store.UUIDv7(), "aud": aud,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	body := `{"idToken":"` + idToken + `","client":"cli"}`
	idemKey := "sess-" + store.UUIDv7()

	w := iamDoIdem(f, t, http.MethodPost, "/v1/auth/sessions", body, "", idemKey)
	if w.Code != http.StatusCreated {
		t.Fatalf("first login: %d %s", w.Code, w.Body.String())
	}
	first := iamJSON(t, w)
	access, _ := first["accessToken"].(string)
	refresh, _ := first["refreshToken"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("live login must carry credentials: %s", w.Body.String())
	}

	// Replay under the same key: same status, credentials omitted.
	w = iamDoIdem(f, t, http.MethodPost, "/v1/auth/sessions", body, "", idemKey)
	if w.Code != http.StatusCreated {
		t.Fatalf("replay: %d %s", w.Code, w.Body.String())
	}
	replay := iamJSON(t, w)
	if replay["accessToken"] != "" || replay["refreshToken"] != "" {
		t.Errorf("replay credentials = %v/%v, want empty", replay["accessToken"], replay["refreshToken"])
	}

	// The persisted row never held the plaintext credentials.
	h := idempotencyScope(idemKey, "", http.MethodPost, "/v1/auth/sessions")
	var stored string
	if err := f.st.Pool.QueryRow(context.Background(),
		`select response_body::text from iam.idempotency_keys where key_hash = $1`, h[:]).Scan(&stored); err != nil {
		t.Fatalf("idempotency row: %v", err)
	}
	if strings.Contains(stored, access) || strings.Contains(stored, refresh) {
		t.Errorf("persisted replay body carries plaintext credentials: %s", stored)
	}
	var persisted map[string]any
	if err := json.Unmarshal([]byte(stored), &persisted); err != nil {
		t.Fatalf("persisted body: %v: %s", err, stored)
	}
	if persisted["accessToken"] != "" || persisted["refreshToken"] != "" {
		t.Errorf("persisted credentials = %v/%v, want empty", persisted["accessToken"], persisted["refreshToken"])
	}
}

func iamJSON(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %d: %v: %s", w.Code, err, w.Body.String())
	}
	return m
}

func iamItems(t *testing.T, w *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	m := iamJSON(t, w)
	items, ok := m["items"].([]any)
	if !ok {
		t.Fatalf("no items array: %s", w.Body.String())
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, it.(map[string]any))
	}
	return out
}

func iamMakeProject(f *iamFixture, t *testing.T, name string) map[string]any {
	t.Helper()
	w := iamDo(f, t, http.MethodPost, "/v1/workspaces/"+f.ws.Name+"/projects", `{"name":"`+name+`"}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("create project %s: %d %s", name, w.Code, w.Body.String())
	}
	return iamJSON(t, w)
}

func TestIAMProjectLifecycle(t *testing.T) {
	f := newIAMFixture(t, nil)
	base := "/v1/workspaces/" + f.ws.Name + "/projects"

	proj := iamMakeProject(f, t, "alpha")
	if proj["status"] != "active" {
		t.Errorf("status = %v, want active", proj["status"])
	}
	wantNS := "wp-" + f.ws.Name + "-alpha-"
	if ns, _ := proj["namespace"].(string); !strings.HasPrefix(ns, wantNS) || len(ns) > 63 {
		t.Errorf("namespace = %v, want prefix %s…", proj["namespace"], wantNS)
	}

	if w := iamDo(f, t, http.MethodGet, base+"/alpha", "", f.admin); w.Code != http.StatusOK {
		t.Errorf("get project: %d %s", w.Code, w.Body.String())
	}
	// Viewer reads are allowed (project.read), writes are not.
	if w := iamDo(f, t, http.MethodGet, base, "", f.viewer); w.Code != http.StatusOK {
		t.Errorf("viewer list: %d %s", w.Code, w.Body.String())
	}
	if items := iamItems(t, iamDo(f, t, http.MethodGet, base, "", f.viewer)); len(items) < 1 {
		t.Error("list empty")
	}
	if w := iamDo(f, t, http.MethodPost, base, `{"name":"beta"}`, f.viewer); w.Code != http.StatusForbidden {
		t.Errorf("viewer create = %d, want 403", w.Code)
	}

	if w := iamDo(f, t, http.MethodPatch, base+"/alpha", `{"status":"suspended"}`, f.admin); w.Code != http.StatusOK {
		t.Errorf("patch: %d %s", w.Code, w.Body.String())
	} else if m := iamJSON(t, w); m["status"] != "suspended" {
		t.Errorf("patched status = %v", m["status"])
	}
	if w := iamDo(f, t, http.MethodPatch, base+"/alpha", `{"status":"bogus"}`, f.admin); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bogus status = %d, want 422", w.Code)
	}

	if w := iamDo(f, t, http.MethodDelete, base+"/alpha", "", f.admin); w.Code != http.StatusNoContent {
		t.Errorf("delete: %d %s", w.Code, w.Body.String())
	}
	// Soft-deleted project holds the name + namespace: recreate conflicts.
	if w := iamDo(f, t, http.MethodPost, base, `{"name":"alpha"}`, f.admin); w.Code != http.StatusConflict {
		t.Errorf("recreate = %d, want 409", w.Code)
	}
	if w := iamDo(f, t, http.MethodGet, base+"/alpha", "", f.admin); w.Code != http.StatusNotFound {
		t.Errorf("get deleted = %d, want 404", w.Code)
	}
}

func TestIAMProjectMutationsRequireProjectCreate(t *testing.T) {
	f := newIAMFixture(t, nil)
	wsBase := "/v1/workspaces/" + f.ws.Name
	projBase := wsBase + "/projects"
	createRole := func(name, action string) string {
		w := iamDo(f, t, http.MethodPost, wsBase+"/roles",
			`{"name":"`+name+`","rules":[{"action":"`+action+`","effect":"allow"}]}`, f.admin)
		if w.Code != http.StatusCreated {
			t.Fatalf("create role %s: %d %s", name, w.Code, w.Body.String())
		}
		id, _ := iamJSON(t, w)["id"].(string)
		if id == "" {
			t.Fatalf("role %s missing id", name)
		}
		return id
	}
	bindRole := func(roleID, userID string) {
		w := iamDo(f, t, http.MethodPost, wsBase+"/role_bindings",
			`{"scope":"workspace","role":{"customRoleId":"`+roleID+`"},"subject":`+fmt.Sprintf(iamSubj, userID)+`}`, f.admin)
		if w.Code != http.StatusCreated {
			t.Fatalf("bind role %s: %d %s", roleID, w.Code, w.Body.String())
		}
	}

	mutatorRole := createRole("project-mutator", "project.create")
	mutator := store.UUIDv7()
	bindRole(mutatorRole, mutator)

	if w := iamDo(f, t, http.MethodPost, projBase, `{"name":"custom-proj"}`, mutator); w.Code != http.StatusCreated {
		t.Fatalf("project.create create: %d %s", w.Code, w.Body.String())
	}
	if w := iamDo(f, t, http.MethodPatch, projBase+"/custom-proj", `{"displayName":"Custom"}`, mutator); w.Code != http.StatusOK {
		t.Fatalf("project.create patch: %d %s", w.Code, w.Body.String())
	}
	if w := iamDo(f, t, http.MethodDelete, projBase+"/custom-proj", "", mutator); w.Code != http.StatusNoContent {
		t.Fatalf("project.create delete: %d %s", w.Code, w.Body.String())
	}

	otherRole := createRole("release-only", "release.write")
	other := store.UUIDv7()
	bindRole(otherRole, other)

	iamMakeProject(f, t, "protected")
	if w := iamDo(f, t, http.MethodPost, projBase, `{"name":"denied-proj"}`, other); w.Code != http.StatusForbidden {
		t.Errorf("non-project role create = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodPatch, projBase+"/protected", `{"displayName":"Nope"}`, other); w.Code != http.StatusForbidden {
		t.Errorf("non-project role patch = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodDelete, projBase+"/protected", "", other); w.Code != http.StatusForbidden {
		t.Errorf("non-project role delete = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodPatch, projBase+"/protected", `{"displayName":"Nope"}`, f.viewer); w.Code != http.StatusForbidden {
		t.Errorf("viewer patch = %d, want 403", w.Code)
	}

	w := iamDo(f, t, http.MethodPost, projBase, `{"name":"admin-proj"}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("built-in admin create: %d %s", w.Code, w.Body.String())
	}
	if w := iamDo(f, t, http.MethodPatch, projBase+"/admin-proj", `{"displayName":"Admin Proj"}`, f.admin); w.Code != http.StatusOK {
		t.Errorf("built-in admin patch: %d %s", w.Code, w.Body.String())
	}
	if w := iamDo(f, t, http.MethodDelete, projBase+"/admin-proj", "", f.admin); w.Code != http.StatusNoContent {
		t.Errorf("built-in admin delete: %d %s", w.Code, w.Body.String())
	}
}

func TestIAMProjectQuota(t *testing.T) {
	f := newIAMFixture(t, []byte(`{"maxProjects":1}`))
	base := "/v1/workspaces/" + f.ws.Name + "/projects"
	iamMakeProject(f, t, "only")
	w := iamDo(f, t, http.MethodPost, base, `{"name":"second"}`, f.admin)
	if w.Code != http.StatusForbidden {
		t.Errorf("over-quota create = %d, want 403: %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); !strings.Contains(m["type"].(string), "quota-exceeded") {
		t.Errorf("problem type = %v", m["type"])
	}
}

const iamSubj = `{"type":"user","id":"%s"}`

func TestIAMBindings(t *testing.T) {
	f := newIAMFixture(t, nil)
	iamMakeProject(f, t, "alpha")
	wsBase := "/v1/workspaces/" + f.ws.Name
	projBase := wsBase + "/projects/alpha"

	// Workspace-scope binding via the workspace path.
	w := iamDo(f, t, http.MethodPost, wsBase+"/role_bindings",
		`{"scope":"workspace","role":{"name":"deployer"},"subject":`+fmt.Sprintf(iamSubj, store.UUIDv7())+`}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("ws binding: %d %s", w.Code, w.Body.String())
	}
	wsb := iamJSON(t, w)
	if wsb["scope"] != "workspace" {
		t.Errorf("scope = %v", wsb["scope"])
	}
	if wsb["workspaceId"] != f.ws.ID {
		t.Errorf("workspace binding workspaceId = %v, want %s", wsb["workspaceId"], f.ws.ID)
	}

	// Project-scope via the project path: project comes from the path.
	w = iamDo(f, t, http.MethodPost, projBase+"/role_bindings",
		`{"scope":"project","role":{"name":"viewer"},"subject":`+fmt.Sprintf(iamSubj, store.UUIDv7())+`}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("project binding: %d %s", w.Code, w.Body.String())
	}
	pb := iamJSON(t, w)
	if pb["project"] != "alpha" {
		t.Errorf("project = %v, want alpha", pb["project"])
	}
	if pb["workspaceId"] != f.ws.ID {
		t.Errorf("project binding workspaceId = %v, want %s", pb["workspaceId"], f.ws.ID)
	}
	pid, _ := pb["id"].(string)

	// Resource scope via the workspace path names the project in the body.
	w = iamDo(f, t, http.MethodPost, wsBase+"/role_bindings",
		`{"scope":"resource","project":"alpha","resource":"release/ns1/name1","role":{"name":"deployer"},"subject":`+fmt.Sprintf(iamSubj, store.UUIDv7())+`}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("resource binding: %d %s", w.Code, w.Body.String())
	}
	rb := iamJSON(t, w)
	if res, _ := rb["resource"].(string); res != "release/ns1/name1" {
		t.Errorf("resource = %v", rb["resource"])
	}
	if rb["workspaceId"] != f.ws.ID {
		t.Errorf("resource binding workspaceId = %v, want %s", rb["workspaceId"], f.ws.ID)
	}
	rid, _ := rb["id"].(string)

	// SA cannot hold admin (suspension before the DB CHECK belt).
	w = iamDo(f, t, http.MethodPost, wsBase+"/role_bindings",
		`{"scope":"workspace","role":{"name":"admin"},"subject":{"type":"service_account","id":"`+store.UUIDv7()+`"}}`, f.admin)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("sa admin = %d, want 422", w.Code)
	}

	// Resource kind must be a lowercase kebab label (INFO-1 pin).
	w = iamDo(f, t, http.MethodPost, wsBase+"/role_bindings",
		`{"scope":"resource","project":"alpha","resource":"Release/ns1/name1","role":{"name":"deployer"},"subject":`+fmt.Sprintf(iamSubj, store.UUIDv7())+`}`, f.admin)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad resource kind = %d, want 422", w.Code)
	}

	// Scope-strict deletes: project binding is invisible to the ws path.
	w = iamDo(f, t, http.MethodDelete, wsBase+"/role_bindings/"+pid, "", f.admin)
	if w.Code != http.StatusNotFound {
		t.Errorf("ws-path delete of project binding = %d, want 404", w.Code)
	}
	if w = iamDo(f, t, http.MethodDelete, projBase+"/role_bindings/"+rid, "", f.admin); w.Code != http.StatusNoContent {
		t.Errorf("project-path delete of resource binding: %d %s", w.Code, w.Body.String())
	}

	// Lists: workspace path shows ws-scope only (the fixture's own
	// admin/viewer bindings + the deployer created above).
	wsItems := iamItems(t, iamDo(f, t, http.MethodGet, wsBase+"/role_bindings", "", f.admin))
	for _, it := range wsItems {
		if it["scope"] != "workspace" {
			t.Errorf("ws list leaked scope %v", it["scope"])
		}
		if it["workspaceId"] != f.ws.ID {
			t.Errorf("ws list workspaceId = %v, want %s", it["workspaceId"], f.ws.ID)
		}
	}
	if len(wsItems) != 3 {
		t.Errorf("ws binding list len = %d, want 3", len(wsItems))
	}
	projItems := iamItems(t, iamDo(f, t, http.MethodGet, projBase+"/role_bindings", "", f.admin))
	if len(projItems) != 1 {
		t.Errorf("project binding list len = %d, want 1 (resource binding remains)", len(projItems))
	}
	for _, it := range projItems {
		if it["workspaceId"] != f.ws.ID {
			t.Errorf("project list workspaceId = %v, want %s", it["workspaceId"], f.ws.ID)
		}
	}
}

func TestIAMPlatformBindings(t *testing.T) {
	f := newIAMFixture(t, nil)
	w := iamDo(f, t, http.MethodPost, "/v1/platform/role_bindings",
		`{"scope":"platform","role":{"name":"auditor"},"subject":`+fmt.Sprintf(iamSubj, store.UUIDv7())+`}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("platform binding: %d %s", w.Code, w.Body.String())
	}
	created := iamJSON(t, w)
	if _, ok := created["workspaceId"]; ok {
		t.Errorf("platform binding emitted workspaceId = %v, want omitted", created["workspaceId"])
	}
	id, _ := created["id"].(string)

	items := iamItems(t, iamDo(f, t, http.MethodGet, "/v1/platform/role_bindings", "", f.pa))
	if len(items) < 1 {
		t.Error("platform list empty")
	}
	for _, it := range items {
		if _, ok := it["workspaceId"]; ok {
			t.Errorf("platform list emitted workspaceId = %v, want omitted", it["workspaceId"])
		}
	}
	// Workspace-scope admin is not a PA: denied on the platform surface.
	if w := iamDo(f, t, http.MethodGet, "/v1/platform/role_bindings", "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin platform list = %d, want 403", w.Code)
	}
	if w = iamDo(f, t, http.MethodDelete, "/v1/platform/role_bindings/"+id, "", f.pa); w.Code != http.StatusNoContent {
		t.Errorf("platform delete: %d %s", w.Code, w.Body.String())
	}
}

func TestIAMCustomRoles(t *testing.T) {
	f := newIAMFixture(t, nil)
	base := "/v1/workspaces/" + f.ws.Name + "/roles"
	body := `{"name":"sre","rules":[{"action":"release.write","effect":"allow"}]}`

	w := iamDo(f, t, http.MethodPost, base, body, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("create role: %d %s", w.Code, w.Body.String())
	}
	cr := iamJSON(t, w)
	if cr["version"].(float64) != 1 {
		t.Errorf("version = %v", cr["version"])
	}
	id, _ := cr["id"].(string)

	if w := iamDo(f, t, http.MethodPost, base, body, f.admin); w.Code != http.StatusConflict {
		t.Errorf("dup role = %d, want 409", w.Code)
	}
	if w = iamDo(f, t, http.MethodPost, base, `{"name":"bad","rules":[{"action":"nope","effect":"allow"}]}`, f.admin); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad action = %d, want 422", w.Code)
	}

	if w = iamDo(f, t, http.MethodGet, base+"/"+id, "", f.viewer); w.Code != http.StatusOK {
		t.Errorf("viewer get role: %d", w.Code)
	}
	w = iamDo(f, t, http.MethodPatch, base+"/"+id, `{"rules":[{"action":"artifact.read","effect":"deny"},{"action":"release.write","effect":"allow"}]}`, f.admin)
	if w.Code != http.StatusOK {
		t.Fatalf("patch role: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); m["version"].(float64) != 2 {
		t.Errorf("patched version = %v, want 2", m["version"])
	}

	// Referenced roles are undeletable (ErrRoleInUse → 409).
	w = iamDo(f, t, http.MethodPost, "/v1/workspaces/"+f.ws.Name+"/role_bindings",
		`{"scope":"workspace","role":{"customRoleId":"`+id+`"},"subject":`+fmt.Sprintf(iamSubj, store.UUIDv7())+`}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("custom binding: %d %s", w.Code, w.Body.String())
	}
	if w = iamDo(f, t, http.MethodDelete, base+"/"+id, "", f.admin); w.Code != http.StatusConflict {
		t.Errorf("in-use delete = %d, want 409", w.Code)
	}

	// Unreferenced role deletes cleanly.
	w = iamDo(f, t, http.MethodPost, base, `{"name":"temp","rules":[{"action":"events.read","effect":"allow"}]}`, f.admin)
	tid, _ := iamJSON(t, w)["id"].(string)
	if w = iamDo(f, t, http.MethodDelete, base+"/"+tid, "", f.admin); w.Code != http.StatusNoContent {
		t.Errorf("delete role: %d %s", w.Code, w.Body.String())
	}
}

func TestIAMUsersGroups(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	email, display := "u@x.io", "U"
	u, err := f.st.UpsertUser(ctx, "https://test", "subj-"+uniqueName("u"), &email, &display)
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}

	// Platform surface: PA allowed, workspace admin denied.
	w := iamDo(f, t, http.MethodGet, "/v1/users", "", f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("user list: %d %s", w.Code, w.Body.String())
	}
	found := false
	for _, it := range iamItems(t, w) {
		if it["id"] == u.ID {
			found = true
		}
	}
	if !found {
		t.Error("seeded user missing from list")
	}
	if w = iamDo(f, t, http.MethodGet, "/v1/users", "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin user list = %d, want 403", w.Code)
	}

	w = iamDo(f, t, http.MethodPatch, "/v1/users/"+u.ID, `{"status":"disabled"}`, f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("user patch: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); m["status"] != "disabled" {
		t.Errorf("patched status = %v", m["status"])
	}
	if w = iamDo(f, t, http.MethodPatch, "/v1/users/"+u.ID, `{"status":"dancing"}`, f.pa); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bogus status = %d, want 422", w.Code)
	}
	if w = iamDo(f, t, http.MethodPatch, "/v1/users/"+store.UUIDv7(), `{"status":"active"}`, f.pa); w.Code != http.StatusNotFound {
		t.Errorf("unknown user = %d, want 404", w.Code)
	}

	gname := uniqueName("grp")
	w = iamDo(f, t, http.MethodPost, "/v1/groups", `{"name":"`+gname+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("group create: %d %s", w.Code, w.Body.String())
	}
	g := iamJSON(t, w)
	if g["source"] != "local" {
		t.Errorf("source = %v", g["source"])
	}
	gid, _ := g["id"].(string)
	if w = iamDo(f, t, http.MethodPost, "/v1/groups", `{"name":"`+gname+`"}`, f.pa); w.Code != http.StatusConflict {
		t.Errorf("dup group = %d, want 409", w.Code)
	}
	if items := iamItems(t, iamDo(f, t, http.MethodGet, "/v1/groups", "", f.pa)); len(items) < 1 {
		t.Error("group list empty")
	}

	mem := "/v1/groups/" + gid + "/members"
	if w = iamDo(f, t, http.MethodPost, mem, `{"userId":"`+u.ID+`"}`, f.pa); w.Code != http.StatusNoContent {
		t.Errorf("member add: %d %s", w.Code, w.Body.String())
	}
	// Replay add is a no-op (still 204, no second audit row).
	if w = iamDo(f, t, http.MethodPost, mem, `{"userId":"`+u.ID+`"}`, f.pa); w.Code != http.StatusNoContent {
		t.Errorf("member add replay: %d", w.Code)
	}
	if w = iamDo(f, t, http.MethodDelete, mem+"?userId="+u.ID, "", f.pa); w.Code != http.StatusNoContent {
		t.Errorf("member remove: %d %s", w.Code, w.Body.String())
	}
	if w = iamDo(f, t, http.MethodDelete, mem+"?userId="+u.ID, "", f.pa); w.Code != http.StatusNotFound {
		t.Errorf("member remove replay = %d, want 404", w.Code)
	}
}

func TestIAMServiceAccounts(t *testing.T) {
	f := newIAMFixture(t, nil)
	base := "/v1/workspaces/" + f.ws.Name + "/service_accounts"

	w := iamDo(f, t, http.MethodPost, base, `{"name":"ci-bot","description":"CI"}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("sa create: %d %s", w.Code, w.Body.String())
	}
	sa := iamJSON(t, w)
	sid, _ := sa["id"].(string)

	if w = iamDo(f, t, http.MethodGet, base+"/"+sid, "", f.viewer); w.Code != http.StatusOK {
		t.Errorf("viewer get sa: %d %s", w.Code, w.Body.String())
	}
	if items := iamItems(t, iamDo(f, t, http.MethodGet, base, "", f.viewer)); len(items) != 1 {
		t.Errorf("sa list len = %d", len(items))
	}
	w = iamDo(f, t, http.MethodPatch, base+"/"+sid, `{"status":"disabled"}`, f.admin)
	if w.Code != http.StatusOK {
		t.Fatalf("sa patch: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); m["status"] != "disabled" {
		t.Errorf("patched = %v", m["status"])
	}
	if w = iamDo(f, t, http.MethodGet, base+"/"+store.UUIDv7(), "", f.admin); w.Code != http.StatusNotFound {
		t.Errorf("unknown sa = %d, want 404", w.Code)
	}

	// Token mint: secret returned once, prefix 12 chars, default 90 d expiry.
	w = iamDo(f, t, http.MethodPost, base+"/"+sid+"/tokens", `{"name":"t1"}`, f.admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("token mint: %d %s", w.Code, w.Body.String())
	}
	tok := iamJSON(t, w)
	secret, _ := tok["token"].(string)
	if !strings.HasPrefix(secret, "wfp_") {
		t.Errorf("token = %q, want wfp_ prefix", secret)
	}
	if pfx, _ := tok["tokenPrefix"].(string); pfx != secret[:12] {
		t.Errorf("tokenPrefix = %q, want %q", pfx, secret[:12])
	}
	exp, err := time.Parse(time.RFC3339, tok["expiresAt"].(string))
	if err != nil {
		t.Fatalf("expiresAt: %v", err)
	}
	if d := time.Until(exp); d < 89*24*time.Hour || d > 91*24*time.Hour {
		t.Errorf("default expiry = %v, want ~90d", d)
	}
	tid, _ := tok["id"].(string)

	// HIGH-1 pin: the mint writes exactly one token.create audit row.
	var n int
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.audit_log where action='token.create' and resource_id=$1`, tid).Scan(&n); err != nil {
		t.Fatalf("audit probe: %v", err)
	}
	if n != 1 {
		t.Errorf("token.create audit rows = %d, want 1", n)
	}

	// >365d rejected.
	w = iamDo(f, t, http.MethodPost, base+"/"+sid+"/tokens", `{"name":"t2","expiresAt":"2100-01-01T00:00:00Z"}`, f.admin)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("long expiry = %d, want 422", w.Code)
	}

	items := iamItems(t, iamDo(f, t, http.MethodGet, base+"/"+sid+"/tokens", "", f.admin))
	if len(items) != 1 {
		t.Fatalf("token list len = %d", len(items))
	}
	if _, ok := items[0]["token"]; ok {
		t.Error("token list leaks the secret")
	}

	// Revoke: 204, replay 204, unknown 404.
	if w = iamDo(f, t, http.MethodDelete, base+"/"+sid+"/tokens/"+tid, "", f.admin); w.Code != http.StatusNoContent {
		t.Errorf("token revoke: %d %s", w.Code, w.Body.String())
	}
	if w = iamDo(f, t, http.MethodDelete, base+"/"+sid+"/tokens/"+tid, "", f.admin); w.Code != http.StatusNoContent {
		t.Errorf("token revoke replay = %d, want 204", w.Code)
	}
	if w = iamDo(f, t, http.MethodDelete, base+"/"+sid+"/tokens/"+store.UUIDv7(), "", f.admin); w.Code != http.StatusNotFound {
		t.Errorf("unknown token = %d, want 404", w.Code)
	}
	// Revoke replay writes no second audit row.
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.audit_log where action='token.revoke' and resource_id=$1`, tid).Scan(&n); err != nil {
		t.Fatalf("revoke audit probe: %v", err)
	}
	if n != 1 {
		t.Errorf("token.revoke audit rows = %d, want 1", n)
	}

	// SA delete cascades tokens + bindings.
	if w = iamDo(f, t, http.MethodDelete, base+"/"+sid, "", f.admin); w.Code != http.StatusNoContent {
		t.Errorf("sa delete: %d %s", w.Code, w.Body.String())
	}
	if w = iamDo(f, t, http.MethodGet, base+"/"+sid, "", f.admin); w.Code != http.StatusNotFound {
		t.Errorf("deleted sa = %d, want 404", w.Code)
	}
	if w = iamDo(f, t, http.MethodPost, base+"/"+sid+"/tokens", `{"name":"t3"}`, f.admin); w.Code != http.StatusNotFound {
		t.Errorf("mint on deleted sa = %d, want 404", w.Code)
	}
}

func TestIAMTokenQuota(t *testing.T) {
	f := newIAMFixture(t, []byte(`{"maxApiTokens":1}`))
	base := "/v1/workspaces/" + f.ws.Name + "/service_accounts"
	w := iamDo(f, t, http.MethodPost, base, `{"name":"bot"}`, f.admin)
	sid, _ := iamJSON(t, w)["id"].(string)
	if w = iamDo(f, t, http.MethodPost, base+"/"+sid+"/tokens", `{"name":"a"}`, f.admin); w.Code != http.StatusCreated {
		t.Fatalf("first mint: %d %s", w.Code, w.Body.String())
	}
	w = iamDo(f, t, http.MethodPost, base+"/"+sid+"/tokens", `{"name":"b"}`, f.admin)
	if w.Code != http.StatusForbidden {
		t.Errorf("over-quota mint = %d, want 403: %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); !strings.Contains(m["type"].(string), "quota-exceeded") {
		t.Errorf("problem type = %v", m["type"])
	}
}

func TestIAMMalformedUUIDs(t *testing.T) {
	f := newIAMFixture(t, nil)
	ws := "/v1/workspaces/" + f.ws.Name
	// Workspace legs run as the ws admin; platform legs as the PA —
	// authz precedes resolution, so a non-PA would see 403 first.
	legs := []struct {
		method, path, actor string
	}{
		{http.MethodDelete, ws + "/role_bindings/nope", f.admin},
		{http.MethodGet, ws + "/roles/nope", f.admin},
		{http.MethodPatch, ws + "/roles/nope", f.admin},
		{http.MethodDelete, ws + "/roles/nope", f.admin},
		{http.MethodGet, ws + "/service_accounts/nope", f.admin},
		{http.MethodDelete, ws + "/service_accounts/nope", f.admin},
		{http.MethodDelete, ws + "/service_accounts/x/tokens/nope", f.admin},
		{http.MethodPatch, "/v1/users/nope", f.pa},
		{http.MethodPost, "/v1/groups/nope/members", f.pa},
		{http.MethodDelete, "/v1/groups/nope/members", f.pa},
	}
	for _, leg := range legs {
		body := ""
		if leg.method != http.MethodGet && leg.method != http.MethodDelete {
			body = `{"status":"active"}`
		}
		if w := iamDo(f, t, leg.method, leg.path, body, leg.actor); w.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", leg.method, leg.path, w.Code)
		}
	}
}

// Regression (studio-t0 T0): author is a §5.4 built-in and must be bindable
// via the API — builtinRoleNames omitted it, so every bind 422'd while the
// capability matrix and the DB CHECK carried it. Proves the bound SA's
// sandbox capabilities resolve end-to-end, and that custom roles still
// cannot carry sandbox.* rules.
func TestIAMAuthorRoleBindable(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()

	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("auth-ws"), "AUTH WS", "user", "", "req_auth", nil, nil, &audit)
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	admin := store.UUIDv7()
	bindWS(t, st, ws.ID, admin, "admin")
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatal(err)
	}

	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	s := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), gateway: NewGateway(cl), log: nil}
	mux := http.NewServeMux()
	s.routes(mux) // includes the sandbox routes
	handler := httpx.Middleware()(httpx.Recover(nil)(mux))

	do := func(method, path, body string, p Principal) *httptest.ResponseRecorder {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, path, rd)
		if p.Type != "" {
			r = r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	adminP := Principal{Type: rbac.SubjectUser, ID: admin}
	wsBase := "/v1/workspaces/" + ws.Name

	// The studio service principal is created through the standard surface.
	w := do(http.MethodPost, wsBase+"/service_accounts", `{"name":"studio-t0"}`, adminP)
	if w.Code != http.StatusCreated {
		t.Fatalf("create sa: %d %s", w.Code, w.Body.String())
	}
	saID, _ := iamJSON(t, w)["id"].(string)

	// THE regression: binding author must be 201, not 422.
	w = do(http.MethodPost, wsBase+"/role_bindings",
		`{"scope":"workspace","role":{"name":"author"},"subject":{"type":"service_account","id":"`+saID+`"}}`, adminP)
	if w.Code != http.StatusCreated {
		t.Fatalf("bind author: %d %s", w.Code, w.Body.String())
	}

	// The binding takes effect: the SA's sandbox.write resolves on provision…
	saP := Principal{Type: rbac.SubjectServiceAccount, ID: saID}
	name := uniqueName("sbx")
	w = do(http.MethodPost, "/v1/sandboxes",
		string(provisionBody(sandboxCRMap(ws.Name, name, sandboxTestDef), sandboxTestToken)), saP)
	if w.Code != http.StatusCreated {
		t.Fatalf("sa provision: %d %s", w.Code, w.Body.String())
	}
	// …and sandbox.read on the CR read.
	if w = do(http.MethodGet, "/v1/sandboxes/"+name, "", saP); w.Code != http.StatusOK {
		t.Fatalf("sa read: %d %s", w.Code, w.Body.String())
	}

	// Custom roles still cannot carry sandbox.* actions (§5.4 vocabulary
	// unchanged — the capability rides the built-in role only).
	if w = do(http.MethodPost, wsBase+"/roles",
		`{"name":"sbx","rules":[{"action":"sandbox.write","effect":"allow"}]}`, adminP); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("custom sandbox rule = %d, want 422", w.Code)
	}
}
