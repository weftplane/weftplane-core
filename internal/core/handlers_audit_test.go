package core

// Audit read-surface handler tests (§4.2 wire shapes, envelope, §6.2
// action-based authz: audit.read on the workspace leg + platform leg,
// audit.verify on /v1/audit/verify). Served through the real mux so the
// route patterns and the authenticated wrapper are exercised; per-fixture
// action prefixes keep rows distinct in the shared f4 container.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

type auditFixture struct {
	s       *Server
	handler http.Handler // the mux under the production Recover + Middleware layering
	ws      store.Workspace
	pfx     string
	auditor string // a user bound to the workspace auditor role
	pleb    string // a user bound only to the deployer role (audit denied)
	admin   string // a platform-scope admin
}

func newAuditFixture(t *testing.T) *auditFixture {
	t.Helper()
	st := f4Store(t)
	ctx := context.Background()

	f := &auditFixture{auditor: store.UUIDv7(), pleb: store.UUIDv7(), admin: store.UUIDv7()}
	ws, err := st.CreateWorkspace(ctx, uniqueName("ha-ws"), "HA WS", "user", "", "req_ha", nil, nil, &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	f.ws = ws
	f.pfx = "test.ha." + ws.Name
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace','auditor','user',$3::uuid,$3::uuid)`,
		store.UUIDv7(), ws.ID, f.auditor); err != nil {
		t.Fatalf("auditor binding: %v", err)
	}
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace','deployer','user',$3::uuid,$3::uuid)`,
		store.UUIDv7(), ws.ID, f.pleb); err != nil {
		t.Fatalf("deployer binding: %v", err)
	}
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,null::uuid,'platform','admin','user',$2::uuid,$2::uuid)`,
		store.UUIDv7(), f.admin); err != nil {
		t.Fatalf("platform admin binding: %v", err)
	}
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatalf("bump rbac version: %v", err)
	}

	base := time.Date(2026, 11, 22, 8, 0, 0, 0, time.UTC)
	for i, action := range []string{f.pfx + ".one", f.pfx + ".two", f.pfx + ".one"} {
		if err := st.Append(ctx, &store.AuditEntry{
			Time: base.Add(time.Duration(i) * time.Minute), ActorType: "user",
			WorkspaceID: ws.ID, Action: action, RequestID: "req_ha_" + action,
			Payload: []byte("{}"),
		}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}

	f.s = &Server{
		st:       st,
		idem:     st,
		bindings: rbac.NewSnapshotCache(st, time.Second),
		log:      nil,
	}
	mux := http.NewServeMux()
	f.s.routes(mux)
	// Handler() would also mount bearer authn (context-injected principals
	// would never survive); wrap only the layers Cache-Control rides.
	f.handler = httpx.Middleware(defaultCachePrefixes()...)(httpx.Recover(nil)(mux))
	return f
}

func auditGet(f *auditFixture, t *testing.T, userID, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if userID != "" {
		r = r.WithContext(context.WithValue(r.Context(), principalKey{},
			Principal{Type: rbac.SubjectUser, ID: userID}))
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func decodeAuditList(t *testing.T, body []byte) (items []map[string]any, next any, total float64) {
	t.Helper()
	var out struct {
		Items         []map[string]any `json:"items"`
		NextCursor    any              `json:"nextCursor"`
		TotalEstimate float64          `json:"totalEstimate"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode list: %v: %s", err, body)
	}
	return out.Items, out.NextCursor, out.TotalEstimate
}

func TestWorkspaceAuditSelfServe(t *testing.T) {
	f := newAuditFixture(t)
	wsPath := "/v1/workspaces/" + f.ws.Name + "/audit"

	// Authn: no principal → 401 (via the registered wrapper).
	if w := auditGet(f, t, "", wsPath); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", w.Code)
	}

	// Authz: a non-auditor/admin workspace member → 403.
	if w := auditGet(f, t, f.pleb, wsPath); w.Code != http.StatusForbidden {
		t.Fatalf("pleb: %d: %s", w.Code, w.Body.String())
	}

	// Auditor: filtered page, envelope, no-store on the workspace leg.
	// A full page at the exact end hands no cursor (exact successor probe).
	w := auditGet(f, t, f.auditor, wsPath+"?action="+f.pfx+".one&limit=2")
	if w.Code != http.StatusOK {
		t.Fatalf("auditor: %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("cache-control = %q, want no-store", got)
	}
	items, next, total := decodeAuditList(t, w.Body.Bytes())
	if len(items) != 2 || total != 2 || next != nil {
		t.Fatalf("end page: %d items / total %v / next %v", len(items), total, next)
	}
	for _, it := range items {
		if it["action"] != f.pfx+".one" || it["workspace"] != f.ws.Name {
			t.Errorf("row: %v", it)
		}
		for _, req := range []string{"id", "time", "actorType", "requestId"} {
			if _, ok := it[req]; !ok {
				t.Errorf("required field %q missing: %v", req, it)
			}
		}
	}

	// Cursor paging: limit=1 hands a cursor while a successor exists.
	w = auditGet(f, t, f.auditor, wsPath+"?action="+f.pfx+".one&limit=1")
	items, next, total = decodeAuditList(t, w.Body.Bytes())
	if len(items) != 1 || total != 2 || next == nil {
		t.Fatalf("page1: %d items / total %v / next %v", len(items), total, next)
	}
	cursor, _ := next.(string)
	w = auditGet(f, t, f.auditor, wsPath+"?action="+f.pfx+".one&limit=1&cursor="+cursor)
	items2, next2, _ := decodeAuditList(t, w.Body.Bytes())
	if len(items2) != 1 || next2 != nil || items2[0]["id"] == items[0]["id"] {
		t.Errorf("page2: %d items / next %v (page1 first %v)", len(items2), next2, items[0]["id"])
	}

	// Malformed params → 400 validation-failed, not 500.
	for _, q := range []string{"limit=abc", "since=yesterday", "cursor=not-a-valid-cursor!!!"} {
		if w := auditGet(f, t, f.auditor, wsPath+"?"+q); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d: %s", q, w.Code, w.Body.String())
		}
	}

	// Empty page: items is [] (not null), no cursor, total 0.
	w = auditGet(f, t, f.auditor, wsPath+"?action="+f.pfx+".no-such-action")
	if w.Code != http.StatusOK {
		t.Fatalf("empty page: %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	items, next, total = decodeAuditList(t, w.Body.Bytes())
	if len(items) != 0 || next != nil || total != 0 {
		t.Errorf("empty page: %d items / next %v / total %v", len(items), next, total)
	}
	if !strings.Contains(body, `"items":[]`) {
		t.Errorf("empty items must marshal as [], not null: %s", body)
	}
}

// The platform audit legs get no-store from defaultCachePrefixes (not
// handler-side, so not visible through a raw mux) — pin the prefix list
// itself.
func TestDefaultCachePrefixesCoverAudit(t *testing.T) {
	var audit bool
	for _, p := range defaultCachePrefixes() {
		if strings.HasPrefix("/v1/audit", p) || strings.HasPrefix(p, "/v1/audit") {
			audit = true
		}
	}
	if !audit {
		t.Errorf("defaultCachePrefixes %v no longer covers /v1/audit", defaultCachePrefixes())
	}
}

func TestPlatformAuditLeg(t *testing.T) {
	f := newAuditFixture(t)

	// A workspace-scope principal cannot read the platform leg even for an
	// action they hold at workspace scope (target containment, §6.2 step 2).
	if w := auditGet(f, t, f.auditor, "/v1/audit"); w.Code != http.StatusForbidden {
		t.Fatalf("workspace auditor on platform leg: %d: %s", w.Code, w.Body.String())
	}

	// Platform admin: the same query unscoped — this fixture's rows are all
	// present with workspace names resolved (other fixtures' rows exist too;
	// the prefix filter isolates this one's).
	w := auditGet(f, t, f.admin, "/v1/audit?action="+f.pfx+".one&limit=1")
	if w.Code != http.StatusOK {
		t.Fatalf("admin: %d: %s", w.Code, w.Body.String())
	}
	items, next, total := decodeAuditList(t, w.Body.Bytes())
	if len(items) != 1 || total != 2 || next == nil {
		t.Fatalf("platform page: %d items / total %v / next %v", len(items), total, next)
	}
	if items[0]["workspace"] != f.ws.Name {
		t.Errorf("workspace not resolved: %v", items[0])
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("platform cache-control = %q, want no-store (defaultCachePrefixes)", got)
	}
}

func TestAuditVerifyLeg(t *testing.T) {
	f := newAuditFixture(t)

	if w := auditGet(f, t, f.pleb, "/v1/audit/verify"); w.Code != http.StatusForbidden {
		t.Fatalf("pleb verify: %d: %s", w.Code, w.Body.String())
	}

	w := auditGet(f, t, f.admin, "/v1/audit/verify")
	if w.Code != http.StatusOK {
		t.Fatalf("admin verify: %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Valid          bool    `json:"valid"`
		HeadID         *string `json:"headId"`
		HeadHash       string  `json:"headHash"`
		VerifiedRows   int     `json:"verifiedRows"`
		LastAnchoredAt *string `json:"lastAnchoredAt"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Valid || out.VerifiedRows == 0 || out.HeadID == nil || len(out.HeadHash) != 64 {
		t.Errorf("verify body: %+v", out)
	}
	if _, err := hex.DecodeString(out.HeadHash); err != nil {
		t.Errorf("headHash not hex: %v", err)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("verify cache-control = %q, want no-store (defaultCachePrefixes)", got)
	}
}
