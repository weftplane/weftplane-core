package core

// GET /v1/whoami is authn-only (§5.2 "any principal" and the §5.4 matrix
// comment): the route must not evaluate workspace.read against the
// platform target, or binding-less and workspace/project-scoped users get
// 403. These tests drive Handler() so the real bearer-authn middleware,
// route pattern, and handler chain run end to end; users and sessions are
// provisioned so the §6.2 collection and §6.1 group snapshot both succeed.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/store"
)

func whoamiUser(t *testing.T, st *store.Store, subject string) (userID, sessionID string) {
	t.Helper()
	ctx := context.Background()
	u, err := st.UpsertUser(ctx, "https://idp.test", subject, nil, nil)
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	sess, err := st.CreateSession(ctx, u.ID, "cli", nil, nil, []byte("hash-"+subject), time.Hour)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return u.ID, sess.ID
}

func whoamiGet(t *testing.T, s *Server, h http.Handler, userID, sessionID string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
	if userID != "" {
		tok, err := s.signer.Mint(userID, "user", sessionID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestWhoamiAuthnOnly(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()
	s := testServer(t, &fakeRevocations{})
	s.st = st
	h := s.Handler()

	ws, err := st.CreateWorkspace(ctx, uniqueName("whoami-ws"), "Whoami WS",
		"user", "", "req_whoami", nil, nil, &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	scopedUser, scopedSess := whoamiUser(t, st, uniqueName("whoami-scoped"))
	bindWS(t, st, ws.ID, scopedUser, "viewer")
	bareUser, bareSess := whoamiUser(t, st, uniqueName("whoami-bare"))

	t.Run("workspace-scoped binding", func(t *testing.T) {
		w := whoamiGet(t, s, h, scopedUser, scopedSess)
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		var out struct {
			Principal struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"principal"`
			Bindings []struct {
				Scope       string  `json:"scope"`
				WorkspaceID *string `json:"workspaceId"`
				Workspace   *string `json:"workspace"`
				Role        struct {
					Name string `json:"name"`
				} `json:"role"`
			} `json:"bindings"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v: %s", err, w.Body.String())
		}
		if out.Principal.Type != "user" || out.Principal.ID != scopedUser {
			t.Errorf("principal = %+v, want user %s", out.Principal, scopedUser)
		}
		if len(out.Bindings) != 1 {
			t.Fatalf("bindings = %+v, want the workspace viewer binding", out.Bindings)
		}
		b := out.Bindings[0]
		if b.Scope != "workspace" || b.Workspace == nil || *b.Workspace != ws.Name || b.Role.Name != "viewer" {
			t.Errorf("binding = %+v, want workspace %s viewer", b, ws.Name)
		}
		if b.WorkspaceID == nil || *b.WorkspaceID != ws.ID {
			t.Errorf("binding workspaceId = %v, want %s", b.WorkspaceID, ws.ID)
		}
	})

	t.Run("project and resource bindings carry workspaceId", func(t *testing.T) {
		proj, err := st.CreateProject(ctx, ws.ID, ws.Name, uniqueName("wp"),
			&store.AuditEntry{ActorType: "user"})
		if err != nil {
			t.Fatalf("create project: %v", err)
		}
		mixedUser, mixedSess := whoamiUser(t, st, uniqueName("whoami-mixed"))
		if _, err := st.Pool.Exec(ctx,
			`insert into iam.role_bindings (id, workspace_id, project_id, scope, role_name, subject_type, subject_id, created_by)
			 values ($1::uuid,$2::uuid,$3::uuid,'project','viewer','user',$4::uuid,$4::uuid)`,
			store.UUIDv7(), ws.ID, proj.ID, mixedUser); err != nil {
			t.Fatalf("project binding: %v", err)
		}
		if _, err := st.Pool.Exec(ctx,
			`insert into iam.role_bindings (id, workspace_id, project_id, resource_type, resource_id, scope, role_name, subject_type, subject_id, created_by)
			 values ($1::uuid,$2::uuid,$3::uuid,'release','ns/name','resource','viewer','user',$4::uuid,$4::uuid)`,
			store.UUIDv7(), ws.ID, proj.ID, mixedUser); err != nil {
			t.Fatalf("resource binding: %v", err)
		}

		w := whoamiGet(t, s, h, mixedUser, mixedSess)
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		var out struct {
			Bindings []struct {
				Scope       string  `json:"scope"`
				WorkspaceID *string `json:"workspaceId"`
			} `json:"bindings"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v: %s", err, w.Body.String())
		}
		if len(out.Bindings) != 2 {
			t.Fatalf("bindings = %+v, want project and resource", out.Bindings)
		}
		for _, b := range out.Bindings {
			if b.Scope != "project" && b.Scope != "resource" {
				t.Errorf("unexpected binding scope %q", b.Scope)
			}
			if b.WorkspaceID == nil || *b.WorkspaceID != ws.ID {
				t.Errorf("%s binding workspaceId = %v, want %s", b.Scope, b.WorkspaceID, ws.ID)
			}
		}
	})

	t.Run("no bindings", func(t *testing.T) {
		w := whoamiGet(t, s, h, bareUser, bareSess)
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		var out struct {
			Principal struct {
				ID string `json:"id"`
			} `json:"principal"`
			Bindings []json.RawMessage `json:"bindings"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v: %s", err, w.Body.String())
		}
		if out.Principal.ID != bareUser {
			t.Errorf("principal id = %s, want %s", out.Principal.ID, bareUser)
		}
		if len(out.Bindings) != 0 {
			t.Errorf("bindings = %d, want 0", len(out.Bindings))
		}
	})

	t.Run("unauthenticated", func(t *testing.T) {
		w := whoamiGet(t, s, h, "", "")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401: %s", w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("content-type = %q", ct)
		}
	})
}
