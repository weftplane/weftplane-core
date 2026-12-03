package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

func TestStripWorkspace(t *testing.T) {
	q := url.Values{"q": {"sre"}, "workspace": {"acme"}, "type": {"agent"}}
	got := stripWorkspace(q)
	if got.Get("workspace") != "" || got.Get("q") != "sre" || got.Get("type") != "agent" {
		t.Errorf("workspace not stripped / others lost: %v", got)
	}
	if q.Get("workspace") != "acme" {
		t.Error("input mutated")
	}
}

func TestBuildSpoke(t *testing.T) {
	g, err := buildSpoke(func(s string) (*spoke.Gate, error) { return spoke.NewGate(s) }, "", "gate")
	if err != nil || g != nil {
		t.Errorf("empty URL must disable the spoke, got %v, %v", g, err)
	}
}

func TestProxyArtifact429Passthrough(t *testing.T) {
	// A spoke 429 passes through with its rate-limit guidance and
	// problem content type intact (Core's X-Request-Id rides the middleware).
	st := f4Store(t)
	ctx := context.Background()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("proxy-ws"), "proxy WS", "user", "", "req_proxy", nil, nil, &audit)
	if err != nil {
		t.Fatal(err)
	}
	userID := store.UUIDv7()
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace','viewer','user',$3::uuid,$3::uuid)`,
		store.UUIDv7(), ws.ID, userID); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.Header().Set("RateLimit-Limit", "600")
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"type":"https://weftplane.io/problems/rate-limited"}`))
	}))
	defer srv.Close()
	reg, err := spoke.NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), registry: reg}
	r := httptest.NewRequest(http.MethodGet, "/v1/artifacts?workspace="+ws.Name, nil)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	w := httptest.NewRecorder()
	s.proxyArtifactRead(w, r, "/v1/search")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") != "7" || w.Header().Get("RateLimit-Limit") != "600" {
		t.Fatalf("rate-limit headers dropped: %v", w.Header())
	}
	if w.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("content type not passed through: %v", w.Header())
	}
}
