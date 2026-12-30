package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/spoke"
)

type workspaceSyncCall struct {
	Method string
	Path   string
	Header http.Header
	Body   map[string]any
}

type workspaceSyncRecorder struct {
	mu     sync.Mutex
	calls  []workspaceSyncCall
	status int
}

func (r *workspaceSyncRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(req.Body).Decode(&body)
	r.mu.Lock()
	r.calls = append(r.calls, workspaceSyncCall{
		Method: req.Method, Path: req.URL.Path, Header: req.Header.Clone(), Body: body,
	})
	status := r.status
	r.mu.Unlock()
	w.WriteHeader(status)
	if status >= 200 && status < 300 {
		_, _ = w.Write([]byte(`{}`))
	}
}

func (r *workspaceSyncRecorder) snapshot() []workspaceSyncCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]workspaceSyncCall, len(r.calls))
	copy(out, r.calls)
	return out
}

func (r *workspaceSyncRecorder) reset() {
	r.mu.Lock()
	r.calls = nil
	r.mu.Unlock()
}

func newWorkspaceSyncRegistry(t *testing.T, status int) (*workspaceSyncRecorder, *spoke.Registry) {
	t.Helper()
	rec := &workspaceSyncRecorder{status: status}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	reg, err := spoke.NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return rec, reg
}

func TestWorkspaceCreateAndPatchMirrorToRegistry(t *testing.T) {
	f := newIAMFixture(t, nil)
	rec, reg := newWorkspaceSyncRegistry(t, http.StatusOK)
	f.s.registry = reg

	name := uniqueName("sync-ws")
	w := iamDo(f, t, http.MethodPost, "/v1/workspaces", `{"name":"`+name+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("create workspace: %d %s", w.Code, w.Body.String())
	}
	wsID, _ := iamJSON(t, w)["id"].(string)
	if wsID == "" {
		t.Fatalf("create response missing id: %s", w.Body.String())
	}

	calls := rec.snapshot()
	if len(calls) != 1 {
		t.Fatalf("registry calls after create = %d, want 1: %+v", len(calls), calls)
	}
	first := calls[0]
	if first.Method != http.MethodPut || first.Path != "/v1/admin/workspaces/"+wsID {
		t.Errorf("create sync = %s %s, want PUT /v1/admin/workspaces/%s", first.Method, first.Path, wsID)
	}
	for k, want := range map[string]string{
		spoke.HeaderActorType:   "service",
		spoke.HeaderActorID:     "sa/core",
		spoke.HeaderWorkspaceID: wsID,
		spoke.HeaderRole:        "admin",
		spoke.HeaderRequestID:   "workspace-sync-" + wsID,
		spoke.HeaderService:     "core",
	} {
		if got := first.Header.Get(k); got != want {
			t.Errorf("create sync %s = %q, want %q", k, got, want)
		}
	}
	if first.Body["name"] != name || first.Body["displayName"] != name {
		t.Errorf("create sync body = %v, want name/displayName %q", first.Body, name)
	}

	w = gapDoReq(t, f, http.MethodPatch, "/v1/workspaces/"+name, `{"displayName":"Renamed WS"}`, f.pa, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("patch workspace: %d %s", w.Code, w.Body.String())
	}
	calls = rec.snapshot()
	if len(calls) != 2 {
		t.Fatalf("registry calls after patch = %d, want 2", len(calls))
	}
	second := calls[1]
	if second.Method != http.MethodPut || second.Path != "/v1/admin/workspaces/"+wsID {
		t.Errorf("patch sync = %s %s, want PUT /v1/admin/workspaces/%s", second.Method, second.Path, wsID)
	}
	if second.Body["name"] != name || second.Body["displayName"] != "Renamed WS" {
		t.Errorf("patch sync body = %v", second.Body)
	}
	if second.Header.Get(spoke.HeaderRequestID) != "workspace-sync-"+wsID {
		t.Errorf("patch sync request id = %q", second.Header.Get(spoke.HeaderRequestID))
	}
}

func TestWorkspaceSyncToleratesRegistryFailure(t *testing.T) {
	f := newIAMFixture(t, nil)
	rec, reg := newWorkspaceSyncRegistry(t, http.StatusServiceUnavailable)
	f.s.registry = reg

	name := uniqueName("sync-down")
	w := iamDo(f, t, http.MethodPost, "/v1/workspaces",
		`{"name":"`+name+`","displayName":"Down WS"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("create with registry down: %d %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodPatch, "/v1/workspaces/"+name,
		`{"displayName":"Down WS 2"}`, f.pa, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("patch with registry down: %d %s", w.Code, w.Body.String())
	}
	if calls := rec.snapshot(); len(calls) != 2 {
		t.Fatalf("registry attempts = %d, want 2", len(calls))
	}

	done := make(chan struct{})
	go func() {
		f.s.SyncWorkspacesOnce(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("SyncWorkspacesOnce did not complete within 10s")
	}
	if calls := rec.snapshot(); len(calls) <= 2 {
		t.Fatalf("SyncWorkspacesOnce made no registry attempts: %d", len(calls))
	}

	f.s.registry = nil
	f.s.SyncWorkspacesOnce(context.Background())
}

func TestSyncWorkspacesPagingAndServiceContext(t *testing.T) {
	f := newIAMFixture(t, nil)
	rec, reg := newWorkspaceSyncRegistry(t, http.StatusOK)
	f.s.registry = reg

	ids := map[string]string{}
	for i := 0; i < 3; i++ {
		name := uniqueName("sync-page")
		w := iamDo(f, t, http.MethodPost, "/v1/workspaces", `{"name":"`+name+`"}`, f.pa)
		if w.Code != http.StatusCreated {
			t.Fatalf("create workspace %d: %d %s", i, w.Code, w.Body.String())
		}
		id, _ := iamJSON(t, w)["id"].(string)
		if id == "" {
			t.Fatalf("create workspace %d missing id", i)
		}
		ids[id] = name
	}
	rec.reset()

	f.s.syncWorkspaces(context.Background(), 2)

	seen := map[string]bool{}
	for _, c := range rec.snapshot() {
		if c.Method != http.MethodPut {
			t.Errorf("sync method = %s, want PUT", c.Method)
		}
		const prefix = "/v1/admin/workspaces/"
		if !strings.HasPrefix(c.Path, prefix) {
			t.Errorf("sync path = %q", c.Path)
			continue
		}
		id := strings.TrimPrefix(c.Path, prefix)
		name, ok := ids[id]
		if !ok {
			continue
		}
		seen[id] = true
		if c.Body["name"] != name || c.Body["displayName"] != name {
			t.Errorf("workspace %s sync body = %v, want name/displayName %q", id, c.Body, name)
		}
		for k, want := range map[string]string{
			spoke.HeaderActorType:   "service",
			spoke.HeaderActorID:     "sa/core",
			spoke.HeaderWorkspaceID: id,
			spoke.HeaderRole:        "admin",
			spoke.HeaderRequestID:   "workspace-sync-" + id,
			spoke.HeaderService:     "core",
		} {
			if got := c.Header.Get(k); got != want {
				t.Errorf("workspace %s sync %s = %q, want %q", id, k, got, want)
			}
		}
	}
	for id, name := range ids {
		if !seen[id] {
			t.Errorf("workspace %s (%s) was not synced across pages", name, id)
		}
	}
}

func TestRunWorkspaceSyncStopsOnCancel(t *testing.T) {
	f := newIAMFixture(t, nil)
	f.s.registry = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		f.s.runWorkspaceSync(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runWorkspaceSync did not stop on canceled context")
	}
}

func TestWorkspaceDeleteReturnsNoContent(t *testing.T) {
	f := newIAMFixture(t, nil)
	name := uniqueName("del-ws")
	w := iamDo(f, t, http.MethodPost, "/v1/workspaces", `{"name":"`+name+`"}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("create workspace: %d %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodDelete, "/v1/workspaces/"+name, "", f.pa, nil)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete workspace: %d %s, want 204", w.Code, w.Body.String())
	}
	if w.Body.Len() != 0 {
		t.Errorf("delete workspace body = %q, want empty", w.Body.String())
	}
}
