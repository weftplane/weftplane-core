package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
)

type fakeRevocations struct {
	ids map[string]struct{}
	err error
}

func (f *fakeRevocations) RevokedSessionIDs(context.Context, time.Duration) (map[string]struct{}, error) {
	return f.ids, f.err
}

func testServer(t *testing.T, revoke revokedSource) *Server {
	t.Helper()
	s, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	return &Server{
		signer:   s.signer,
		keys:     s.keys,
		deny:     NewSidDenylist(revoke, 10*time.Second),
		bindings: rbac.NewSnapshotCache(fakeStamp{}, 20*time.Second),
	}
}

type testSigners struct {
	signer *auth.Signer
	keys   []auth.VerifyKey
}

func NewSignerForTest() (*testSigners, error) {
	s, err := auth.NewSigner()
	if err != nil {
		return nil, err
	}
	return &testSigners{signer: s, keys: []auth.VerifyKey{{KID: s.KID, Pub: s.Pub()}}}, nil
}

type fakeStamp struct{}

func (fakeStamp) RBACVersion(context.Context) (int64, error) { return 1, nil }

func TestAuthenticateRejectsAndAccepts(t *testing.T) {
	ts := testServer(t, &fakeRevocations{})

	hit := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principalOf(r); !ok {
			t.Error("principal missing on authenticated path")
		}
		w.WriteHeader(http.StatusOK)
	})
	// Install a probe route by calling authenticate directly.
	authed := ts.authenticate(hit)

	req := func(token string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		authed.ServeHTTP(rec, r)
		return rec
	}

	now := time.Now()
	tok, err := ts.signer.Mint("0191-usr", "user", "sess-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if rec := req(tok); rec.Code != http.StatusOK {
		t.Errorf("valid JWT: %d %s", rec.Code, rec.Body.String())
	}

	// No bearer, refresh prefix, garbage token: 401 with problem+json.
	for _, tok := range []string{"", "wfp_srt_abcdef", "garbage.token.here"} {
		rec := req(tok)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("token %q: %d", tok, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("token %q: content-type %q", tok, ct)
		}
	}

	// A revoked sid inside the denylist window dies at authn.
	ts.deny.denied["sess-1"] = struct{}{}
	ts.deny.stamp = time.Now()
	if rec := req(tok); rec.Code != http.StatusUnauthorized {
		t.Errorf("revoked sid: %d", rec.Code)
	}
}

func TestAuthenticatePublicPostPaths(t *testing.T) {
	ts := testServer(t, &fakeRevocations{})
	// POST /v1/auth/sessions is its own authn (ID token in body): no
	// bearer required, principal stays unset.
	rec := httptest.NewRecorder()
	ts.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principalOf(r); ok {
			t.Error("public path resolved a principal")
		}
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/auth/sessions", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("public POST: %d", rec.Code)
	}
	// The same path with GET still requires a bearer.
	rec = httptest.NewRecorder()
	ts.authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})).ServeHTTP(
		rec, httptest.NewRequest(http.MethodGet, "/v1/auth/sessions", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("GET on session list: %d", rec.Code)
	}
}

func TestBootstrapTokenScoping(t *testing.T) {
	ts := testServer(t, &fakeRevocations{})
	// POST /v1/auth/bootstrap/session is a body-credential endpoint: the
	// middleware passes it through (the handler verifies+burns); a
	// wfp_boot_ bearer anywhere else is dead on arrival.
	rec := httptest.NewRecorder()
	ts.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principalOf(r); ok {
			t.Error("public path resolved a principal")
		}
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, bootstrapPath, nil))
	if rec.Code != http.StatusOK {
		t.Errorf("bootstrap burn path: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	ts.authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})).ServeHTTP(
		rec, func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
			r.Header.Set("Authorization", "Bearer wfp_boot_abc")
			return r
		}())
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("bootstrap token outside burn path: %d", rec.Code)
	}
}

func TestSidDenylistRefreshAndDegradation(t *testing.T) {
	fake := &fakeRevocations{ids: map[string]struct{}{"s1": {}}}
	d := NewSidDenylist(fake, 10*time.Second)
	ctx := context.Background()
	if !d.Denied(ctx, "s1") || d.Denied(ctx, "s2") {
		t.Fatal("initial snapshot wrong")
	}
	// Error on refresh keeps the last snapshot (bound degrades, never opens).
	fake.err = context.DeadlineExceeded
	fake.ids = nil
	if !d.Denied(ctx, "s1") {
		t.Error("snapshot dropped on refresh error")
	}
}

func TestProblemSlugBase(t *testing.T) {
	if httpx.ProblemBase != "https://weftplane.io/problems/" {
		t.Errorf("problem base %q", httpx.ProblemBase)
	}
}
