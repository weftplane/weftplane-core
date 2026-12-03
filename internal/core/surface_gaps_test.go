package core

// Post-review surface-gap batch (lead-approved): the CLI's live-smoke
// flags — the session list, artifact proxy legs, refresh status.
// Each test pins the spec'd wire shape; the traversal guard pins the
// path-parameter validation the proxy legs lean on.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	goyaml "go.yaml.in/yaml/v3"
	"sigs.k8s.io/yaml"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

func TestSessionListOwnOnly(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()

	u1, err := st.UpsertUser(ctx, "https://idp.test", "sess-list-1", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sess1, err := st.CreateSession(ctx, u1.ID, "cli", nil, nil, []byte("hash-1"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := st.CreateSession(ctx, u1.ID, "console", nil, nil, []byte("hash-2"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	u2, err := st.UpsertUser(ctx, "https://idp.test", "sess-list-2", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateSession(ctx, u2.ID, "cli", nil, nil, []byte("hash-3"), time.Hour); err != nil {
		t.Fatal(err)
	}

	s := &Server{st: st}
	r := httptest.NewRequest(http.MethodGet, "/v1/auth/sessions", nil)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: u1.ID}))
	w := httptest.NewRecorder()
	s.handleSessionList(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Items []struct {
			ID              string `json:"id"`
			Client          string `json:"client"`
			CreatedAt       string `json:"createdAt"`
			LastRefreshedAt string `json:"lastRefreshedAt"`
		} `json:"items"`
		NextCursor    *string `json:"nextCursor"`
		TotalEstimate int     `json:"totalEstimate"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 2 || out.TotalEstimate != 2 || out.NextCursor != nil {
		t.Fatalf("items=%d total=%d cursor=%v: %s", len(out.Items), out.TotalEstimate, out.NextCursor, w.Body.String())
	}
	ids := map[string]bool{out.Items[0].ID: true, out.Items[1].ID: true}
	if !ids[sess1.ID] || !ids[sess2.ID] {
		t.Fatalf("wrong sessions listed: %v", ids)
	}
	for _, it := range out.Items {
		if it.Client != "cli" && it.Client != "console" {
			t.Errorf("client outside spec enum: %q", it.Client)
		}
		if it.CreatedAt == "" || it.LastRefreshedAt == "" {
			t.Errorf("missing timestamps: %+v", it)
		}
	}

	// A service account holds no sessions (user-scoped) — empty, not 403.
	r = httptest.NewRequest(http.MethodGet, "/v1/auth/sessions", nil)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectServiceAccount, ID: store.UUIDv7()}))
	w = httptest.NewRecorder()
	s.handleSessionList(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("SA list: status %d body %s", w.Code, w.Body.String())
	}
}

func TestSessionRefreshReturns200(t *testing.T) {
	st := f4Store(t)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertUser(context.Background(), "https://idp.test", "sess-refresh", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	refresh, hash, err := auth.NewPrefixedToken(RefreshPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateSession(context.Background(), u.ID, "cli", nil, nil, hash, time.Hour); err != nil {
		t.Fatal(err)
	}

	s := &Server{st: st, signer: ts.signer}
	r := httptest.NewRequest(http.MethodPost, "/v1/auth/sessions/refresh",
		strings.NewReader(`{"refreshToken":"`+refresh+`","client":"cli"}`))
	w := httptest.NewRecorder()
	s.handleSessionRefresh(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200: %s", w.Code, w.Body.String())
	}
	var out struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.AccessToken == "" || out.RefreshToken == "" {
		t.Fatalf("refresh body: %s err %v", w.Body.String(), err)
	}
}

func TestProxyArtifactDetailLegs(t *testing.T) {
	// The detail/versions/verification legs forward the same path to
	// the Registry C2 with the workspace selector stripped.
	st := f4Store(t)
	ctx := context.Background()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("legs-ws"), "legs WS", "user", "", "req_legs", nil, nil, &audit)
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

	var mu sync.Mutex
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"detail"}`))
	}))
	defer srv.Close()
	reg, err := spoke.NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), registry: reg}

	id := store.UUIDv7()
	r := httptest.NewRequest(http.MethodGet, "/v1/artifacts/"+id+"?workspace="+ws.Name, nil)
	r.SetPathValue("artifactId", id)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	w := httptest.NewRecorder()
	s.handleArtifactDetail(w, r)

	if w.Code != http.StatusOK || w.Body.String() != `{"id":"detail"}` {
		t.Fatalf("detail leg: status %d body %s", w.Code, w.Body.String())
	}
	mu.Lock()
	pathSeen, querySeen := gotPath, gotQuery
	mu.Unlock()
	if pathSeen != "/v1/artifacts/"+id {
		t.Errorf("registry path = %q, want /v1/artifacts/%s", pathSeen, id)
	}
	if querySeen != "" {
		t.Errorf("workspace selector not stripped: %q", querySeen)
	}

	// Version leg forwards the full nested path.
	r = httptest.NewRequest(http.MethodGet, "/v1/artifacts/"+id+"/versions/1.2.3?workspace="+ws.Name, nil)
	r.SetPathValue("artifactId", id)
	r.SetPathValue("version", "1.2.3")
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	w = httptest.NewRecorder()
	s.handleArtifactVersion(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("version leg: status %d body %s", w.Code, w.Body.String())
	}
	mu.Lock()
	pathSeen = gotPath
	mu.Unlock()
	if pathSeen != "/v1/artifacts/"+id+"/versions/1.2.3" {
		t.Errorf("registry path = %q", pathSeen)
	}
}

func TestProxyArtifactTraversalGuard(t *testing.T) {
	// The spoke client sets u.Path raw; path parameters are validated
	// before splicing so encoded separators cannot re-route the registry
	// request.
	st := f4Store(t)
	s := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), registry: nil}
	userID := store.UUIDv7()

	cases := []struct {
		name    string
		id      string
		version string
		handler func(w http.ResponseWriter, r *http.Request)
	}{
		{"bad-id-detail", "../admin", "", s.handleArtifactDetail},
		{"bad-id-versions", "../../iam", "", s.handleArtifactVersions},
		{"bad-version", store.UUIDv7(), "..%2Fx", s.handleArtifactVersion},
		{"dot-id", "..", "", s.handleArtifactVersionVerification},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/v1/artifacts/x", nil)
			r.SetPathValue("artifactId", tc.id)
			if tc.version != "" {
				r.SetPathValue("version", tc.version)
			}
			r = r.WithContext(context.WithValue(r.Context(), principalKey{},
				Principal{Type: rbac.SubjectUser, ID: userID}))
			w := httptest.NewRecorder()
			tc.handler(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProxyPullCredentials(t *testing.T) {
	// M-2: the C2 #12 leg forwards the selector body unmodified (the
	// Registry owns strict-schema validation) and relays the response
	// verbatim — its repo is host-ful (S2 H-1) and must reach the CLI
	// exactly as served.
	st := f4Store(t)
	ctx := context.Background()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("pull-ws"), "pull WS", "user", "", "req_pull", nil, nil, &audit)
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

	const reqBody = `{"type":"agent","name":"demo","version":"1.2.3"}`
	const respBody = `{"repo":"backend.example.com/weftplane/agent/demo","digest":"sha256:abc","mode":"platform-managed","expiresAt":"2026-11-20T00:15:00Z"}`
	var mu sync.Mutex
	var method, path, gotCT, gotBody, gotWS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		method, path, gotBody = r.Method, r.URL.Path, string(b)
		gotCT = r.Header.Get("Content-Type")
		gotWS = r.Header.Get(spoke.HeaderWorkspaceID)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()
	reg, err := spoke.NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), registry: reg}

	r := httptest.NewRequest(http.MethodPost, "/v1/pull-credentials?workspace="+ws.Name, strings.NewReader(reqBody))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	w := httptest.NewRecorder()
	s.handlePullCredentials(w, r)

	if w.Code != http.StatusCreated || w.Body.String() != respBody {
		t.Fatalf("pull leg: status %d body %s", w.Code, w.Body.String())
	}
	mu.Lock()
	if method != http.MethodPost || path != "/v1/pull-credentials" {
		t.Errorf("registry call = %s %s", method, path)
	}
	if gotBody != reqBody {
		t.Errorf("body re-shaped: %q", gotBody)
	}
	if gotCT != "application/json" {
		t.Errorf("content type = %q", gotCT)
	}
	if gotWS != ws.ID {
		t.Errorf("forwarded workspace = %q", gotWS)
	}
	mu.Unlock()

	// Unauthenticated: the wrapper rejects before the proxy runs.
	w = httptest.NewRecorder()
	s.authenticated(s.handlePullCredentials)(w, httptest.NewRequest(http.MethodPost, "/v1/pull-credentials", strings.NewReader(reqBody)))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: status %d", w.Code)
	}

	// Nil registry degrades to the explicit 503.
	sNil := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second)}
	w = httptest.NewRecorder()
	rNil := httptest.NewRequest(http.MethodPost, "/v1/pull-credentials?workspace="+ws.Name, strings.NewReader(reqBody))
	rNil = rNil.WithContext(context.WithValue(rNil.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	sNil.handlePullCredentials(w, rNil)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("nil registry: status %d", w.Code)
	}

	// Bodies over the proxy bound never reach the Registry.
	w = httptest.NewRecorder()
	rBig := httptest.NewRequest(http.MethodPost, "/v1/pull-credentials?workspace="+ws.Name,
		strings.NewReader(`{"pad":"`+strings.Repeat("x", maxBodyJSON)+`"}`))
	rBig = rBig.WithContext(context.WithValue(rBig.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	s.handlePullCredentials(w, rBig)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize: status %d", w.Code)
	}
}

func TestSpokeDegradedHeaderRelay(t *testing.T) {
	// The Registry's degraded banner rides every status — the SPA
	// reads it on 2xx — so the relay must not be problems-only.
	st := f4Store(t)
	ctx := context.Background()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("degraded-ws"), "degraded WS", "user", "", "req_deg", nil, nil, &audit)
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

	serve := func(status int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(spoke.HeaderDegraded, "catalog-only")
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
	}

	srv := serve(http.StatusOK)
	defer srv.Close()
	reg, err := spoke.NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), registry: reg}
	r := httptest.NewRequest(http.MethodGet, "/v1/artifacts?workspace="+ws.Name, nil)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	w := httptest.NewRecorder()
	s.handleArtifactSearch(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if got := w.Header().Get(spoke.HeaderDegraded); got != "catalog-only" {
		t.Errorf("degraded banner lost on 2xx: %q", got)
	}
	if w.Header().Get("Retry-After") != "" {
		t.Errorf("Retry-After leaked onto a 2xx: %q", w.Header().Get("Retry-After"))
	}

	srv429 := serve(http.StatusTooManyRequests)
	defer srv429.Close()
	reg429, err := spoke.NewRegistry(srv429.URL)
	if err != nil {
		t.Fatal(err)
	}
	s429 := &Server{st: st, idem: st, bindings: rbac.NewSnapshotCache(st, time.Second), registry: reg429}
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/v1/artifacts?workspace="+ws.Name, nil)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: userID}))
	s429.handleArtifactSearch(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("429 leg: status %d", w.Code)
	}
	if w.Header().Get(spoke.HeaderDegraded) != "catalog-only" || w.Header().Get("Retry-After") != "7" {
		t.Errorf("429 relay: degraded %q retry-after %q",
			w.Header().Get(spoke.HeaderDegraded), w.Header().Get("Retry-After"))
	}
}

func TestArtifactSearchServesRegistryShape(t *testing.T) {
	// The Registry serves {results, facets, nextCursor} and Core
	// relays verbatim — the spec documents the served keys, not the §5.1
	// convention (the console's TS client generates from this).
	st := f4Store(t)
	ctx := context.Background()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("search-ws"), "search WS", "user", "", "req_search", nil, nil, &audit)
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

	const servedBody = `{"results":[{"id":"0190cccc-1111-7111-8111-000000000001","type":"agent","name":"demo","workspaceId":"0190cccc-2222-7222-8222-00000000000a","description":"","deprecated":false,"latest":{"id":"0190cccc-3333-7333-8333-00000000000b","version":"1.2.3","digest":"sha256:abc","manifestMediaType":"application/vnd.oci.image.manifest.v1+json","configDigest":"sha256:def","sizeBytes":10,"layerCount":1,"publishedBy":"u","publishedAt":"2026-11-20T00:00:00Z","policyState":"clear"},"curation":"uncurated","cosignStatus":"none","score":1}],"facets":{"types":{"agent":1},"curations":{},"labels":{},"sigVerified":0},"nextCursor":""}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(servedBody))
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
	s.handleArtifactSearch(w, r)
	if w.Code != http.StatusOK || w.Body.String() != servedBody {
		t.Fatalf("search relay re-shaped: status %d body %s", w.Code, w.Body.String())
	}

	// Spec-side pin: the /v1/artifacts 200 schema must expose the served
	// keys.
	doc, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Skipf("openapi.yaml unreadable: %v", err)
	}
	var spec struct {
		Paths      map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := yaml.Unmarshal(doc, &spec); err != nil {
		t.Fatalf("openapi.yaml parse: %v", err)
	}
	op, ok := spec.Paths["/v1/artifacts"]["get"].(map[string]any)
	if !ok {
		t.Fatal("spec has no GET /v1/artifacts")
	}
	responses, _ := op["responses"].(map[string]any)
	ok200, _ := responses["200"].(map[string]any)
	content, _ := ok200["content"].(map[string]any)
	jsonContent, _ := content["application/json"].(map[string]any)
	schemaRef, _ := jsonContent["schema"].(map[string]any)
	if ref, _ := schemaRef["$ref"].(string); ref != "#/components/schemas/ArtifactSearch" {
		t.Fatalf("spec 200 schema = %v", schemaRef["$ref"])
	}
	props, _ := spec.Components.Schemas["ArtifactSearch"]["properties"].(map[string]any)
	for _, key := range []string{"results", "facets", "nextCursor"} {
		if _, ok := props[key]; !ok {
			t.Errorf("ArtifactSearch missing %q", key)
		}
	}
	if _, ok := props["items"]; ok {
		t.Error("ArtifactSearch still carries the §5.1 items shape")
	}
}

func TestOpenAPISpecStrictParse(t *testing.T) {
	// Codegen (js-yaml, yaml.v3) rejects duplicate mapping keys outright;
	// sigs.k8s.io/yaml silently last-wins, so pin document integrity with
	// a strict decoder.
	doc, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Skipf("openapi.yaml unreadable: %v", err)
	}
	var parsed any
	if err := goyaml.NewDecoder(bytes.NewReader(doc)).Decode(&parsed); err != nil {
		t.Fatalf("openapi.yaml strict parse: %v", err)
	}
}

func TestRequireClientIdentity(t *testing.T) {
	var called bool
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	h := RequireClientIdentity("gate", next)

	request := func(cs *tls.ConnectionState) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/weftplane.core.v1.InternalService/ResolveIdentity", nil)
		r.TLS = cs
		return r
	}

	// Plaintext: rejected — the pin demands a verified peer.
	w := httptest.NewRecorder()
	called = false
	h.ServeHTTP(w, request(nil))
	if w.Code != http.StatusUnauthorized || called {
		t.Fatalf("plaintext: status %d called %v", w.Code, called)
	}

	// Wrong subject on a verified peer: rejected.
	other := &x509.Certificate{Subject: pkix.Name{CommonName: "other"}}
	w = httptest.NewRecorder()
	called = false
	h.ServeHTTP(w, request(&tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{other},
		VerifiedChains:   [][]*x509.Certificate{{other}},
	}))
	if w.Code != http.StatusUnauthorized || called {
		t.Fatalf("wrong subject: status %d called %v", w.Code, called)
	}

	// Right subject but no verified chain (a non-verifying listener):
	// rejected.
	gate := &x509.Certificate{Subject: pkix.Name{CommonName: "gate"}}
	w = httptest.NewRecorder()
	called = false
	h.ServeHTTP(w, request(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{gate}}))
	if w.Code != http.StatusUnauthorized || called {
		t.Fatalf("unverified peer: status %d called %v", w.Code, called)
	}

	// Right subject with a verified chain: passes.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request(&tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{gate},
		VerifiedChains:   [][]*x509.Certificate{{gate}},
	}))
	if w.Code != http.StatusOK || !called {
		t.Fatalf("pinned peer: status %d called %v", w.Code, called)
	}
}
