package spoke

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

var testCtx = Context{
	ActorType: "user", ActorID: "0192-user", WorkspaceID: "0192-ws",
	Role: "deployer", RequestID: "req-1",
}

func assertHeaders(t *testing.T, r *http.Request) {
	t.Helper()
	for k, want := range map[string]string{
		HeaderActorType:   "user",
		HeaderActorID:     "0192-user",
		HeaderWorkspaceID: "0192-ws",
		HeaderRole:        "deployer",
		HeaderRequestID:   "req-1",
		HeaderService:     "core",
	} {
		if r.Header.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, r.Header.Get(k), want)
		}
	}
}

func TestRegistryResolve(t *testing.T) {
	var gotPath, gotDigest string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertHeaders(t, r)
		gotPath = r.URL.Path
		gotDigest = r.URL.Query().Get("digest")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"artifactId":"a1","versionId":"v1","version":"1.2.3",` +
			`"digest":"sha256:abc","repo":"ghcr.io/acme/agents/sre","manifestMediaType":` +
			`"application/vnd.oci.image.manifest.v1+json","policyState":"clear"}`))
	}))
	defer srv.Close()

	reg, err := NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res, err := reg.Resolve(context.Background(), testCtx, "agent", "sre", "", "sha256:abc", "")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/resolve" || gotDigest != "sha256:abc" {
		t.Errorf("resolve went to %s digest=%q", gotPath, gotDigest)
	}
	if res.Digest != "sha256:abc" || res.Repo != "ghcr.io/acme/agents/sre" || res.PolicyState != "clear" {
		t.Errorf("bad decode: %+v", res)
	}
}

func TestRegistryVerification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertHeaders(t, r)
		if r.URL.Path != "/v1/artifacts/a1/versions/1.2.3/verification" {
			t.Errorf("verification path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"cosign":{"status":"verified"},"sbom":{}}`))
	}))
	defer srv.Close()

	reg, err := NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	v, err := reg.Verification(context.Background(), testCtx, "a1", "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if v.Cosign.Status != "verified" {
		t.Errorf("cosign status %q", v.Cosign.Status)
	}
}

func TestRegistryGetPassthrough(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertHeaders(t, r)
		w.Header().Set("X-Request-Id", "spoke-1")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte(`{"type":"about:blank"}`))
	}))
	defer srv.Close()

	reg, err := NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	status, hdr, body, err := reg.Get(context.Background(), testCtx, "/v1/artifacts", url.Values{"q": {"sre"}})
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusTeapot || string(body) != `{"type":"about:blank"}` {
		t.Errorf("passthrough got %d %s", status, body)
	}
	if hdr.Get("X-Request-Id") != "spoke-1" {
		t.Errorf("response headers not returned: %v", hdr)
	}
}

func TestGateEval(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertHeaders(t, r)
		body, _ = readAll(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision":"deny","decisionId":"0192-d","ruleIds":["gate.signing.require-cosign"],` +
			`"policySetHash":"sha256:p","message":"unsigned"}`))
	}))
	defer srv.Close()

	g, err := NewGate(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res, err := g.Eval(context.Background(), testCtx, EvalRequest{
		EvalPoint: EvalDeployPrecheck, Kind: "AgentRelease", Name: "sre",
		Digest: "sha256:abc", Operation: OperationCreate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "deny" || res.DecisionID != "0192-d" ||
		len(res.RuleIDs) != 1 || res.RuleIDs[0] != "gate.signing.require-cosign" {
		t.Errorf("bad eval decode: %+v", res)
	}
	if string(body) == "" || !strings.Contains(string(body), `"evalPoint":"deploy-precheck"`) {
		t.Errorf("eval body missing evalPoint: %s", body)
	}
}

func TestGateUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	g, err := NewGate(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Eval(context.Background(), testCtx, EvalRequest{EvalPoint: EvalDeployPrecheck}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("5xx must read ErrUnavailable, got %v", err)
	}
}

func TestRegistryUpsertWorkspace(t *testing.T) {
	var methods, paths []string
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("method = %s, want PUT", r.Method)
		}
		if r.Header.Get(HeaderActorType) != "service" || r.Header.Get(HeaderActorID) != "sa/core" ||
			r.Header.Get(HeaderWorkspaceID) != "ws-1" || r.Header.Get(HeaderRole) != "admin" ||
			r.Header.Get(HeaderRequestID) != "workspace-sync-ws-1" ||
			r.Header.Get(HeaderService) != "core" ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("headers = %v", r.Header)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.Path)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"workspaceId":"ws-1"}`))
	}))
	defer srv.Close()

	reg, err := NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cx := Context{
		ActorType: "service", ActorID: "sa/core", WorkspaceID: "ws-1", Role: "admin",
		RequestID: "workspace-sync-ws-1",
	}
	if err := reg.UpsertWorkspace(context.Background(), cx, "ws-1", "team-a", "Team A"); err != nil {
		t.Fatal(err)
	}
	if err := reg.UpsertWorkspace(context.Background(), cx, "ws-1", "team-b", ""); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || paths[0] != "/v1/admin/workspaces/ws-1" || paths[1] != "/v1/admin/workspaces/ws-1" {
		t.Fatalf("paths = %v", paths)
	}
	if len(methods) != 2 || methods[0] != http.MethodPut || methods[1] != http.MethodPut {
		t.Errorf("methods = %v", methods)
	}
	if bodies[0]["name"] != "team-a" || bodies[0]["displayName"] != "Team A" {
		t.Errorf("body[0] = %v", bodies[0])
	}
	if bodies[1]["name"] != "team-b" || bodies[1]["displayName"] != "team-b" {
		t.Errorf("displayName fallback body[1] = %v", bodies[1])
	}
}

func TestRegistryUpsertWorkspaceErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/boom"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"type":"forbidden"}`))
		}
	}))
	defer srv.Close()

	reg, err := NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.UpsertWorkspace(context.Background(), testCtx, "boom", "n", "d"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("500 = %v, want ErrUnavailable", err)
	}
	err = reg.UpsertWorkspace(context.Background(), testCtx, "denied", "n", "d")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") || !strings.Contains(err.Error(), "forbidden") {
		t.Errorf("403 = %v", err)
	}

	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := dead.URL
	dead.Close()
	deadReg, err := NewRegistry(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := deadReg.UpsertWorkspace(context.Background(), testCtx, "ws-1", "n", "d"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("transport failure = %v, want ErrUnavailable", err)
	}
}

func TestNewRegistryBadURL(t *testing.T) {
	if _, err := NewRegistry("not-a-url"); err == nil {
		t.Error("scheme-less base must be rejected")
	}
}

func readAll(r *http.Request) ([]byte, error) {
	return io.ReadAll(r.Body)
}
