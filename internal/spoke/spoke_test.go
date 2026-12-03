package spoke

import (
	"context"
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

func TestNewRegistryBadURL(t *testing.T) {
	if _, err := NewRegistry("not-a-url"); err == nil {
		t.Error("scheme-less base must be rejected")
	}
}

func readAll(r *http.Request) ([]byte, error) {
	return io.ReadAll(r.Body)
}
