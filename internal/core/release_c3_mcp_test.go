package core

// C-3 mcp deploy semantic (ratified: caller-supplied source). The deploy
// request carries the MCPArtifactSpec; the registry resolve pins the
// descriptor digest+repo as provenance annotations; the webhook-checked
// digest annotation is the IMAGE digest for image sources. Re-deploy is a
// spec update of the same CR. Real store fixtures per release_f4_test.go;
// spokes and the cluster are fakes. Skipped when docker is unreachable.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
)

var testImageDigest = "sha256:" + strings.Repeat("a", 64)

func mcpRemoteSpec() map[string]any {
	return map[string]any{
		"source":       map[string]any{"remote": map[string]any{"url": "https://mcp.example.com"}},
		"transport":    "streamable-http",
		"capabilities": []string{"tools"},
	}
}

func mcpImageSpec() map[string]any {
	return map[string]any{
		"source": map[string]any{"image": map[string]any{
			"repository": "ghcr.io/acme/mcp-server", "digest": testImageDigest, "port": 9090,
		}},
		"transport": "streamable-http",
	}
}

func c3Request(t *testing.T, f *f4Fixture, name string, body map[string]any) *http.Request {
	t.Helper()
	body["project"] = f.proj.Name
	body["name"] = name
	r := httptest.NewRequest(http.MethodPost, "/v1/workspaces/"+f.ws.Name+"/releases",
		strings.NewReader(string(mustJSON(body))))
	r.SetPathValue("workspace", f.ws.Name)
	return r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: f.userID}))
}

// Remote source: the descriptor bundle digest (what resolve answered) is
// the webhook-checked pin; the descriptor digest+repo ride the provenance
// annotations; the caller-supplied spec rides the CR verbatim.
func TestMCPDeployRemoteCreate(t *testing.T) {
	f := newF4Server(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-remote", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-remote"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	descriptor := "sha256:" + strings.Repeat("0", 63) + "7"
	m, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-remote")
	if err != nil {
		t.Fatalf("CR not written: %v", err)
	}
	if m.Annotations[kube.AnnDigest] != descriptor {
		t.Errorf("AnnDigest = %q, want descriptor digest", m.Annotations[kube.AnnDigest])
	}
	if m.Annotations[AnnMCPDescriptorDigest] != descriptor ||
		m.Annotations[AnnMCPDescriptorRepository] != "ghcr.io/acme/agents/sre" {
		t.Errorf("provenance annotations wrong: %v", m.Annotations)
	}
	if m.Spec.Source.Remote == nil || m.Spec.Source.Remote.URL != "https://mcp.example.com" ||
		m.Spec.Transport != "streamable-http" {
		t.Errorf("spec not carried: %+v", m.Spec)
	}
	var out struct {
		Artifact map[string]any `json:"artifact"`
		MCP      map[string]any `json:"mcp"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Artifact["digest"] != descriptor || out.Artifact["descriptorDigest"] != descriptor {
		t.Errorf("artifact render wrong: %v", out.Artifact)
	}
	if out.MCP == nil || out.MCP["transport"] != "streamable-http" {
		t.Errorf("mcp spec not rendered: %v", out.MCP)
	}
}

// Image source: the webhook-checked annotation is the IMAGE digest the
// caller resolved — not the descriptor digest, which rides provenance.
func TestMCPDeployImagePinsImageDigest(t *testing.T) {
	f := newF4Server(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-img", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-img"},
		"mcp":      mcpImageSpec(),
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	m, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-img")
	if err != nil {
		t.Fatalf("CR not written: %v", err)
	}
	if m.Annotations[kube.AnnDigest] != testImageDigest {
		t.Errorf("AnnDigest = %q, want image digest", m.Annotations[kube.AnnDigest])
	}
	if m.Annotations[AnnMCPDescriptorDigest] != "sha256:"+strings.Repeat("0", 63)+"7" {
		t.Errorf("descriptor provenance missing: %v", m.Annotations)
	}
	if m.Spec.Source.Image == nil || m.Spec.Source.Image.Port != 9090 {
		t.Errorf("image spec not carried: %+v", m.Spec.Source.Image)
	}
}

// The CEL/structural mirror rejects at decode, before any resolve or CR
// touch — the same rejections the CRD schema and webhook would produce.
func TestMCPDeployValidationRejects(t *testing.T) {
	cases := []struct {
		name string
		mcp  map[string]any
	}{
		{"missing mcp block", nil},
		{"two sources", map[string]any{"source": map[string]any{
			"remote": map[string]any{"url": "https://x"}, "stdio": map[string]any{},
		}, "transport": "sse"}},
		{"no transport", map[string]any{"source": map[string]any{"stdio": map[string]any{}}}},
		{"remote+stdio transport", map[string]any{"source": map[string]any{
			"remote": map[string]any{"url": "https://mcp.example.com"},
		}, "transport": "stdio"}},
		{"stdio+sse transport", map[string]any{"source": map[string]any{
			"stdio": map[string]any{},
		}, "transport": "sse"}},
		{"bad digest", map[string]any{"source": map[string]any{"image": map[string]any{
			"repository": "ghcr.io/a/b", "digest": "sha1:" + strings.Repeat("a", 40),
		}, "transport": "stdio"}}},
		{"uppercase repo", map[string]any{"source": map[string]any{"image": map[string]any{
			"repository": "ghcr.io/Acme/b", "digest": testImageDigest,
		}, "transport": "stdio"}}},
		{"http remote", map[string]any{"source": map[string]any{
			"remote": map[string]any{"url": "http://mcp.example.com"},
		}, "transport": "sse"}},
		{"dup tools", map[string]any{"source": map[string]any{"stdio": map[string]any{}}, "transport": "stdio",
			"tools": []map[string]any{{"name": "t"}, {"name": "t"}}}},
		{"bad capability", map[string]any{"source": map[string]any{"stdio": map[string]any{}}, "transport": "stdio",
			"capabilities": []string{"widgets"}}},
		{"literal header secret", map[string]any{"source": map[string]any{"stdio": map[string]any{}}, "transport": "stdio",
			"headersFrom": []map[string]any{{"name": "Authorization"}}}},
		{"bad secretKeyRef name", map[string]any{"source": map[string]any{"stdio": map[string]any{}}, "transport": "stdio",
			"headersFrom": []map[string]any{{"name": "Authorization", "secretKeyRef": map[string]any{"name": "Bad_Name!", "key": "k"}}}}},
		{"bad argsFrom", map[string]any{"source": map[string]any{"image": map[string]any{
			"repository": "ghcr.io/a/b", "digest": testImageDigest,
			"args_from": map[string]any{"name": "BAD", "key": "k"}},
		}, "transport": "stdio"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newF4Server(t)
			w := httptest.NewRecorder()
			body := map[string]any{"artifact": map[string]any{"type": "mcp", "name": "mcp-bad"}}
			if tc.mcp != nil {
				body["mcp"] = tc.mcp
			}
			f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-bad", body))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			if _, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-bad"); err == nil {
				t.Error("CR written for an invalid spec")
			}
		})
	}
}

// Re-deploying an existing mcp name is a spec update of the same CR: same
// UID, new source block, refreshed pins. Rollback is re-deploying the
// previous source block — no revision history on MCP sources.
func TestMCPDeployRedeployUpdatesSpec(t *testing.T) {
	f := newF4Server(t)
	w1 := httptest.NewRecorder()
	f.s.handleReleaseCreate(w1, c3Request(t, f, "mcp-re", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-re"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w1.Code != http.StatusCreated {
		t.Fatalf("create status %d: %s", w1.Code, w1.Body.String())
	}
	first, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-re")
	if err != nil {
		t.Fatal(err)
	}

	w2 := httptest.NewRecorder()
	f.s.handleReleaseCreate(w2, c3Request(t, f, "mcp-re", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-re"},
		"mcp":      mcpImageSpec(),
	}))
	if w2.Code != http.StatusCreated {
		t.Fatalf("redeploy status %d: %s", w2.Code, w2.Body.String())
	}
	m, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-re")
	if err != nil {
		t.Fatal(err)
	}
	if m.UID != first.UID {
		t.Errorf("redeploy created a new CR: %s vs %s", first.UID, m.UID)
	}
	if m.Spec.Source.Remote != nil || m.Spec.Source.Image == nil {
		t.Errorf("source block not replaced: %+v", m.Spec.Source)
	}
	if m.Annotations[kube.AnnDigest] != testImageDigest {
		t.Errorf("pin not refreshed: %v", m.Annotations[kube.AnnDigest])
	}
	if m.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Errorf("decision-id annotation missing: %v", m.Annotations)
	}
}

// §6.4 park seam on the mcp path: require-approval writes the CR (parked)
// and answers 202 awaiting_approval with the decisionId.
func TestMCPDeployPrecheckParks(t *testing.T) {
	f := newF4Server(t)
	f.s.gate = fakeGate(t, "require-approval", "gate.mcp.approval")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-park", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-park"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		State      string   `json:"state"`
		DecisionID string   `json:"decisionId"`
		RuleIDs    []string `json:"ruleIds"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.State != "awaiting_approval" || out.DecisionID != "0192-decision" ||
		len(out.RuleIDs) != 1 || out.RuleIDs[0] != "gate.mcp.approval" {
		t.Errorf("202 body wrong: %+v", out)
	}
	m, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-park")
	if err != nil {
		t.Fatalf("parked CR not written: %v", err)
	}
	if m.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Errorf("decision-id annotation missing: %v", m.Annotations)
	}
}

// A remote source with no resolve answer (registry outage defers, then the
// pin rule refuses): there is no honest digest annotation, and admission
// has no independent pull state for descriptors — fail closed at 422.
func TestMCPDeployRemoteWithoutDescriptorRefuses(t *testing.T) {
	f := newF4Server(t)
	f.s.registry = fakeRegistry(t, "down")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-nodesc", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-nodesc"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if _, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-nodesc"); err == nil {
		t.Error("CR written without a descriptor pin")
	}
}

// Policy-pending descriptors refuse on mcp deploys.
func TestMCPDeployPolicyPendingRefuses(t *testing.T) {
	f := newF4Server(t)
	f.s.registry = fakeRegistry(t, "pending")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-pend", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-pend"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if got := w.Body.String(); !strings.Contains(got, "policy-pending") {
		t.Errorf("body missing policy-pending: %s", got)
	}
}

// The precheck eval presents the MCPArtifact kind and object to Gate.
func TestMCPDeployPrecheckEvalSeesMCPKind(t *testing.T) {
	f := newF4Server(t)
	var seenKind, seenDigest, seenTransport, seenName string
	rec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Kind   string `json:"kind"`
			Digest string `json:"digest"`
			Object struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					Transport string `json:"transport"`
				} `json:"spec"`
			} `json:"object"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		seenKind, seenDigest = req.Kind, req.Digest
		seenTransport, seenName = req.Object.Spec.Transport, req.Object.Metadata.Name
		_, _ = w.Write([]byte(`{"decision":"allow","decisionId":"0192-decision","ruleIds":[],"policySetHash":"sha256:ps"}`))
	}))
	t.Cleanup(rec.Close)
	gate, err := spoke.NewGate(rec.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.s.gate = gate

	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-eval", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-eval"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if seenKind != "MCPArtifact" {
		t.Errorf("eval kind = %q, want MCPArtifact", seenKind)
	}
	if !strings.HasPrefix(seenDigest, "sha256:") {
		t.Errorf("eval digest not sha256 form: %q", seenDigest)
	}
	if seenTransport != "streamable-http" || seenName != "mcp-eval" {
		t.Errorf("eval object missing the CR spec: transport=%q name=%q", seenTransport, seenName)
	}
}

// C-4 symmetric: a re-deploy that skips the pre-check (gate
// unavailable) drops the parked decision's annotation instead of letting
// the stale decisionId survive the supersede.
func TestMCPDeployRedeployPrecheckSkipClearsStaleDecision(t *testing.T) {
	f := newF4Server(t)
	f.s.gate = fakeGate(t, "require-approval")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, c3Request(t, f, "mcp-stale", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-stale"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("park status %d: %s", w.Code, w.Body.String())
	}
	parked, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-stale")
	if err != nil {
		t.Fatal(err)
	}
	if parked.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Fatalf("parked annotation missing: %v", parked.Annotations)
	}

	f.s.gate = fakeGate(t, "") // down: pre-check skipped, proceed to update
	w2 := httptest.NewRecorder()
	f.s.handleReleaseCreate(w2, c3Request(t, f, "mcp-stale", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-stale"},
		"mcp":      mcpImageSpec(),
	}))
	if w2.Code != http.StatusCreated {
		t.Fatalf("redeploy status %d: %s", w2.Code, w2.Body.String())
	}
	m, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-stale")
	if err != nil {
		t.Fatal(err)
	}
	if _, stale := m.Annotations[kube.AnnDecisionID]; stale {
		t.Errorf("stale decision annotation survived the supersede: %v", m.Annotations)
	}
}

// metav1 compile guard: the park path stamps annotations via the
// metav1.Object interface, so both CR kinds satisfy it.
var _ metav1.Object = (*kube.AgentRelease)(nil)
