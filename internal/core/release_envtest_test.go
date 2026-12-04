//go:build envtest

package core

// Real-apiserver drill (the accepted deferral): the F4 CreateRelease
// paths and gateway CRUD against a real kube-apiserver via envtest, with
// the full 9-kind CRD set installed. Spokes remain httptest fakes; the
// store is the f4Store testcontainer PG. Skipped when KUBEBUILDER_ASSETS
// is unset (run `make test-envtest`).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// crdDir is relative to this package dir; envtest resolves it at Start.
const crdDir = "../../test/envtest/crds"

var envState struct {
	sync.Mutex
	started  bool
	startErr error
	env      *envtest.Environment
	cl       client.Client
}

func TestMain(m *testing.M) {
	code := m.Run()
	if envState.env != nil {
		_ = envState.env.Stop()
	}
	os.Exit(code)
}

// ensureEnvtest boots the apiserver once per test binary and returns a
// client over it.
func ensureEnvtest(t *testing.T) client.Client {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("envtest: KUBEBUILDER_ASSETS unset; run make test-envtest")
	}
	envState.Lock()
	defer envState.Unlock()
	if !envState.started {
		envState.started = true
		envState.startErr = bootEnvtest()
	}
	if envState.startErr != nil {
		t.Fatalf("envtest boot: %v", envState.startErr)
	}
	return envState.cl
}

func bootEnvtest() error {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{crdDir},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		return err
	}
	envState.env = env

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	if err := kube.AddToScheme(scheme); err != nil {
		return err
	}
	cl, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	envState.cl = cl

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	crds := &unstructured.UnstructuredList{}
	crds.SetGroupVersionKind(schema.GroupVersionKind{
		Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition",
	})
	if err := cl.List(ctx, crds); err != nil {
		return fmt.Errorf("list CRDs: %w", err)
	}
	if len(crds.Items) != 9 {
		return fmt.Errorf("CRD count = %d, want the 9-kind set", len(crds.Items))
	}
	return nil
}

// newEnvtestFixture mirrors newF4Server but wires the Gateway over the
// real apiserver and a fresh project namespace.
func newEnvtestFixture(t *testing.T) *f4Fixture {
	t.Helper()
	cl := ensureEnvtest(t)
	st := f4Store(t)
	ctx := context.Background()

	ns := uniqueName("env-ns")
	if err := cl.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		t.Fatalf("create namespace: %v", err)
	}
	userID := store.UUIDv7()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("env-ws"), "envtest WS", "user", "", "req_env", nil, nil, &audit)
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	projID := store.UUIDv7()
	projName := uniqueName("env-proj")
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.projects (id, workspace_id, name, namespace) values ($1::uuid,$2::uuid,$3,$4)`,
		projID, ws.ID, projName, ns); err != nil {
		t.Fatalf("create project: %v", err)
	}
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace','deployer','user',$3::uuid,$3::uuid)`,
		store.UUIDv7(), ws.ID, userID); err != nil {
		t.Fatalf("create binding: %v", err)
	}
	s := &Server{
		st:       st,
		idem:     st,
		bindings: rbac.NewSnapshotCache(st, time.Second),
		gateway:  NewGateway(cl),
		policy:   NewPolicyWatch(cl, nil, true), // override: policy open
		registry: fakeRegistry(t, "clear"),
		gate:     fakeGate(t, "allow"),

		admissionPrincipal: "system:serviceaccount:e2e:weftplane-core",
	}
	return &f4Fixture{s: s, ws: ws, proj: store.Project{ID: projID, Name: projName, Namespace: ns}, userID: userID}
}

func assertNoRelease(t *testing.T, f *f4Fixture) {
	t.Helper()
	_, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if !errors.Is(err, ErrCRNotFound) {
		t.Fatalf("no CR may exist, got err = %v", err)
	}
}

func TestEnvtestF4HappyPath(t *testing.T) {
	f := newEnvtestFixture(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatalf("CR not written to the real apiserver: %v", err)
	}
	if rel.Annotations[kube.AnnDigest] != fmt.Sprintf("sha256:%064d", 7) {
		t.Errorf("digest annotation wrong: %v", rel.Annotations)
	}
	if rel.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Errorf("decision-id annotation missing: %v", rel.Annotations)
	}
	if rel.Spec.Runtime.Replicas == nil || *rel.Spec.Runtime.Replicas != 2 {
		t.Errorf("replicas not applied: %v", rel.Spec.Runtime)
	}
}

func TestEnvtestF4PolicyPendingNoCR(t *testing.T) {
	f := newEnvtestFixture(t)
	f.s.registry = fakeRegistry(t, "pending")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "policy-pending") {
		t.Fatalf("want 422 policy-pending, got %d: %s", w.Code, w.Body.String())
	}
	assertNoRelease(t, f)
}

func TestEnvtestF4PrecheckDenyNoCR(t *testing.T) {
	f := newEnvtestFixture(t)
	f.s.gate = fakeGate(t, "deny", "gate.signing.require-cosign")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "policy-denied") {
		t.Fatalf("want 422 policy-denied, got %d: %s", w.Code, w.Body.String())
	}
	assertNoRelease(t, f)
}

func TestEnvtestF4UnpinnedNoCR(t *testing.T) {
	f := newEnvtestFixture(t)
	f.s.registry = fakeRegistry(t, "down")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "unpinned") {
		t.Fatalf("want 422 unpinned, got %d: %s", w.Code, w.Body.String())
	}
	assertNoRelease(t, f)
}

// TestEnvtestMCPDeployCR proves the C-3 MCP branch round-trips the real
// apiserver: the MCPArtifact CRD shape, the scheme registration, and the
// annotation set only reconcile against the installed CRD — fakes cannot
// catch a shape drift.
func TestEnvtestMCPDeployCR(t *testing.T) {
	f := newEnvtestFixture(t)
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
		t.Fatalf("MCPArtifact CR not written to the real apiserver: %v", err)
	}
	if m.Annotations[kube.AnnDigest] != descriptor ||
		m.Annotations[AnnMCPDescriptorDigest] != descriptor ||
		m.Annotations[AnnMCPDescriptorRepository] != "ghcr.io/acme/agents/sre" {
		t.Errorf("annotations wrong: %v", m.Annotations)
	}
	if m.Spec.Source.Remote == nil || m.Spec.Source.Remote.URL != "https://mcp.example.com" ||
		m.Spec.Transport != "streamable-http" {
		t.Errorf("spec not carried: %+v", m.Spec)
	}
}

// TestEnvtestMCPDeployRedeploySameUID pins the re-deploy upsert on the real
// apiserver: a second deploy is a spec update of the same CR (real
// optimistic concurrency, not the fake client's shadow).
func TestEnvtestMCPDeployRedeploySameUID(t *testing.T) {
	f := newEnvtestFixture(t)
	w1 := httptest.NewRecorder()
	f.s.handleReleaseCreate(w1, c3Request(t, f, "mcp-re", map[string]any{
		"artifact": map[string]any{"type": "mcp", "name": "mcp-re"},
		"mcp":      mcpRemoteSpec(),
	}))
	if w1.Code != http.StatusCreated {
		t.Fatalf("first deploy %d: %s", w1.Code, w1.Body.String())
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
		t.Fatalf("re-deploy %d: %s", w2.Code, w2.Body.String())
	}
	m, err := f.s.gateway.GetMCPArtifact(context.Background(), f.proj.Namespace, "mcp-re")
	if err != nil {
		t.Fatal(err)
	}
	if m.UID != first.UID {
		t.Errorf("re-deploy created a new CR: %s vs %s", first.UID, m.UID)
	}
	if m.Spec.Source.Remote != nil || m.Spec.Source.Image == nil || m.Spec.Source.Image.Digest != testImageDigest {
		t.Errorf("source block not replaced: %+v", m.Spec.Source)
	}
	if m.Annotations[kube.AnnDigest] != testImageDigest {
		t.Errorf("AnnDigest = %q, want the image digest after re-deploy", m.Annotations[kube.AnnDigest])
	}
}

// TestEnvtestF4ParkWritesCR extends the §6.4 park seam to the real
// apiserver: 202 awaiting_approval AND the parked CR is stored (with the
// pending decision annotation) — the stored desired state approval resumes.
func TestEnvtestF4ParkWritesCR(t *testing.T) {
	f := newEnvtestFixture(t)
	f.s.gate = fakeGate(t, "require-approval", "gate.deploy.require-approval")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusAccepted {
		t.Fatalf("want 202 awaiting_approval, got %d: %s", w.Code, w.Body.String())
	}
	var body struct {
		State      string   `json:"state"`
		DecisionID string   `json:"decisionId"`
		RuleIDs    []string `json:"ruleIds"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.State != "awaiting_approval" || body.DecisionID != "0192-decision" {
		t.Errorf("awaiting_approval body incomplete: %s", w.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatalf("parked deploy must write the CR to the real apiserver: %v", err)
	}
	if rel.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Errorf("decision-id annotation %q, want the pending decision", rel.Annotations[kube.AnnDecisionID])
	}
}

// TestEnvtestCRGatewayRoundTrip exercises the CR-gateway verbs (create via
// the F4 handler, patch, list, delete) against the real apiserver.
func TestEnvtestCRGatewayRoundTrip(t *testing.T) {
	f := newEnvtestFixture(t)
	f.s.registry = fakeRegistry(t, "down")
	f.s.gate = fakeGate(t, "")
	ctx := context.Background()

	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{
		"type": "agent", "name": "sre", "digest": fmt.Sprintf("sha256:%064d", 9),
		"repository": "ghcr.io/acme/agents/sre",
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("pinned deploy must proceed on unavailable spokes, got %d: %s", w.Code, w.Body.String())
	}

	patched, err := f.s.gateway.PatchRelease(ctx, f.proj.Namespace, "sre", int32Ptr(5), nil)
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if patched.Spec.Runtime.Replicas == nil || *patched.Spec.Runtime.Replicas != 5 {
		t.Fatalf("patch not persisted: %v", patched.Spec.Runtime)
	}
	got, err := f.s.gateway.GetRelease(ctx, f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if got.Spec.Runtime.Replicas == nil || *got.Spec.Runtime.Replicas != 5 {
		t.Fatalf("patch not re-read: %v", got.Spec.Runtime)
	}
	rels, err := f.s.gateway.ListReleases(ctx, f.proj.Namespace)
	if err != nil || len(rels) != 1 {
		t.Fatalf("list: %v (%d releases)", err, len(rels))
	}
	if err := f.s.gateway.DeleteRelease(ctx, f.proj.Namespace, "sre"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	assertNoRelease(t, f)
}

func int32Ptr(i int32) *int32 { return &i }
