//go:build envtest

package core

// Real-apiserver SandboxRun drill: the provision → lease/CR → status relay →
// duplicate → teardown path against envtest with the frozen SandboxRun CRD
// installed. The fake-client suite covers validation refusals; this pins the
// CRD shape (required spec fields, CEL rules, status subresource) and that
// status relay reads operator-written status from the real apiserver.

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

type sandboxEnvHarness struct {
	srv    *Server
	st     *store.Store
	cl     client.Client
	ws     store.Workspace
	author string
	logs   *bytes.Buffer
	mux    http.Handler
}

func newSandboxEnvHarness(t *testing.T) *sandboxEnvHarness {
	t.Helper()
	cl := ensureEnvtest(t)
	st := f4Store(t)
	ctx := context.Background()

	sysNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: kube.SandboxSystemNamespace}}
	if err := cl.Create(ctx, sysNS); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create %s namespace: %v", kube.SandboxSystemNamespace, err)
	}

	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("sbx-env-ws"), "sandbox envtest WS", "user", "", "req_sbx_env", nil, nil, &audit)
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	author := store.UUIDv7()
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace','author','user',$3::uuid,$3::uuid)`,
		store.UUIDv7(), ws.ID, author); err != nil {
		t.Fatalf("create binding: %v", err)
	}
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatalf("bump rbac version: %v", err)
	}

	logs := &bytes.Buffer{}
	srv := &Server{
		st:       st,
		idem:     st,
		bindings: rbac.NewSnapshotCache(st, time.Second),
		gateway:  NewGateway(cl),
		log:      slog.New(slog.NewTextHandler(logs, nil)),
	}
	mux := http.NewServeMux()
	srv.sandboxRoutes(mux)
	return &sandboxEnvHarness{srv: srv, st: st, cl: cl, ws: ws, author: author, logs: logs, mux: mux}
}

func (h *sandboxEnvHarness) do(t *testing.T, method, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: h.author}))
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	return w
}

// stampSandboxStatus writes operator-owned status through the status
// subresource, mirroring what the Operator controller does after the CR lands.
func stampSandboxStatus(t *testing.T, cl client.Client, name, ns string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(schema.GroupVersionKind{Group: "agents.weftplane.io", Version: "v1alpha1", Kind: "SandboxRun"})
	if err := cl.Get(ctx, client.ObjectKey{Namespace: kube.SandboxSystemNamespace, Name: name}, cr); err != nil {
		t.Fatalf("status get: %v", err)
	}
	generation, _, _ := unstructured.NestedInt64(cr.Object, "metadata", "generation")
	status := map[string]any{
		"namespace":          ns,
		"observedGeneration": generation,
		"provisionedAt":      now.UTC().Format(time.RFC3339),
		"expiresAt":          now.Add(2 * time.Hour).UTC().Format(time.RFC3339),
		"conditions": []any{map[string]any{
			"type":               "Ready",
			"status":             "True",
			"reason":             "Provisioned",
			"message":            "sandbox namespace ready",
			"lastTransitionTime": now.UTC().Format(time.RFC3339),
			"observedGeneration": generation,
		}},
	}
	if err := unstructured.SetNestedMap(cr.Object, status, "status"); err != nil {
		t.Fatalf("status set: %v", err)
	}
	if err := cl.Status().Update(ctx, cr); err != nil {
		t.Fatalf("status update: %v", err)
	}
}

func TestEnvtestSandboxProvisionGetDuplicateTeardown(t *testing.T) {
	h := newSandboxEnvHarness(t)
	ctx := context.Background()
	name := "sbx-" + strings.ReplaceAll(store.UUIDv7(), "-", "")[:20]
	ns := sandboxNamespaceOf(name)
	leaseName := ns + "-lease"
	token := "wfp_sbx_lease_envtest_synthetic_0123456789abcdef"
	crBody := sandboxCRMap(h.ws.Name, name, sandboxTestDef)

	w := h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(crBody, token))
	if w.Code != http.StatusCreated {
		t.Fatalf("provision status %d: %s", w.Code, w.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["name"] != name || created["namespace"] != ns {
		t.Fatalf("provision response: %v", created)
	}

	// The lease Secret lands in weftplane-system before the CR, carrying the
	// token only in its data and the owning CR marker annotation.
	secret := &corev1.Secret{}
	if err := h.cl.Get(ctx, client.ObjectKey{Namespace: kube.SandboxSystemNamespace, Name: leaseName}, secret); err != nil {
		t.Fatalf("lease secret: %v", err)
	}
	if string(secret.Data["token"]) != token {
		t.Fatalf("lease token mismatch")
	}
	if secret.Annotations[kube.AnnSandboxOwner] != name {
		t.Fatalf("lease owner annotation = %q, want %q", secret.Annotations[kube.AnnSandboxOwner], name)
	}

	// The real apiserver accepted the CRD schema and CEL rules; Core wrote
	// the marker annotation and spec, never the lease token.
	cr := &kube.SandboxRun{}
	if err := h.cl.Get(ctx, client.ObjectKey{Namespace: kube.SandboxSystemNamespace, Name: name}, cr); err != nil {
		t.Fatalf("CR get: %v", err)
	}
	if cr.Annotations[kube.AnnSandbox] != "true" {
		t.Fatalf("marker annotation missing: %v", cr.Annotations)
	}
	if cr.Spec.Workspace != h.ws.Name || cr.Spec.Project != "sre-assistant" ||
		cr.Spec.DefinitionDigest != sandboxDefDigest(sandboxTestDef) ||
		string(cr.Spec.Definition) != sandboxTestDef ||
		cr.Spec.EgressProfile != "gateway+lens" ||
		!cr.Spec.Telemetry.Ingest ||
		cr.Spec.Redaction.Ruleset != 1 ||
		cr.Spec.GatewayLease.SecretName != leaseName ||
		cr.Spec.Resources.CPU != "4" || cr.Spec.Resources.Memory != "8Gi" || cr.Spec.Resources.Pods != 10 {
		t.Fatalf("CR spec not carried: %+v", cr.Spec)
	}
	rawCR, _ := json.Marshal(cr)
	if strings.Contains(string(rawCR), token) {
		t.Fatal("lease token leaked into the CR")
	}

	// GET before status exists returns the derived namespace.
	w = h.do(t, http.MethodGet, "/v1/sandboxes/"+name, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get before status: %d %s", w.Code, w.Body.String())
	}
	var before map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &before); err != nil {
		t.Fatal(err)
	}
	if before["namespace"] != ns {
		t.Fatalf("derived namespace = %v, want %v", before["namespace"], ns)
	}

	// Relay operator-written status from the status subresource.
	now := time.Now().UTC().Truncate(time.Second)
	stampSandboxStatus(t, h.cl, name, ns, now)
	w = h.do(t, http.MethodGet, "/v1/sandboxes/"+name, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get after status: %d %s", w.Code, w.Body.String())
	}
	var got struct {
		Name          string             `json:"name"`
		Namespace     string             `json:"namespace"`
		Conditions    []metav1.Condition `json:"conditions"`
		ProvisionedAt string             `json:"provisionedAt"`
		ExpiresAt     string             `json:"expiresAt"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Name != name || got.Namespace != ns || len(got.Conditions) != 1 ||
		got.Conditions[0].Type != "Ready" || got.Conditions[0].Status != metav1.ConditionTrue {
		t.Fatalf("status relay: %s", w.Body.String())
	}
	if got.ProvisionedAt != now.Format(timeRFC3339) || got.ExpiresAt != now.Add(2*time.Hour).Format(timeRFC3339) {
		t.Fatalf("status timestamps: %s / %s", got.ProvisionedAt, got.ExpiresAt)
	}

	// Duplicate provision is a 409 and must not rotate the live lease token.
	secondToken := "wfp_sbx_lease_envtest_rotation_should_not_stick"
	w = h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(crBody, secondToken))
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate provision status %d: %s", w.Code, w.Body.String())
	}
	secret = &corev1.Secret{}
	if err := h.cl.Get(ctx, client.ObjectKey{Namespace: kube.SandboxSystemNamespace, Name: leaseName}, secret); err != nil {
		t.Fatalf("lease secret after duplicate: %v", err)
	}
	if string(secret.Data["token"]) != token {
		t.Fatal("duplicate provision rotated the lease token")
	}

	// Teardown deletes the CR; a repeat teardown is an idempotent 202.
	w = h.do(t, http.MethodPost, "/v1/sandboxes/"+name+"/teardown", nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("teardown status %d: %s", w.Code, w.Body.String())
	}
	if err := h.cl.Get(ctx, client.ObjectKey{Namespace: kube.SandboxSystemNamespace, Name: name}, &kube.SandboxRun{}); !apierrors.IsNotFound(err) {
		t.Fatalf("CR after teardown: %v", err)
	}
	w = h.do(t, http.MethodPost, "/v1/sandboxes/"+name+"/teardown", nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("repeat teardown status %d: %s", w.Code, w.Body.String())
	}
	w = h.do(t, http.MethodGet, "/v1/sandboxes/"+name, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("get after teardown status %d: %s", w.Code, w.Body.String())
	}

	// Lease material stays out of logs and audit payloads.
	if strings.Contains(h.logs.String(), token) || strings.Contains(h.logs.String(), secondToken) {
		t.Fatal("lease token leaked into logs")
	}
	rows, err := h.st.Pool.Query(ctx, `
		select coalesce(actor_id::text,''), action, payload::text from events.audit_log
		 where resource_type = 'sandbox' and resource_id = $1 order by time asc`, name)
	if err != nil {
		t.Fatalf("audit rows: %v", err)
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var actor, action, payload string
		if err := rows.Scan(&actor, &action, &payload); err != nil {
			t.Fatal(err)
		}
		if actor != h.author {
			t.Errorf("audit actor = %q, want %q", actor, h.author)
		}
		if strings.Contains(payload, token) || strings.Contains(payload, secondToken) {
			t.Fatal("lease token leaked into audit payload")
		}
		actions = append(actions, action)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(actions) != 3 || actions[0] != "sandbox.provision" || actions[1] != "sandbox.provision" || actions[2] != "sandbox.teardown" {
		t.Fatalf("audit actions = %v", actions)
	}
}
