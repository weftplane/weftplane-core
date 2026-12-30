package core

// Sandbox-surface tests (OQ-studio-03): validation refusals, duplicate-name
// 409 without a lease rotation, idempotency replay, 404-before-CR, teardown
// idempotence, capability gating incl. the cross-workspace refusal, and the
// lease token's absence from the CR, audit payload, and logs. The K8s side
// runs on the controller-runtime fake client; the store is the shared F4
// testcontainer PG. The envtest drill picks the CRD up when the frozen
// SandboxRun schema lands (OQ-studio-02).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

const sandboxTestDef = `{"name":"sre-triage","schemaVersion":1}`

func sandboxDefDigest(def string) string {
	sum := sha256.Sum256([]byte(def))
	return "sha256:" + hex.EncodeToString(sum[:])
}

const sandboxTestToken = "wfp_sbx_lease_synthetic_0123456789abcdef"

type sandboxHarness struct {
	srv    *Server
	st     *store.Store
	cl     client.Client
	ws     store.Workspace
	author string
	viewer string
	logs   *bytes.Buffer
	mux    http.Handler
}

func sandboxSetup(t *testing.T) *sandboxHarness {
	t.Helper()
	st := f4Store(t)
	ctx := context.Background()

	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("sbx-ws"), "sbx WS", "user", "", "req_sbx", nil, nil, &audit)
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	author, viewer := store.UUIDv7(), store.UUIDv7()
	for _, b := range []struct {
		subject, role string
	}{{author, "author"}, {viewer, "viewer"}} {
		if _, err := st.Pool.Exec(ctx,
			`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
			 values ($1::uuid,$2::uuid,'workspace',$3,'user',$4::uuid,$4::uuid)`,
			store.UUIDv7(), ws.ID, b.role, b.subject); err != nil {
			t.Fatalf("binding %s: %v", b.role, err)
		}
	}
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatalf("bump rbac version: %v", err)
	}

	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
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
	return &sandboxHarness{srv: srv, st: st, cl: cl, ws: ws, author: author, viewer: viewer, logs: logs, mux: mux}
}

// sandboxCRMap builds the allowlisted CR body; refusal cases mutate the map
// before marshaling, mirroring a hostile or buggy composer. The lease
// Secret name is the composer's derivation from the CR name (pinned in
// validateSandboxCR).
func sandboxCRMap(wsName, name, def string) map[string]any {
	return map[string]any{
		"apiVersion": "agents.weftplane.io/v1alpha1",
		"kind":       "SandboxRun",
		"metadata": map[string]any{
			"name":        name,
			"annotations": map[string]string{kube.AnnSandbox: "true"},
		},
		"spec": map[string]any{
			"workspace":        wsName,
			"project":          "sre-assistant",
			"definitionDigest": sandboxDefDigest(def),
			"definition":       json.RawMessage(def),
			"ttl":              "2h",
			"resources":        map[string]any{"cpu": "4", "memory": "8Gi", "pods": 10},
			"gatewayLease":     map[string]any{"secretName": sandboxNamespaceOf(name) + "-lease"},
			"egressProfile":    "gateway+lens",
			"redaction":        map[string]any{"ruleset": 1},
			"telemetry":        map[string]any{"ingest": true},
		},
	}
}

func provisionBody(cr map[string]any, token string) []byte {
	b, err := json.Marshal(map[string]any{"sandbox": cr, "leaseToken": token})
	if err != nil {
		panic(err)
	}
	return b
}

func (h *sandboxHarness) do(t *testing.T, method, path string, body []byte, principal string) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	if principal != "" {
		r = r.WithContext(context.WithValue(r.Context(), principalKey{},
			Principal{Type: rbac.SubjectUser, ID: principal}))
	}
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	return w
}

func TestSandboxProvisionRoundTrip(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()

	name := "sbx-x1"
	w := h.do(t, http.MethodPost, "/v1/sandboxes",
		provisionBody(sandboxCRMap(h.ws.Name, name, sandboxTestDef), sandboxTestToken), h.author)
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["name"] != name || resp["namespace"] != "wp-sbx-x1" {
		t.Fatalf("response body: %v", resp)
	}

	// The CR is written to weftplane-system with the marker annotation and a
	// spec carrying NO token material.
	cr := &kube.SandboxRun{}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: name}, cr); err != nil {
		t.Fatalf("CR get: %v", err)
	}
	if cr.Annotations[kube.AnnSandbox] != "true" {
		t.Fatalf("marker annotation missing: %v", cr.Annotations)
	}
	if cr.Spec.DefinitionDigest != sandboxDefDigest(sandboxTestDef) || string(cr.Spec.Definition) != sandboxTestDef {
		t.Fatalf("definition not stored as composed: %s / %s", cr.Spec.DefinitionDigest, cr.Spec.Definition)
	}
	crJSON, _ := json.Marshal(cr)
	if strings.Contains(string(crJSON), sandboxTestToken) {
		t.Fatal("lease token leaked into the CR")
	}

	// The lease Secret carries the token under key "token" in weftplane-system.
	secret := &corev1.Secret{}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "wp-sbx-x1-lease"}, secret); err != nil {
		t.Fatalf("secret get: %v", err)
	}
	if got := string(secret.Data["token"]); got != sandboxTestToken {
		t.Fatalf("lease secret token mismatch: %q", got)
	}

	// No lease material in logs; the audit row names the actor principal.
	if strings.Contains(h.logs.String(), sandboxTestToken) {
		t.Fatal("lease token leaked into logs")
	}
	var actor, action, payload string
	if err := h.st.Pool.QueryRow(ctx, `
		select actor_id::text, action, payload::text from events.audit_log
		 where resource_type = 'sandbox' and resource_id = $1
		 order by time desc limit 1`, name).Scan(&actor, &action, &payload); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if actor != h.author || action != "sandbox.provision" {
		t.Fatalf("audit names wrong actor/action: %s %s", actor, action)
	}
	if strings.Contains(payload, sandboxTestToken) {
		t.Fatal("lease token leaked into the audit payload")
	}
}

func TestSandboxProvisionRefusals(t *testing.T) {
	h := sandboxSetup(t)

	oversize := `{"pad":"` + strings.Repeat("a", 300*1024) + `"}`
	cases := []struct {
		label string
		mut   func(cr map[string]any) map[string]any
		token string
		want  int
	}{
		{"digest mismatch", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["definitionDigest"] = sandboxDefDigest(`{"other":true}`)
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"definition oversize", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["definition"] = json.RawMessage(oversize)
			cr["spec"].(map[string]any)["definitionDigest"] = sandboxDefDigest(oversize)
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"ttl over max", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["ttl"] = "9h"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"ttl zero", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["ttl"] = "0s"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"ttl garbage", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["ttl"] = "soon"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"egress profile", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["egressProfile"] = "internet"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"name shape", func(cr map[string]any) map[string]any {
			cr["metadata"].(map[string]any)["name"] = "agent-x"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"name bare prefix", func(cr map[string]any) map[string]any {
			cr["metadata"].(map[string]any)["name"] = "sbx-"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"cpu zero", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["resources"].(map[string]any)["cpu"] = "0"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"memory junk", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["resources"].(map[string]any)["memory"] = "lots"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"pods zero", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["resources"].(map[string]any)["pods"] = 0
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"secret name shape", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["gatewayLease"].(map[string]any)["secretName"] = "Bad_Name"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"secret name not derived", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["gatewayLease"].(map[string]any)["secretName"] = "wp-sbx-foreign-lease"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"negative tokenCap", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["budget"] = map[string]any{"tokenCap": -1, "costCapMicros": 100}
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"negative costCapMicros", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["budget"] = map[string]any{"tokenCap": 100, "costCapMicros": -1}
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"budget missing costCapMicros", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["budget"] = map[string]any{"tokenCap": 100}
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"unknown spec field", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["roleBindings"] = []string{"nope"}
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"status block", func(cr map[string]any) map[string]any {
			cr["status"] = map[string]any{"namespace": "wp-sbx-x1"}
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"namespace override", func(cr map[string]any) map[string]any {
			cr["metadata"].(map[string]any)["namespace"] = "default"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"marker annotation missing", func(cr map[string]any) map[string]any {
			cr["metadata"].(map[string]any)["annotations"] = map[string]string{}
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"wrong apiVersion", func(cr map[string]any) map[string]any {
			cr["apiVersion"] = "v1"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"wrong kind", func(cr map[string]any) map[string]any {
			cr["kind"] = "Pod"
			return cr
		}, sandboxTestToken, http.StatusUnprocessableEntity},
		{"empty lease token", func(cr map[string]any) map[string]any {
			return cr
		}, "", http.StatusUnprocessableEntity},
		{"unknown workspace", func(cr map[string]any) map[string]any {
			cr["spec"].(map[string]any)["workspace"] = "no-such-ws-sandbox"
			return cr
		}, sandboxTestToken, http.StatusNotFound},
	}
	for _, tc := range cases {
		w := h.do(t, http.MethodPost, "/v1/sandboxes",
			provisionBody(tc.mut(sandboxCRMap(h.ws.Name, "sbx-refuse", sandboxTestDef)), tc.token), h.author)
		if w.Code != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", tc.label, w.Code, tc.want, w.Body.String())
			continue
		}
		if tc.want == http.StatusUnprocessableEntity && !strings.Contains(w.Body.String(), "sandbox-invalid") {
			t.Errorf("%s: body lacks sandbox-invalid: %s", tc.label, w.Body.String())
		}
	}
}

// TestSandboxProvisionBudget covers the §5.5 spec.budget pass-through: the
// applied caps land on the written CR, and a zero-value budget is valid and
// omitted downstream (no "budget" key in the stored object). Negative and
// partial budgets are refused by the table above.
func TestSandboxProvisionBudget(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()

	name := "sbx-budget"
	cr := sandboxCRMap(h.ws.Name, name, sandboxTestDef)
	cr["spec"].(map[string]any)["budget"] = map[string]any{"tokenCap": 12345, "costCapMicros": 6789}
	w := h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(cr, sandboxTestToken), h.author)
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	written := &kube.SandboxRun{}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: name}, written); err != nil {
		t.Fatalf("CR get: %v", err)
	}
	if written.Spec.Budget == nil || written.Spec.Budget.TokenCap != 12345 || written.Spec.Budget.CostCapMicros != 6789 {
		t.Fatalf("budget not stored as composed: %+v", written.Spec.Budget)
	}

	zeroName := "sbx-zerobudget"
	zero := sandboxCRMap(h.ws.Name, zeroName, sandboxTestDef)
	zero["spec"].(map[string]any)["budget"] = map[string]any{"tokenCap": 0, "costCapMicros": 0}
	if w := h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(zero, sandboxTestToken), h.author); w.Code != http.StatusCreated {
		t.Fatalf("zero budget status %d: %s", w.Code, w.Body.String())
	}
	zeroCR := &kube.SandboxRun{}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: zeroName}, zeroCR); err != nil {
		t.Fatalf("zero CR get: %v", err)
	}
	crJSON, _ := json.Marshal(zeroCR)
	if strings.Contains(string(crJSON), `"budget"`) {
		t.Fatalf("zero-value budget leaked into the CR: %s", crJSON)
	}
}

// TestSandboxProvisionBodyRefusals covers request-envelope refusals outside
// the CR: unknown top-level fields, garbage bodies, and a truncated embedded
// CR (an unparseable envelope is 400 — the CR allowlist has not run yet).
func TestSandboxProvisionBodyRefusals(t *testing.T) {
	h := sandboxSetup(t)

	w := h.do(t, http.MethodPost, "/v1/sandboxes", []byte(`{"sandbox":{},"leaseToken":"x","extra":1}`), h.author)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown top-level field: %d %s", w.Code, w.Body.String())
	}
	w = h.do(t, http.MethodPost, "/v1/sandboxes", []byte(`not json`), h.author)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("garbage body: %d %s", w.Code, w.Body.String())
	}
	truncated := []byte(`{"sandbox":{"apiVersion":"agents.weftplane.io/v1alpha1","kind":"SandboxRun",` +
		`"metadata":{"name":"sbx-refuse","annotations":{"weftplane.io/sandbox":"true"}},` +
		`"spec":{"definition":{"name":}}},"leaseToken":"` + sandboxTestToken + `"}`)
	w = h.do(t, http.MethodPost, "/v1/sandboxes", truncated, h.author)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("truncated embedded CR: %d %s", w.Code, w.Body.String())
	}
}

func TestSandboxProvisionDuplicateRefusesWithoutRotatingLease(t *testing.T) {
	h := sandboxSetup(t)

	first := "wfp_sbx_lease_synthetic_aaaaaaaaaaaaaaaa"
	if w := h.do(t, http.MethodPost, "/v1/sandboxes",
		provisionBody(sandboxCRMap(h.ws.Name, "sbx-x1", sandboxTestDef), first), h.author); w.Code != http.StatusCreated {
		t.Fatalf("first provision: %d %s", w.Code, w.Body.String())
	}
	second := "wfp_sbx_lease_synthetic_bbbbbbbbbbbbbbbb"
	w := h.do(t, http.MethodPost, "/v1/sandboxes",
		provisionBody(sandboxCRMap(h.ws.Name, "sbx-x1", sandboxTestDef), second), h.author)
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "conflict") {
		t.Fatalf("body: %s", w.Body.String())
	}
	secret := &corev1.Secret{}
	if err := h.cl.Get(context.Background(), types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "wp-sbx-x1-lease"}, secret); err != nil {
		t.Fatal(err)
	}
	if got := string(secret.Data["token"]); got != first {
		t.Fatalf("duplicate provision rotated the lease: %q", got)
	}
}

func TestSandboxProvisionIdempotencyReplay(t *testing.T) {
	h := sandboxSetup(t)
	// Unique name: the shared f4 PG accumulates audit rows across tests.
	name := uniqueName("sbx")
	body := provisionBody(sandboxCRMap(h.ws.Name, name, sandboxTestDef), "wfp_sbx_lease_synthetic_cccccccccccccccc")

	call := func() *httptest.ResponseRecorder {
		return h.doWithKey(t, body, "sbx-replay-1")
	}
	first, second := call(), call()
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated {
		t.Fatalf("statuses %d/%d", first.Code, second.Code)
	}
	// Replay bodies round-trip through jsonb, which re-normalizes
	// whitespace: compare parsed values, not bytes.
	var a, b map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(second.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) || a["name"] != name {
		t.Fatalf("replay differs:\n%s\n%s", first.Body.String(), second.Body.String())
	}
	// One decision row only — the replay short-circuits before the handler.
	var n int
	if err := h.st.Pool.QueryRow(context.Background(), `
		select count(*) from events.audit_log
		 where resource_type = 'sandbox' and resource_id = $1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}
}

func (h *sandboxHarness) doWithKey(t *testing.T, body []byte, key string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(body))
	r.Header.Set("Idempotency-Key", key)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: h.author}))
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	return w
}

func TestSandboxGet404UntilCR(t *testing.T) {
	h := sandboxSetup(t)
	w := h.do(t, http.MethodGet, "/v1/sandboxes/sbx-x1", nil, h.author)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", w.Code)
	}
	if !strings.Contains(w.Body.String(), "not-found") {
		t.Fatalf("body: %s", w.Body.String())
	}
}

func TestSandboxGetRelaysCRStatus(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()

	now := metav1.Now()
	exp := metav1.NewTime(now.Add(2 * time.Hour))
	if err := h.cl.Create(ctx, &kube.SandboxRun{
		ObjectMeta: metav1.ObjectMeta{Name: "sbx-x1", Namespace: kube.SandboxSystemNamespace},
		Spec:       kube.SandboxRunSpec{Workspace: h.ws.Name},
		Status: kube.SandboxRunStatus{
			Namespace:     "wp-sbx-x1",
			Conditions:    []metav1.Condition{{Type: "Ready", Status: "True", Reason: "Materialized", LastTransitionTime: now}},
			ProvisionedAt: &now,
			ExpiresAt:     &exp,
		},
	}); err != nil {
		t.Fatal(err)
	}
	w := h.do(t, http.MethodGet, "/v1/sandboxes/sbx-x1", nil, h.author)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["namespace"] != "wp-sbx-x1" || resp["provisionedAt"] == nil || resp["expiresAt"] == nil {
		t.Fatalf("status relay incomplete: %v", resp)
	}
	if conds, ok := resp["conditions"].([]any); !ok || len(conds) != 1 {
		t.Fatalf("conditions relay: %v", resp["conditions"])
	}

	// Before the Operator stamps status, the namespace is still derived.
	if err := h.cl.Create(ctx, &kube.SandboxRun{
		ObjectMeta: metav1.ObjectMeta{Name: "sbx-x2", Namespace: kube.SandboxSystemNamespace},
		Spec:       kube.SandboxRunSpec{Workspace: h.ws.Name},
	}); err != nil {
		t.Fatal(err)
	}
	w2 := h.do(t, http.MethodGet, "/v1/sandboxes/sbx-x2", nil, h.author)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), `"namespace":"wp-sbx-x2"`) {
		t.Fatalf("derived namespace: %d %s", w2.Code, w2.Body.String())
	}
}

func TestSandboxCapabilityGating(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()

	// A second workspace: the cross-workspace refusal is the scoping proof.
	var audit store.AuditEntry
	ws2, err := h.st.CreateWorkspace(ctx, uniqueName("sbx-ws2"), "sbx WS 2", "user", "", "req_sbx2", nil, nil, &audit)
	if err != nil {
		t.Fatal(err)
	}

	body := provisionBody(sandboxCRMap(h.ws.Name, "sbx-x1", sandboxTestDef), sandboxTestToken)
	if w := h.do(t, http.MethodPost, "/v1/sandboxes", body, h.viewer); w.Code != http.StatusForbidden {
		t.Fatalf("viewer provision: %d %s", w.Code, w.Body.String())
	}
	if w := h.do(t, http.MethodPost, "/v1/sandboxes", body, store.UUIDv7()); w.Code != http.StatusForbidden {
		t.Fatalf("unbound provision: %d %s", w.Code, w.Body.String())
	}

	// Cross-principal: an author bound only to ws2 cannot provision into ws1.
	author2 := store.UUIDv7()
	if _, err := h.st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace','author','user',$3::uuid,$3::uuid)`,
		store.UUIDv7(), ws2.ID, author2); err != nil {
		t.Fatal(err)
	}
	if err := h.st.BumpRBACVersion(ctx); err != nil {
		t.Fatal(err)
	}
	if w := h.do(t, http.MethodPost, "/v1/sandboxes", body, author2); w.Code != http.StatusForbidden {
		t.Fatalf("cross-workspace provision: %d %s", w.Code, w.Body.String())
	}

	// Gated reads on a live CR.
	if err := h.cl.Create(ctx, &kube.SandboxRun{
		ObjectMeta: metav1.ObjectMeta{Name: "sbx-x1", Namespace: kube.SandboxSystemNamespace},
		Spec:       kube.SandboxRunSpec{Workspace: h.ws.Name},
	}); err != nil {
		t.Fatal(err)
	}
	if w := h.do(t, http.MethodGet, "/v1/sandboxes/sbx-x1", nil, h.viewer); w.Code != http.StatusForbidden {
		t.Fatalf("viewer read: %d %s", w.Code, w.Body.String())
	}
	if w := h.do(t, http.MethodGet, "/v1/sandboxes/sbx-x1", nil, author2); w.Code != http.StatusForbidden {
		t.Fatalf("cross-workspace read: %d %s", w.Code, w.Body.String())
	}
	if w := h.do(t, http.MethodGet, "/v1/sandboxes/sbx-x1", nil, h.author); w.Code != http.StatusOK {
		t.Fatalf("author read: %d %s", w.Code, w.Body.String())
	}
}

func TestSandboxTeardownIdempotent(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()
	name := uniqueName("sbx")

	if err := h.cl.Create(ctx, &kube.SandboxRun{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: kube.SandboxSystemNamespace},
		Spec:       kube.SandboxRunSpec{Workspace: h.ws.Name},
	}); err != nil {
		t.Fatal(err)
	}
	if w := h.do(t, http.MethodPost, "/v1/sandboxes/"+name+"/teardown", nil, h.author); w.Code != http.StatusAccepted {
		t.Fatalf("teardown: %d %s", w.Code, w.Body.String())
	}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: name}, &kube.SandboxRun{}); err == nil {
		t.Fatal("CR still present after teardown")
	}
	// Repeat calls (and unknown names) stay 202 — no audit on the no-op.
	if w := h.do(t, http.MethodPost, "/v1/sandboxes/"+name+"/teardown", nil, h.author); w.Code != http.StatusAccepted {
		t.Fatalf("repeat teardown: %d", w.Code)
	}
	if w := h.do(t, http.MethodPost, "/v1/sandboxes/sbx-nope/teardown", nil, h.author); w.Code != http.StatusAccepted {
		t.Fatalf("unknown teardown: %d", w.Code)
	}
	var n int
	if err := h.st.Pool.QueryRow(ctx, `select count(*) from events.audit_log
		 where action = 'sandbox.teardown' and resource_id = $1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("teardown audit rows = %d, want 1 (no-op writes none)", n)
	}
}

func TestSandboxTeardownGating(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()

	if err := h.cl.Create(ctx, &kube.SandboxRun{
		ObjectMeta: metav1.ObjectMeta{Name: "sbx-x1", Namespace: kube.SandboxSystemNamespace},
		Spec:       kube.SandboxRunSpec{Workspace: h.ws.Name},
	}); err != nil {
		t.Fatal(err)
	}
	if w := h.do(t, http.MethodPost, "/v1/sandboxes/sbx-x1/teardown", nil, h.viewer); w.Code != http.StatusForbidden {
		t.Fatalf("viewer teardown: %d %s", w.Code, w.Body.String())
	}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "sbx-x1"}, &kube.SandboxRun{}); err != nil {
		t.Fatal("viewer teardown deleted the CR")
	}
}

// TestSandboxStudioSAEndToEnd drives the authn → authz → handler chain for
// the studio service principal (the sa/studio credential class: an
// iam.service_accounts row + wfp_ API token, author-bound): anonymous is
// 401, the SA token provisions.
func TestSandboxStudioSAEndToEnd(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()

	signers, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	var audit store.AuditEntry
	sa, err := h.st.CreateServiceAccount(ctx, h.ws.ID, "studio-oq3", nil, h.author, &audit)
	if err != nil {
		t.Fatal(err)
	}
	token, hash, err := auth.NewPrefixedToken(APIPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.CreateAPIToken(ctx, sa.ID, "studio-oq3", hash, APIPrefix, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid,$2::uuid,'workspace','author','service_account',$3::uuid,$3::uuid)`,
		store.UUIDv7(), h.ws.ID, sa.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.st.BumpRBACVersion(ctx); err != nil {
		t.Fatal(err)
	}

	h.srv.signer = signers.signer
	h.srv.keys = signers.keys
	h.srv.deny = NewSidDenylist(&fakeRevocations{}, 10*time.Second)

	authn := h.srv.authenticate(h.mux)
	do := func(bearer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes",
			bytes.NewReader(provisionBody(sandboxCRMap(h.ws.Name, "sbx-x1", sandboxTestDef), sandboxTestToken)))
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		authn.ServeHTTP(w, r)
		return w
	}
	if w := do(""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous provision: %d %s", w.Code, w.Body.String())
	}
	if w := do(token); w.Code != http.StatusCreated {
		t.Fatalf("studio SA provision: %d %s", w.Code, w.Body.String())
	}
	cr := &kube.SandboxRun{}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "sbx-x1"}, cr); err != nil {
		t.Fatalf("CR missing: %v", err)
	}
}

// TestSandboxGatewaySecretUpsert covers the create-then-update secret path
// and the cross-owner refusal: a retry for the SAME CR updates its token; a
// different sandbox's secretName is refused instead of rotated (one
// workspace's author must not rotate another sandbox's lease).
func TestSandboxGatewaySecretUpsert(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	g := NewGateway(cl)
	ctx := context.Background()
	if err := g.WriteSandboxLeaseSecret(ctx, "wp-sbx-up-lease", "sbx-up", "one"); err != nil {
		t.Fatal(err)
	}
	if err := g.WriteSandboxLeaseSecret(ctx, "wp-sbx-up-lease", "sbx-up", "two"); err != nil {
		t.Fatal(err)
	}
	s := &corev1.Secret{}
	if err := cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "wp-sbx-up-lease"}, s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data["token"]) != "two" {
		t.Fatalf("token after upsert: %q", s.Data["token"])
	}
	if err := g.WriteSandboxLeaseSecret(ctx, "wp-sbx-up-lease", "sbx-other", "three"); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("cross-owner write = %v, want ErrLeaseConflict", err)
	}
	if err := cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "wp-sbx-up-lease"}, s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data["token"]) != "two" {
		t.Fatalf("cross-owner write rotated the lease: %q", s.Data["token"])
	}
}

// TestSandboxProvisionLeaseConflict drives the cross-owner attack through
// the route: a second provision naming a live sandbox's lease secret is
// refused — since the lease name is pinned to the CR, the foreign name dies
// at validation (422) before any Secret write — and the victim's token
// stands. The gateway-layer owner-marker 409 itself stays covered by
// TestSandboxGatewaySecretUpsert.
func TestSandboxProvisionLeaseConflict(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()

	if w := h.do(t, http.MethodPost, "/v1/sandboxes",
		provisionBody(sandboxCRMap(h.ws.Name, "sbx-x1", sandboxTestDef), "wfp_sbx_lease_synthetic_aaaaaaaaaaaaaaaa"), h.author); w.Code != http.StatusCreated {
		t.Fatalf("first provision: %d %s", w.Code, w.Body.String())
	}
	cr2 := sandboxCRMap(h.ws.Name, "sbx-x2", sandboxTestDef)
	cr2["spec"].(map[string]any)["gatewayLease"] = map[string]any{"secretName": "wp-sbx-x1-lease"}
	w := h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(cr2, "wfp_sbx_lease_synthetic_bbbbbbbbbbbbbbbb"), h.author)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("lease conflict: %d %s", w.Code, w.Body.String())
	}
	secret := &corev1.Secret{}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "wp-sbx-x1-lease"}, secret); err != nil {
		t.Fatal(err)
	}
	if string(secret.Data["token"]) != "wfp_sbx_lease_synthetic_aaaaaaaaaaaaaaaa" {
		t.Fatalf("victim lease rotated: %q", secret.Data["token"])
	}
}

// TestSandboxReleaseDigestAnnotation covers the C9 carrier annotation: a
// valid sha256 digest is accepted and persisted; malformed digests and
// unknown annotations are refused by the allowlist.
func TestSandboxReleaseDigestAnnotation(t *testing.T) {
	h := sandboxSetup(t)
	ctx := context.Background()
	digest := "sha256:" + strings.Repeat("0123456789abcdef", 4)

	cr := sandboxCRMap(h.ws.Name, "sbx-release-digest", sandboxTestDef)
	cr["metadata"].(map[string]any)["annotations"] = map[string]string{
		kube.AnnSandbox: "true", kube.AnnReleaseDigest: digest,
	}
	w := h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(cr, sandboxTestToken), h.author)
	if w.Code != http.StatusCreated {
		t.Fatalf("valid release digest: %d %s", w.Code, w.Body.String())
	}
	written := &kube.SandboxRun{}
	if err := h.cl.Get(ctx, types.NamespacedName{Namespace: kube.SandboxSystemNamespace, Name: "sbx-release-digest"}, written); err != nil {
		t.Fatal(err)
	}
	if got := written.Annotations[kube.AnnReleaseDigest]; got != digest {
		t.Fatalf("release digest annotation = %q, want %q", got, digest)
	}

	for _, bad := range []string{
		"sha256:xyz",
		"sha512:" + strings.Repeat("a", 64),
		"sha256:" + strings.Repeat("A", 64),
	} {
		cr := sandboxCRMap(h.ws.Name, "sbx-release-bad", sandboxTestDef)
		cr["metadata"].(map[string]any)["annotations"] = map[string]string{
			kube.AnnSandbox: "true", kube.AnnReleaseDigest: bad,
		}
		w := h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(cr, sandboxTestToken), h.author)
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("bad release digest %q: %d %s", bad, w.Code, w.Body.String())
		}
	}

	cr = sandboxCRMap(h.ws.Name, "sbx-release-extra", sandboxTestDef)
	cr["metadata"].(map[string]any)["annotations"] = map[string]string{
		kube.AnnSandbox: "true", "unexpected.example/key": "value",
	}
	w = h.do(t, http.MethodPost, "/v1/sandboxes", provisionBody(cr, sandboxTestToken), h.author)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown annotation: %d %s", w.Code, w.Body.String())
	}
}

// TestSandboxGatewayNoKube pins the dev-without-cluster degradation.
func TestSandboxGatewayNoKube(t *testing.T) {
	g := NewGateway(nil)
	if _, err := g.GetSandboxRun(context.Background(), "sbx-x"); !errors.Is(err, ErrNoKube) {
		t.Errorf("nil client get = %v, want ErrNoKube", err)
	}
	if err := g.CreateSandboxRun(context.Background(), &kube.SandboxRun{}); !errors.Is(err, ErrNoKube) {
		t.Errorf("nil client create = %v, want ErrNoKube", err)
	}
	if err := g.DeleteSandboxRun(context.Background(), "sbx-x"); !errors.Is(err, ErrNoKube) {
		t.Errorf("nil client delete = %v, want ErrNoKube", err)
	}
	if err := g.WriteSandboxLeaseSecret(context.Background(), "wp-sbx-x", "sbx-x", "t"); !errors.Is(err, ErrNoKube) {
		t.Errorf("nil client secret = %v, want ErrNoKube", err)
	}
}
