package core

// F4 deploy-orchestration drill (design-core §6.4): Registry §7.1
// resolution, policy-pending refusal, the advisory Gate
// pre-check (deny → no CR write + ruleIds; unavailable → proceed to
// admission), and the 201 verification report. Real store (testcontainers
// PG) for workspace/project/binding fixtures; spokes and the cluster are
// fakes. Skipped when docker is unreachable.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go/modules/postgres"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

var f4State struct {
	sync.Mutex
	st       *store.Store
	startErr error
	fatalErr error
	done     bool
}

func f4Store(t *testing.T) *store.Store {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: skipped with -short")
	}
	f4State.Lock()
	defer f4State.Unlock()
	if !f4State.done {
		f4State.done = true
		f4State.st, f4State.startErr, f4State.fatalErr = startF4PG()
	}
	switch {
	case f4State.fatalErr != nil:
		t.Fatalf("f4 postgres: %v", f4State.fatalErr)
	case f4State.startErr != nil:
		t.Skipf("postgres testcontainer unavailable: %v", f4State.startErr)
	}
	return f4State.st
}

func startF4PG() (st *store.Store, startErr, fatalErr error) {
	// Same local fallback as the store harness (internal/store/pg_test.go):
	// WEFTPLANE_TEST_PG_DSN replaces the testcontainer where its reaper
	// cannot start. Unset in CI.
	if dsn := os.Getenv("WEFTPLANE_TEST_PG_DSN"); dsn != "" {
		st, err := store.New(context.Background(), dsn)
		if err != nil {
			return nil, fmt.Errorf("external dsn connect: %w", err), nil
		}
		if err := st.Migrate(context.Background()); err != nil {
			return nil, nil, fmt.Errorf("external dsn migrate: %w", err)
		}
		return st, nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pgc, err := postgres.Run(ctx, "postgres:17-alpine",
		postgres.WithDatabase("weftplane_test"),
		postgres.WithUsername("weft"),
		postgres.WithPassword("weft"),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		return nil, fmt.Errorf("container start: %w", err), nil
	}
	dsn, err := pgc.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return nil, nil, fmt.Errorf("container dsn: %w", err)
	}
	st, err = store.New(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	if err := st.Migrate(ctx); err != nil {
		return nil, nil, fmt.Errorf("migrate: %w", err)
	}
	return st, nil, nil
}

// f4Fixture provisions workspace + project + a deployer binding for a
// fresh user, and wires a Server over fake spokes/cluster.
type f4Fixture struct {
	s       *Server
	ws      store.Workspace
	proj    store.Project
	userID  string
	regHost string
}

// fakeRegistry serves /v1/resolve + verification. policyState picks the
// S-reg-1.1 state; "down" takes the whole registry offline.
func fakeRegistry(t *testing.T, policyState string) *spoke.Registry {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if policyState == "down" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if policyState == "notfound" { // a definite answer, not an outage
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"type":"not-found","title":"artifact not found"}`))
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/verification"):
			_, _ = w.Write([]byte(`{"cosign":{"status":"verified"}}`))
		case r.URL.Path == "/v1/resolve":
			_, _ = w.Write([]byte(fmt.Sprintf(
				`{"artifactId":"0192-art","versionId":"0192-ver","version":"1.2.3",`+
					`"digest":"sha256:%064d","repo":"ghcr.io/acme/agents/sre","policyState":%q}`,
				7, policyState)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	reg, err := spoke.NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// fakeGate serves the advisory eval. decision "" takes Gate offline.
func fakeGate(t *testing.T, decision string, ruleIDs ...string) *spoke.Gate {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if decision == "" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		ids, _ := json.Marshal(ruleIDs)
		_, _ = w.Write([]byte(fmt.Sprintf(
			`{"decision":%q,"decisionId":"0192-decision","ruleIds":%s,"policySetHash":"sha256:ps"}`,
			decision, ids)))
	}))
	t.Cleanup(srv.Close)
	g, err := spoke.NewGate(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func newF4Server(t *testing.T) *f4Fixture {
	t.Helper()
	st := f4Store(t)
	ctx := context.Background()

	userID := store.UUIDv7()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("f4-ws"), "F4 WS", "user", "", "req_f4", nil, nil, &audit)
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	ns := uniqueName("f4-ns")
	projName := uniqueName("f4-proj")
	projID := store.UUIDv7()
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
	// A binding write bumps the stamp; the raw insert above bypasses
	// the store path, so mirror the bump for the snapshot cache + audit.
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatalf("bump rbac version: %v", err)
	}

	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	s := &Server{
		st:       st,
		idem:     st,
		bindings: rbac.NewSnapshotCache(st, time.Second),
		gateway:  NewGateway(cl),
		policy:   NewPolicyWatch(cl, nil, true), // override: policy open
		registry: fakeRegistry(t, "clear"),
		gate:     fakeGate(t, "allow"),

		admissionPrincipal: "system:serviceaccount:f4-ns:weftplane-core",
		log:                nil,
	}
	return &f4Fixture{s: s, ws: ws, proj: store.Project{ID: projID, Name: projName, Namespace: ns}, userID: userID}
}

func f4Request(t *testing.T, f *f4Fixture, artifact map[string]any) *http.Request {
	t.Helper()
	return f4RequestWithTarget(t, f, artifact, map[string]any{"replicas": 2})
}

func f4RequestWithTarget(t *testing.T, f *f4Fixture, artifact, target map[string]any) *http.Request {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"project":  f.proj.Name,
		"name":     "sre",
		"artifact": artifact,
		"target":   target,
	})
	r := httptest.NewRequest(http.MethodPost, "/v1/workspaces/"+f.ws.Name+"/releases", strings.NewReader(string(body)))
	r.SetPathValue("workspace", f.ws.Name)
	return r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: f.userID}))
}

func TestF4ResolvePrecheckAllow(t *testing.T) {
	f := newF4Server(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Artifact map[string]any `json:"artifact"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Artifact["digest"] != fmt.Sprintf("sha256:%064d", 7) {
		t.Errorf("digest not resolved: %v", out.Artifact)
	}
	if out.Artifact["repository"] != "ghcr.io/acme/agents/sre" {
		t.Errorf("repository not resolved: %v", out.Artifact)
	}
	ver, ok := out.Artifact["verification"].(map[string]any)
	if !ok || ver["policyState"] != "clear" || ver["cosignStatus"] != "verified" || ver["decisionId"] != "0192-decision" {
		t.Errorf("verification report wrong: %v", out.Artifact["verification"])
	}

	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatalf("CR not written: %v", err)
	}
	if rel.Annotations[kube.AnnDigest] != out.Artifact["digest"] {
		t.Errorf("digest annotation wrong: %v", rel.Annotations)
	}
	if rel.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Errorf("decision-id annotation missing: %v", rel.Annotations)
	}
	if rel.Annotations[kube.AnnWorkspace] != f.ws.ID {
		t.Errorf("workspace marker = %q, want %q", rel.Annotations[kube.AnnWorkspace], f.ws.ID)
	}
}

func TestF4DeployTargetClusterRejected(t *testing.T) {
	f := newF4Server(t)
	artifact := map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}
	for _, cluster := range []string{"mgmt", " mgmt ", "   "} {
		w := httptest.NewRecorder()
		f.s.handleReleaseCreate(w, f4RequestWithTarget(t, f, artifact,
			map[string]any{"cluster": cluster, "replicas": 2}))
		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("cluster %q status %d, want 422: %s", cluster, w.Code, w.Body.String())
		}
		var p struct {
			Type   string `json:"type"`
			Title  string `json:"title"`
			Status int    `json:"status"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		if p.Type != httpx.ProblemBase+"validation-failed" || p.Status != http.StatusUnprocessableEntity ||
			p.Title != "target.cluster routing is not supported by Core; create the AgentFleet separately" {
			t.Errorf("cluster %q problem = %+v", cluster, p)
		}
		if _, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre"); !errors.Is(err, ErrCRNotFound) {
			t.Errorf("cluster %q wrote a release: %v", cluster, err)
		}
		var audits int
		if err := f.s.st.Pool.QueryRow(context.Background(),
			`select count(*) from events.audit_log where action='release.create' and resource_id=$1`,
			f.proj.Namespace+"/sre").Scan(&audits); err != nil {
			t.Fatal(err)
		}
		if audits != 0 {
			t.Errorf("cluster %q wrote %d release.create audit rows", cluster, audits)
		}
	}

	// Empty target.cluster stays on the project-namespace AgentRelease path.
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4RequestWithTarget(t, f, artifact,
		map[string]any{"cluster": "", "replicas": 2}))
	if w.Code != http.StatusCreated {
		t.Fatalf("empty cluster status %d: %s", w.Code, w.Body.String())
	}
	if _, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre"); err != nil {
		t.Fatalf("empty cluster release not written: %v", err)
	}
}

func TestF4ReleaseWorkspaceMarkerStampedAndAuthoritative(t *testing.T) {
	f := newF4Server(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("create status %d: %s", w.Code, w.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Annotations[kube.AnnWorkspace] != f.ws.ID {
		t.Fatalf("created marker = %q, want %q", rel.Annotations[kube.AnnWorkspace], f.ws.ID)
	}

	// A forged marker must not survive an in-place upsert.
	rel.Annotations[kube.AnnWorkspace] = store.UUIDv7()
	if err := f.s.gateway.UpdateRelease(context.Background(), rel); err != nil {
		t.Fatal(err)
	}
	f.s.registry = fakeRegistry(t, "down")
	pin := map[string]any{
		"type": "agent", "name": "sre",
		"digest":     fmt.Sprintf("sha256:%064d", 7),
		"repository": "ghcr.io/acme/agents/sre",
	}
	w = httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, pin))
	if w.Code != http.StatusCreated {
		t.Fatalf("upsert status %d: %s", w.Code, w.Body.String())
	}
	rel, err = f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Annotations[kube.AnnWorkspace] != f.ws.ID {
		t.Fatalf("upsert marker = %q, want %q", rel.Annotations[kube.AnnWorkspace], f.ws.ID)
	}

	// And a forged marker must not survive a pin-move replacement.
	rel.Annotations[kube.AnnWorkspace] = store.UUIDv7()
	if err := f.s.gateway.UpdateRelease(context.Background(), rel); err != nil {
		t.Fatal(err)
	}
	pin["digest"] = fmt.Sprintf("sha256:%064d", 9)
	w = httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, pin))
	if w.Code != http.StatusCreated {
		t.Fatalf("replace status %d: %s", w.Code, w.Body.String())
	}
	rel, err = f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Annotations[kube.AnnWorkspace] != f.ws.ID {
		t.Fatalf("replace marker = %q, want %q", rel.Annotations[kube.AnnWorkspace], f.ws.ID)
	}
}

// #12: the operator resolves spec.definitionRef (RenderFailed without
// it), so an agent deploy must name the overlay after the artifact; the
// operator contract has no other adapter field core omits (Runtime.Adapter
// is populated with its kagent default). The artifact name differs from
// the release name on purpose: a regression sourcing req.Name must fail.
func TestF4DeployPopulatesDefinitionRef(t *testing.T) {
	f := newF4Server(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre-agent", "version": "1.2.3"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Spec.DefinitionRef == nil || rel.Spec.DefinitionRef.Name != "sre-agent" {
		t.Errorf("agent deploy definitionRef = %+v, want name sre-agent", rel.Spec.DefinitionRef)
	}
	if rel.Spec.Runtime.Adapter != "kagent" {
		t.Errorf("adapter default not applied: %q", rel.Spec.Runtime.Adapter)
	}

	// Non-agent artifacts have no AgentDefinition overlay to name. Under
	// C-3 a type=mcp deploy writes an MCPArtifact CR — never an
	// AgentRelease — so the overlay question is moot there; skill/prompt
	// stay on this path and must not carry a stale/absent overlay.
	f2 := newF4Server(t)
	w2 := httptest.NewRecorder()
	f2.s.handleReleaseCreate(w2, f4Request(t, f2, map[string]any{"type": "skill", "name": "sre-skill", "version": "1.2.3"}))
	if w2.Code != http.StatusCreated {
		t.Fatalf("skill deploy status %d: %s", w2.Code, w2.Body.String())
	}
	rel2, err := f2.s.gateway.GetRelease(context.Background(), f2.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if rel2.Spec.DefinitionRef != nil {
		t.Errorf("skill deploy must not carry a definition overlay: %+v", rel2.Spec.DefinitionRef)
	}
}

// Ledger ruling 2026-11-20: the eval is an admission simulation — under
// the SA that writes the CR, never the HTTP caller's UUID (unresolvable
// in iam.k8s_identity_mappings once the endpoint is reachable → hard 422
// on every HTTP-channel deploy). Body Username and the Actor-Id
// both present the admission principal; the channel's other context
// (request id, resolved workspace) still rides the hop.
func TestF4EvalPrincipalFromChannel(t *testing.T) {
	f := newF4Server(t)
	var gotHeader http.Header
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"decision":"allow","decisionId":"0192-decision","ruleIds":[],"policySetHash":"sha256:ps"}`))
	}))
	t.Cleanup(srv.Close)
	g, err := spoke.NewGate(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.s.gate = g
	w := httptest.NewRecorder()
	httpReq := f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"})
	httpx.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.s.handleReleaseCreate(w, r) // the middleware installs the request id
	})).ServeHTTP(w, httpReq)
	if w.Code != http.StatusCreated {
		t.Fatalf("simulated-eval deploy must not 422, got %d: %s", w.Code, w.Body.String())
	}
	if gotHeader.Get("X-Weftplane-Actor-Id") != f.s.admissionPrincipal {
		t.Fatalf("actor id is not the admission principal: %v", gotHeader)
	}
	if gotHeader.Get("X-Weftplane-Actor-Type") != "service" {
		t.Fatalf("actor type is not the service self-identity: %v", gotHeader)
	}
	if gotHeader.Get("X-Weftplane-Workspace-Id") != f.ws.ID {
		t.Fatalf("workspace not forwarded: %v", gotHeader)
	}
	if !strings.HasPrefix(gotHeader.Get("X-Request-Id"), "req_") {
		t.Fatalf("context headers incomplete: %v", gotHeader)
	}
	var req struct {
		Username string `json:"username"`
	}
	if err := json.Unmarshal(gotBody, &req); err != nil || req.Username != f.s.admissionPrincipal {
		t.Fatalf("eval body principal is not the admission principal: %q (%v)", req.Username, err)
	}
}

// Without a derivable admission principal the eval must not run at all —
// an eval under a principal admission would never see denies every
// HTTP-channel deploy. Advisory surface degrades to warn+proceed.
func TestF4EvalSkippedWithoutAdmissionPrincipal(t *testing.T) {
	f := newF4Server(t)
	f.s.admissionPrincipal = ""
	calls := 0
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		_, _ = w.Write([]byte(`{"decision":"deny","decisionId":"0192-decision","ruleIds":["x"],"policySetHash":"sha256:ps"}`))
	}))
	t.Cleanup(srv.Close)
	g, err := spoke.NewGate(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.s.gate = g

	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("skipped eval must proceed to the CR write, got %d: %s", w.Code, w.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Errorf("eval called %d times with no admission principal", calls)
	}
}

// captureEvalGate returns a fake Gate recording the last eval request.
func captureEvalGate(t *testing.T) (*spoke.Gate, func() (http.Header, []byte)) {
	t.Helper()
	var mu sync.Mutex
	var hdr http.Header
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hdr, body = r.Header.Clone(), b
		mu.Unlock()
		_, _ = w.Write([]byte(`{"decision":"allow","decisionId":"0192-decision","ruleIds":[],"policySetHash":"sha256:ps"}`))
	}))
	t.Cleanup(srv.Close)
	g, err := spoke.NewGate(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return g, func() (http.Header, []byte) { mu.Lock(); defer mu.Unlock(); return hdr, body }
}

// Bug 3 (2026-11-20): the eval is faithful only if gate sees what the
// webhook sees — the FULL CR (metadata carries the canonical pin
// annotation the digest-pinned baseline probes) and the spec digest
// admission would probe. The old bare-spec object denied
// gate.baseline.digest-pinned on every digest-pinned deploy.
func TestF4EvalCarriesFullCRPin(t *testing.T) {
	f := newF4Server(t)
	g, last := captureEvalGate(t)
	f.s.gate = g

	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}

	var req struct {
		SpecDigest string          `json:"specDigest"`
		Object     json.RawMessage `json:"object"`
	}
	_, body := last()
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("sha256:%064d", 7)
	if req.SpecDigest != want {
		t.Errorf("specDigest = %q, want the resolved artifact digest", req.SpecDigest)
	}
	var cr struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			Artifact struct {
				Digest string `json:"digest"`
			} `json:"artifact"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(req.Object, &cr); err != nil {
		t.Fatal(err)
	}
	if cr.Spec.Artifact.Digest != want {
		t.Errorf("eval object spec.artifact.digest = %q", cr.Spec.Artifact.Digest)
	}
	if cr.Metadata.Annotations[kube.AnnDigest] != want {
		t.Errorf("eval object metadata pin = %q, want %q", cr.Metadata.Annotations[kube.AnnDigest], want)
	}
}

// The mirror holds for the caller-pinned posture too: a digest supplied
// by the caller (resolve unavailable) rides both the pin annotation and
// SpecDigest unchanged — never a fabricated or stale pin.
func TestF4EvalMirrorsCallerPinnedDigest(t *testing.T) {
	f := newF4Server(t)
	f.s.registry = fakeRegistry(t, "down")
	g, last := captureEvalGate(t)
	f.s.gate = g

	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{
		"type": "agent", "name": "sre",
		"digest":     fmt.Sprintf("sha256:%064d", 9),
		"repository": "ghcr.io/acme/agents/sre",
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("pinned deploy must proceed with the registry down, got %d: %s", w.Code, w.Body.String())
	}

	var req struct {
		SpecDigest string          `json:"specDigest"`
		Object     json.RawMessage `json:"object"`
	}
	_, body := last()
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("sha256:%064d", 9)
	if req.SpecDigest != want {
		t.Errorf("specDigest = %q, want the caller's pin", req.SpecDigest)
	}
	var cr struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(req.Object, &cr); err != nil {
		t.Fatal(err)
	}
	if cr.Metadata.Annotations[kube.AnnDigest] != want {
		t.Errorf("eval object metadata pin = %q, want %q", cr.Metadata.Annotations[kube.AnnDigest], want)
	}
}

// Bug 4 (§5.2 rule 4 + operator §6.3): a re-deploy that moves the artifact
// pin replaces the AgentRelease object — the CRD makes spec.artifact
// immutable, so an in-place spec mutation is a 500. Replacement keeps one CR
// per logical name, retains the superseded pin in the Core-owned history
// annotation (rendered as Release.history, the timeline source), and the eval
// simulates the CREATE admission the webhook will actually see (a fresh
// generation, so an approval bound to the old bytes cannot cover it).
func TestF4ReDeployReplacesMovedPin(t *testing.T) {
	f := newF4Server(t)
	g, last := captureEvalGate(t)
	f.s.gate = g

	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("first deploy status %d: %s", w.Code, w.Body.String())
	}

	// Caller metadata set via PATCH must survive the replacement.
	first, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if first.Labels == nil {
		first.Labels = map[string]string{}
	}
	first.Labels["team"] = "sre"
	if first.Annotations == nil {
		first.Annotations = map[string]string{}
	}
	first.Annotations["example.com/owner"] = "alice"
	if err := f.s.gateway.UpdateRelease(context.Background(), first); err != nil {
		t.Fatal(err)
	}

	// Second deploy with a caller-pinned digest (registry down → the §6.4
	// defer): a different pin for the same release name.
	f.s.registry = fakeRegistry(t, "down")
	w2 := httptest.NewRecorder()
	f.s.handleReleaseCreate(w2, f4Request(t, f, map[string]any{
		"type": "agent", "name": "sre",
		"digest":     fmt.Sprintf("sha256:%064d", 9),
		"repository": "ghcr.io/acme/agents/sre",
	}))
	if w2.Code != http.StatusCreated {
		t.Fatalf("re-deploy must succeed, got %d: %s", w2.Code, w2.Body.String())
	}

	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	items, err := f.s.gateway.ListReleases(context.Background(), f.proj.Namespace)
	if err != nil || len(items) != 1 {
		t.Fatalf("list after re-deploy: %v (%d items)", err, len(items))
	}
	want9 := fmt.Sprintf("sha256:%064d", 9)
	want7 := fmt.Sprintf("sha256:%064d", 7)
	if rel.Spec.Artifact.Digest != want9 || rel.Annotations[kube.AnnDigest] != want9 {
		t.Errorf("re-deploy pin = %q/%q, want the new digest", rel.Spec.Artifact.Digest, rel.Annotations[kube.AnnDigest])
	}
	if rel.Labels["team"] != "sre" || rel.Annotations["example.com/owner"] != "alice" {
		t.Errorf("caller metadata dropped by replacement: labels=%v annotations=%v", rel.Labels, rel.Annotations)
	}
	if rel.Annotations[kube.AnnWorkspace] != f.ws.ID {
		t.Errorf("workspace marker = %q, want %q", rel.Annotations[kube.AnnWorkspace], f.ws.ID)
	}
	var hist []artifactHistoryEntry
	if ann := rel.Annotations[AnnArtifactHistory]; ann == "" {
		t.Fatal("history annotation missing after re-deploy")
	} else if err := json.Unmarshal([]byte(ann), &hist); err != nil {
		t.Fatalf("history annotation not json: %v", err)
	}
	if len(hist) != 1 || hist[0].Digest != want7 || hist[0].Repository != "ghcr.io/acme/agents/sre" ||
		hist[0].Type != "agent" || hist[0].Name != "sre" {
		t.Errorf("history entry wrong: %+v", hist)
	}

	// The replacement eval is the admission the webhook will see: Operation
	// CREATE, the new digest on SpecDigest and the pin annotation, the
	// superseded pin already recorded in the object.
	var req struct {
		Operation  string          `json:"operation"`
		SpecDigest string          `json:"specDigest"`
		Object     json.RawMessage `json:"object"`
	}
	_, body := last()
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	if req.Operation != "CREATE" {
		t.Errorf("replacement eval operation = %q, want CREATE", req.Operation)
	}
	if req.SpecDigest != want9 {
		t.Errorf("replacement eval specDigest = %q, want the new pin", req.SpecDigest)
	}
	var cr struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(req.Object, &cr); err != nil {
		t.Fatal(err)
	}
	if cr.Metadata.Annotations[kube.AnnDigest] != want9 {
		t.Errorf("replacement eval object pin = %q", cr.Metadata.Annotations[kube.AnnDigest])
	}

	// The 201 renders the retained prior digest (the timeline source).
	var out struct {
		History []artifactHistoryEntry `json:"history"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.History) != 1 || out.History[0].Digest != want7 {
		t.Errorf("response history = %+v, want the superseded pin", out.History)
	}
}

// A type switch must not leave the previous artifact's AgentDefinition
// overlay behind — the operator renders DefinitionRef, and a stale one
// points the release at a foreign agent.
func TestF4ReDeployTypeSwitchClearsDefinitionRef(t *testing.T) {
	f := newF4Server(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre-agent", "version": "1.2.3"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("first deploy status %d: %s", w.Code, w.Body.String())
	}

	f.s.registry = fakeRegistry(t, "down")
	w2 := httptest.NewRecorder()
	// C-3: type=mcp no longer rides this path (it writes an MCPArtifact CR
	// — TestMCPDeployRedeployUpdatesSpec); the in-place overlay clear is
	// exercised by the skill switch, which stays on the release path.
	f.s.handleReleaseCreate(w2, f4Request(t, f, map[string]any{
		"type": "skill", "name": "sre-skill",
		"digest":     fmt.Sprintf("sha256:%064d", 9),
		"repository": "ghcr.io/acme/mcp/sre",
	}))
	if w2.Code != http.StatusCreated {
		t.Fatalf("re-deploy status %d: %s", w2.Code, w2.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Spec.DefinitionRef != nil {
		t.Errorf("skill re-deploy keeps a stale overlay: %+v", rel.Spec.DefinitionRef)
	}
	if rel.Annotations[AnnArtifactType] != "skill" || rel.Annotations[AnnArtifactName] != "sre-skill" {
		t.Errorf("artifact annotations not updated: %v", rel.Annotations)
	}
}

// C-4: a re-deploy that skips the pre-check (gate unavailable) must
// not leave the parked decision's annotation standing on the upserted CR.
func TestF4RedeployPrecheckSkipClearsStaleDecision(t *testing.T) {
	f := newF4Server(t)
	f.s.gate = fakeGate(t, "require-approval")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("park status %d: %s", w.Code, w.Body.String())
	}
	parked, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if parked.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Fatalf("parked annotation missing: %v", parked.Annotations)
	}

	f.s.gate = fakeGate(t, "") // down: pre-check skipped, proceed to update
	w2 := httptest.NewRecorder()
	f.s.handleReleaseCreate(w2, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "2.0.0"}))
	if w2.Code != http.StatusCreated {
		t.Fatalf("redeploy status %d: %s", w2.Code, w2.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if _, stale := rel.Annotations[kube.AnnDecisionID]; stale {
		t.Errorf("stale decision annotation survived the supersede: %v", rel.Annotations)
	}
}

func TestF4ResolveNotFoundRefused(t *testing.T) {
	f := newF4Server(t)
	f.s.registry = fakeRegistry(t, "notfound")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "unpinned") {
		t.Fatalf("want 422 unpinned, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre"); err == nil {
		t.Error("a 404 resolve answer must not write a CR (M-core-1 a)")
	}

	// Even a caller-pinned release must not ride a definite "no" into
	// admission — resolution is authoritative.
	w2 := httptest.NewRecorder()
	f.s.handleReleaseCreate(w2, f4Request(t, f, map[string]any{
		"type": "agent", "name": "sre",
		"digest":     fmt.Sprintf("sha256:%064d", 7),
		"repository": "ghcr.io/acme/agents/sre",
	}))
	if w2.Code != http.StatusUnprocessableEntity {
		t.Fatalf("pinned caller with a 404 answer: want 422, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestF4PolicyPendingRefused(t *testing.T) {
	f := newF4Server(t)
	f.s.registry = fakeRegistry(t, "pending")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "policy-pending") {
		t.Fatalf("want 422 policy-pending, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre"); err == nil {
		t.Error("no CR may be written for a policy-pending artifact (S-core-1.1)")
	}
}

func TestF4PrecheckDenyNoCR(t *testing.T) {
	f := newF4Server(t)
	f.s.gate = fakeGate(t, "deny", "gate.signing.require-cosign")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "policy-denied") {
		t.Fatalf("want 422 policy-denied, got %d: %s", w.Code, w.Body.String())
	}
	var problem struct {
		RuleIDs []string `json:"ruleIds"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil || len(problem.RuleIDs) != 1 ||
		problem.RuleIDs[0] != "gate.signing.require-cosign" {
		t.Errorf("ruleIds missing: %s", w.Body.String())
	}
	if _, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre"); err == nil {
		t.Error("a pre-check deny must skip the CR write (§6.4)")
	}
}

func TestF4SpokesUnavailableProceedsOnPinned(t *testing.T) {
	// §6.4: an unavailable pre-check never blocks the write; with the
	// digest pre-pinned (and repository from the test seam) the CR goes out
	// and admission — not the pre-check — decides.
	f := newF4Server(t)
	f.s.registry = fakeRegistry(t, "down")
	f.s.gate = fakeGate(t, "")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{
		"type": "agent", "name": "sre", "digest": fmt.Sprintf("sha256:%064d", 9),
		"repository": "ghcr.io/acme/agents/sre",
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("pinned deploy must proceed on unavailable spokes, got %d: %s", w.Code, w.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Annotations[kube.AnnDecisionID] != "" {
		t.Errorf("no decision id when spokes are down: %v", rel.Annotations)
	}
}

func TestF4UnresolvableRefused(t *testing.T) {
	// No digest and no resolvable selector (registry down): 422 unpinned —
	// the frozen CRD requires digest+repository.
	f := newF4Server(t)
	f.s.registry = fakeRegistry(t, "down")
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))

	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "unpinned") {
		t.Fatalf("want 422 unpinned, got %d: %s", w.Code, w.Body.String())
	}
}

var _ = metav1.ObjectMeta{} // keep import stable when fixtures shrink

// uniqueName mirrors store/pg_test.go's collision-free names (not
// importable from that package's test file).
func uniqueName(prefix string) string {
	return prefix + "-" + strings.ReplaceAll(store.UUIDv7(), "-", "")[:20]
}

func TestF4AuditRuleSnapshot(t *testing.T) {
	// Residual rule text: the write-ahead decision row carries the
	// rule text the decision was made under — the target-matching bindings
	// at the rbac_version read for authorize.
	f := newF4Server(t)
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var payload string
	if err := f.s.st.Pool.QueryRow(context.Background(),
		`select payload::text from events.audit_log
		  where action = 'release.create' and resource_id = $1 order by id desc limit 1`,
		f.proj.Namespace+"/sre").Scan(&payload); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	var doc struct {
		Project string `json:"project"`
		RBAC    struct {
			Version   int64  `json:"version"`
			Action    string `json:"action"`
			Truncated bool   `json:"truncated"`
			Bindings  []struct {
				Scope        string  `json:"scope"`
				RoleName     *string `json:"roleName"`
				BuiltinAllow *bool   `json:"builtinAllow"`
			} `json:"bindings"`
		} `json:"rbac"`
	}
	if err := json.Unmarshal([]byte(payload), &doc); err != nil {
		t.Fatalf("payload not json: %v (%s)", err, payload)
	}
	if doc.Project != f.proj.Name {
		t.Fatalf("base payload mangled by the merge: %s", payload)
	}
	if doc.RBAC.Version == 0 || doc.RBAC.Action != "release.write" || doc.RBAC.Truncated {
		t.Fatalf("snapshot header wrong: %s", payload)
	}
	if len(doc.RBAC.Bindings) != 1 || doc.RBAC.Bindings[0].Scope != "workspace" ||
		doc.RBAC.Bindings[0].RoleName == nil || *doc.RBAC.Bindings[0].RoleName != "deployer" ||
		doc.RBAC.Bindings[0].BuiltinAllow == nil || !*doc.RBAC.Bindings[0].BuiltinAllow {
		t.Fatalf("snapshot bindings wrong: %s", payload)
	}
}

// TestUpsertReleaseHistoryCap pins the annotation budget: an overflowing
// history is trimmed from the OLDEST side, the superseded pin this upsert
// appends survives as the newest entry, and the written annotation leaves
// the reserved headroom under the k8s total-annotation limit (an
// unbounded history would brick the optimistic-concurrency Update).
func TestUpsertReleaseHistoryCap(t *testing.T) {
	var s Server
	pad := strings.Repeat("r", 4096)
	existing := &kube.AgentRelease{
		Spec: kube.AgentReleaseSpec{Artifact: kube.ArtifactRef{Digest: "sha256:superseded", Repository: "repo", Version: "v1"}},
	}
	hist := make([]artifactHistoryEntry, 0, 200)
	for i := 0; i < 200; i++ {
		hist = append(hist, artifactHistoryEntry{
			Digest:     fmt.Sprintf("sha256:%04d-%s", i, pad),
			Repository: pad, Version: pad, Type: "agent", Name: pad,
			Revision:   int64(i),
			RecordedAt: "2026-01-01T00:00:00Z",
		})
	}
	raw, err := json.Marshal(hist)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= maxHistoryAnnotationBytes {
		t.Fatalf("fixture history only %d bytes; pad the entries harder", len(raw))
	}
	existing.Annotations = map[string]string{AnnArtifactHistory: string(raw)}

	rel, err := s.upsertRelease(existing, deployRequest{}, store.UUIDv7())
	if err != nil {
		t.Fatal(err)
	}
	ann := rel.Annotations[AnnArtifactHistory]
	if len(ann)+annotationBudgetOverhead+annotationBudgetMargin > maxHistoryAnnotationBytes {
		t.Fatalf("history annotation %d bytes exceeds the budgeted bound %d",
			len(ann), maxHistoryAnnotationBytes-annotationBudgetOverhead-annotationBudgetMargin)
	}
	var kept []artifactHistoryEntry
	if err := json.Unmarshal([]byte(ann), &kept); err != nil {
		t.Fatalf("trimmed history: %v", err)
	}
	if len(kept) == 0 || len(kept) >= len(hist) {
		t.Fatalf("kept %d entries, want a strict non-empty trim of %d", len(kept), len(hist))
	}
	if last := kept[len(kept)-1]; last.Digest != "sha256:superseded" {
		t.Errorf("newest entry %q, want the superseded pin this upsert recorded", last.Digest)
	}
	if kept[0].Digest == "sha256:0000-"+pad {
		t.Errorf("oldest entry retained; trim must drop from the front")
	}
}

// TestUpsertReleaseHistoryBudgetReservesOtherAnnotations pins the TOTAL
// budget: a large foreign annotation shrinks the room the history may
// occupy, and the trim honors the shrunk budget instead of the 256KiB cap
// alone (a history sized to the cap beside a 100KiB pin would brick every
// subsequent Update with a permanent 500).
func TestUpsertReleaseHistoryBudgetReservesOtherAnnotations(t *testing.T) {
	var s Server
	pad := strings.Repeat("r", 4096)
	const foreignKey = "annotations.weftplane.io/provenance"
	foreign := strings.Repeat("p", 100*1024)
	existing := &kube.AgentRelease{
		Spec: kube.AgentReleaseSpec{Artifact: kube.ArtifactRef{Digest: "sha256:superseded", Repository: "repo", Version: "v1"}},
	}
	hist := make([]artifactHistoryEntry, 0, 200)
	for i := 0; i < 200; i++ {
		hist = append(hist, artifactHistoryEntry{
			Digest:     fmt.Sprintf("sha256:%04d-%s", i, pad),
			Repository: pad, Version: pad, Type: "agent", Name: pad,
			Revision:   int64(i),
			RecordedAt: "2026-01-01T00:00:00Z",
		})
	}
	raw, err := json.Marshal(hist)
	if err != nil {
		t.Fatal(err)
	}
	existing.Annotations = map[string]string{
		foreignKey:         foreign,
		AnnArtifactHistory: string(raw),
	}

	rel, err := s.upsertRelease(existing, deployRequest{}, store.UUIDv7())
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for k, v := range rel.Annotations {
		total += len(k) + len(v)
	}
	// The code reserves the decision-id key (park path stamps it after the
	// Update) — the pinned invariant includes that reservation.
	if total+len(kube.AnnDecisionID)+annotationBudgetOverhead+annotationBudgetMargin > maxHistoryAnnotationBytes {
		t.Fatalf("all annotations total %d bytes (+decision-id key); the trim must reserve headroom under the %d cap",
			total, maxHistoryAnnotationBytes-annotationBudgetOverhead-annotationBudgetMargin)
	}
	var kept []artifactHistoryEntry
	if err := json.Unmarshal([]byte(rel.Annotations[AnnArtifactHistory]), &kept); err != nil {
		t.Fatalf("trimmed history: %v", err)
	}
	if len(kept) == 0 || len(kept) >= len(hist) {
		t.Fatalf("kept %d entries, want a strict non-empty trim of %d", len(kept), len(hist))
	}
	if last := kept[len(kept)-1]; last.Digest != "sha256:superseded" {
		t.Errorf("newest entry %q, want the superseded pin this upsert recorded", last.Digest)
	}
}

// TestUpsertReleaseHistoryBudgetRefuses pins the floor: when the rest of
// the CR's metadata consumes nearly the whole budget, the deploy refuses
// with ErrHistoryBudgetExhausted and mutates NOTHING — the superseded pin
// is not pruned and the caller's object is left exactly as fetched.
func TestUpsertReleaseHistoryBudgetRefuses(t *testing.T) {
	var s Server
	const bloatKey = "annotations.weftplane.io/bloat"
	bloat := strings.Repeat("b", maxHistoryAnnotationBytes-annotationBudgetOverhead-annotationBudgetMargin-200)
	existing := &kube.AgentRelease{
		Spec: kube.AgentReleaseSpec{Artifact: kube.ArtifactRef{Digest: "sha256:superseded"}},
		Annotations: map[string]string{
			bloatKey:           bloat,
			AnnArtifactHistory: "[]",
		},
	}
	wantDigest, wantHistory := existing.Spec.Artifact.Digest, existing.Annotations[AnnArtifactHistory]

	if _, err := s.upsertRelease(existing, deployRequest{}, store.UUIDv7()); !errors.Is(err, ErrHistoryBudgetExhausted) {
		t.Fatalf("err %v, want ErrHistoryBudgetExhausted (budget leaves no room for even one entry)", err)
	}
	if existing.Spec.Artifact.Digest != wantDigest || existing.Annotations[AnnArtifactHistory] != wantHistory {
		t.Errorf("refused upsert mutated the caller's object: digest %q history %q",
			existing.Spec.Artifact.Digest, existing.Annotations[AnnArtifactHistory])
	}
}

// TestF4DeployArtifactFieldBounds pins the decode-time cap: an
// oversized version or repository is a 400 before any store or registry
// touch — one history entry can never exceed the 256KiB annotation cap,
// so the trim can never silently drop the just-appended superseded pin.
func TestF4DeployArtifactFieldBounds(t *testing.T) {
	f := newF4Server(t)
	for name, artifact := range map[string]map[string]any{
		"oversized-version": {"type": "agent", "name": "sre", "version": strings.Repeat("v", maxArtifactVersion+1)},
		"oversized-repo":    {"type": "agent", "name": "sre", "version": "1.2.3", "repository": strings.Repeat("r", maxArtifactRepository+1)},
	} {
		w := httptest.NewRecorder()
		f.s.handleReleaseCreate(w, f4Request(t, f, artifact))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s status %d, want 400", name, w.Code)
		}
	}
	// The boundary itself is accepted through decode (resolution may still
	// 4xx later, but never the field-bound 400).
	w := httptest.NewRecorder()
	f.s.handleReleaseCreate(w, f4Request(t, f, map[string]any{
		"type": "agent", "name": "sre", "version": strings.Repeat("v", maxArtifactVersion),
	}))
	if w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), "Invalid deploy request") {
		t.Errorf("at-bound version rejected as invalid deploy request: %d %s", w.Code, w.Body.String())
	}
}

// TestF4PrecheckRequireApprovalParks pins the §6.4 park seam: a
// require-approval decision is NOT a refusal — the CR write proceeds (the
// parked release IS the stored desired state) and the response is 202
// awaiting_approval naming the pending decision and rules. Resume is
// Gate's controller flipping the policy condition; core never enforces it.
func TestF4PrecheckRequireApprovalParks(t *testing.T) {
	f := newF4Server(t)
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
	if body.State != "awaiting_approval" || body.DecisionID != "0192-decision" ||
		len(body.RuleIDs) != 1 || body.RuleIDs[0] != "gate.deploy.require-approval" {
		t.Errorf("awaiting_approval body incomplete: %s", w.Body.String())
	}
	rel, err := f.s.gateway.GetRelease(context.Background(), f.proj.Namespace, "sre")
	if err != nil {
		t.Fatalf("parked deploy must write the CR: %v", err)
	}
	if rel.Annotations[kube.AnnDecisionID] != "0192-decision" {
		t.Errorf("decision-id annotation %q, want the pending decision", rel.Annotations[kube.AnnDecisionID])
	}
}
