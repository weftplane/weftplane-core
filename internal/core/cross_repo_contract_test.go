package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	agentsv1alpha1 "github.com/weftplane/weftplane-operator/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

func TestInlinePublishStageGateCommit(t *testing.T) {
	reg := &gapPublishRegistryState{}
	gate := &gapPublishGateState{}
	f := newGapPublishFixture(t, reg, gate)

	descriptor := "{\n  \"name\": \"sre\",\n  \"config\": {\"temperature\": 0.2}\n}"
	body := fmt.Sprintf(`{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":%s,"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","contentBase64":"aGVsbG8="}]},"labels":{"studio.draft":"d1"},"channels":["stable"],"expectedVersion":"1.2.3"}`, descriptor)
	idem := "inline-" + store.UUIDv7()
	path := "/v1/workspaces/" + f.ws.Name + "/publishes"

	w := gapDoReq(t, f, http.MethodPost, path, body, f.admin, map[string]string{"Idempotency-Key": idem})
	if w.Code != http.StatusCreated {
		t.Fatalf("inline publish status %d: %s", w.Code, w.Body.String())
	}
	out := iamJSON(t, w)
	wantDigest := "sha256:" + strings.Repeat("c", 64)
	if out["digest"] != wantDigest || out["releaseDigest"] != wantDigest {
		t.Errorf("digest/releaseDigest = %v/%v", out["digest"], out["releaseDigest"])
	}
	if out["policyState"] != "clear" || out["policyPending"] != false ||
		out["version"] != "1.2.3" || out["decisionId"] != "dec-pub-1" {
		t.Errorf("inline publish response = %v", out)
	}
	validation, _ := out["validation"].(map[string]any)
	if validation["valid"] != true {
		t.Errorf("validation = %v", out["validation"])
	}
	if reg.stageCalls != 1 || reg.commitCalls != 1 {
		t.Fatalf("calls stage=%d commit=%d", reg.stageCalls, reg.commitCalls)
	}
	if reg.stageWorkspace != f.ws.ID || reg.stageHeaderWS != f.ws.ID || reg.stageHeaderRole == "" {
		t.Errorf("stage context ws=%q hdr=%q role=%q", reg.stageWorkspace, reg.stageHeaderWS, reg.stageHeaderRole)
	}
	if reg.stageIdemKey != idem || reg.commitIdemKey != idem {
		t.Errorf("idempotency stage=%q commit=%q", reg.stageIdemKey, reg.commitIdemKey)
	}
	if !bytes.Contains(reg.stageBody, []byte(descriptor)) {
		t.Errorf("descriptor bytes not preserved verbatim: %s", reg.stageBody)
	}
	var stagePayload map[string]json.RawMessage
	if err := json.Unmarshal(reg.stageBody, &stagePayload); err != nil {
		t.Fatalf("stage body invalid JSON: %v", err)
	}
	for _, key := range []string{"type", "name", "version", "descriptor", "layers"} {
		if _, ok := stagePayload[key]; !ok {
			t.Errorf("stage body missing %s: %s", key, reg.stageBody)
		}
	}
	if _, ok := stagePayload["channels"]; !ok {
		t.Errorf("stage body missing channels: %s", reg.stageBody)
	}
	var obj map[string]any
	switch v := gate.last["object"].(type) {
	case map[string]any:
		obj = v
	case string:
		if err := json.Unmarshal([]byte(v), &obj); err != nil {
			t.Fatalf("gate object: %v (%v)", err, gate.last)
		}
	default:
		t.Fatalf("gate object type = %T", gate.last["object"])
	}
	if obj["name"] != "acme/sre" {
		t.Errorf("gate object name = %v", obj["name"])
	}
	if labels, _ := obj["labels"].(map[string]any); labels["studio.draft"] != "d1" {
		t.Errorf("gate object labels = %v", obj["labels"])
	}

	ctx := context.Background()
	var payload, detail []byte
	var outcome string
	if err := f.st.Pool.QueryRow(ctx, `select payload, outcome_detail, outcome from events.audit_log where action='artifact.publish' order by id desc limit 1`).Scan(&payload, &detail, &outcome); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if outcome != "success" || !strings.Contains(string(detail), wantDigest) {
		t.Errorf("audit outcome=%q detail=%s", outcome, detail)
	}
	var auditPayload map[string]any
	if err := json.Unmarshal(payload, &auditPayload); err != nil {
		t.Fatalf("audit payload: %v", err)
	}
	descSum := sha256.Sum256([]byte(descriptor))
	if auditPayload["descriptorDigest"] != "sha256:"+fmt.Sprintf("%x", descSum[:]) ||
		auditPayload["artifactName"] != "acme/sre" || auditPayload["artifactVersion"] != "1.2.3" {
		t.Errorf("audit payload = %v", auditPayload)
	}
	if _, ok := auditPayload["layers"]; ok {
		t.Errorf("audit payload contains raw layers: %v", auditPayload)
	}
	if _, ok := auditPayload["descriptor"]; ok {
		t.Errorf("audit payload contains raw descriptor: %v", auditPayload)
	}
	var detailObj map[string]any
	if err := json.Unmarshal(detail, &detailObj); err != nil {
		t.Fatalf("audit detail: %v", err)
	}
	if detailObj["manifestDigest"] != "sha256:"+strings.Repeat("e", 64) ||
		detailObj["specDigest"] != "sha256:"+strings.Repeat("b", 64) {
		t.Errorf("audit detail missing digests: %s", detail)
	}
}

func TestInlinePublishValidationRefusals(t *testing.T) {
	reg := &gapPublishRegistryState{}
	gate := &gapPublishGateState{}
	f := newGapPublishFixture(t, reg, gate)
	path := "/v1/workspaces/" + f.ws.Name + "/publishes"

	nineLayers := make([]string, 0, 9)
	for i := 0; i < 9; i++ {
		nineLayers = append(nineLayers, `{"mediaType":"application/vnd.oci.image.layer.v1.tar","contentBase64":"aGVsbG8="}`)
	}
	validArtifact := `"artifact":{"name":"acme/sre","version":"1.2.3","descriptor":{"name":"sre"},"layers":[]}`
	cases := []struct {
		name string
		body string
	}{
		{"missing artifact and stagingRef", `{"type":"agent"}`},
		{"both stagingRef and artifact", `{"type":"agent","stagingRef":"` + store.UUIDv7() + `",` + validArtifact + `}`},
		{"descriptor not object", `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":"x","layers":[]}}`},
		{"descriptor empty object only whitespace", `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":   ,"layers":[]}}`},
		{"too many layers", `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":{"name":"sre"},"layers":[` + strings.Join(nineLayers, ",") + `]}}`},
		{"layer missing mediaType", `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":{"name":"sre"},"layers":[{"contentBase64":"aGVsbG8="}]}}`},
		{"layer missing contentBase64", `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":{"name":"sre"},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar"}]}}`},
		{"channel blank", `{"type":"agent",` + validArtifact + `,"channels":[""]}`},
	}
	for _, tc := range cases {
		w := gapDoReq(t, f, http.MethodPost, path, tc.body, f.admin, nil)
		if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
			t.Errorf("%s: status=%d type=%s body=%s", tc.name, w.Code, gapProblemType(t, w), w.Body.String())
		}
	}
	if reg.stageCalls != 0 || reg.commitCalls != 0 || gate.evals != 0 {
		t.Errorf("invalid inline publish reached spokes: stage=%d commit=%d evals=%d", reg.stageCalls, reg.commitCalls, gate.evals)
	}
}

func TestInlinePublishLargeIdempotentBody(t *testing.T) {
	reg := &gapPublishRegistryState{}
	gate := &gapPublishGateState{}
	f := newGapPublishFixture(t, reg, gate)

	pad := strings.Repeat("a", 1100*1024)
	descriptor := `{"name":"sre","pad":"` + pad + `"}`
	body := `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":` + descriptor + `,"layers":[]}}`
	if len(body) <= maxIdempotentBody {
		t.Fatalf("test body %d bytes does not exceed the default idempotency cap", len(body))
	}
	path := "/v1/workspaces/" + f.ws.Name + "/publishes"
	w := gapDoReq(t, f, http.MethodPost, path, body, f.admin, map[string]string{"Idempotency-Key": "large-" + store.UUIDv7()})
	if w.Code != http.StatusCreated {
		t.Fatalf("large inline publish status %d: %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(reg.stageBody, []byte(descriptor)) {
		t.Error("large descriptor bytes were not preserved verbatim")
	}
}

func TestInlinePublishGateUnavailablePolicyPending(t *testing.T) {
	reg := &gapPublishRegistryState{}
	gate := &gapPublishGateState{mode: "down"}
	f := newGapPublishFixture(t, reg, gate)
	body := `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":{"name":"sre"},"layers":[]}}`
	path := "/v1/workspaces/" + f.ws.Name + "/publishes"
	w := gapDoReq(t, f, http.MethodPost, path, body, f.admin, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	out := iamJSON(t, w)
	if out["policyPending"] != true || out["policyState"] != "pending" {
		t.Errorf("policy fields = %v/%v", out["policyPending"], out["policyState"])
	}
	if reg.commitBody["policyPending"] != true {
		t.Errorf("commit body = %v", reg.commitBody)
	}
	if out["releaseDigest"] != "sha256:"+strings.Repeat("c", 64) {
		t.Errorf("releaseDigest = %v", out["releaseDigest"])
	}
}

func TestInlinePublishRegistryStageRejected(t *testing.T) {
	reg := &gapPublishRegistryState{stageScenario: "fail422"}
	gate := &gapPublishGateState{}
	f := newGapPublishFixture(t, reg, gate)
	body := `{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":{"name":"sre"},"layers":[]}}`
	path := "/v1/workspaces/" + f.ws.Name + "/publishes"
	w := gapDoReq(t, f, http.MethodPost, path, body, f.admin, nil)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if got := gapProblemType(t, w); !strings.HasSuffix(got, "validation-failed") {
		t.Errorf("problem type = %q", got)
	}
	if reg.commitCalls != 0 || gate.evals != 1 {
		t.Errorf("commit/eval calls = %d/%d (Gate evaluates identity before staging)", reg.commitCalls, gate.evals)
	}
	var outcome string
	if err := f.st.Pool.QueryRow(context.Background(), `select outcome from events.audit_log where action='artifact.publish' order by id desc limit 1`).Scan(&outcome); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if outcome != "failure" {
		t.Errorf("outcome = %q", outcome)
	}
}

func TestPublishSessionProxyRoutes(t *testing.T) {
	reg := &gapPublishRegistryState{}
	gate := &gapPublishGateState{}
	f := newGapPublishFixture(t, reg, gate)

	createBody := "{\n  \"type\": \"agent\",\n  \"name\": \"acme/sre\",\n  \"version\": \"1.2.3\",\n  \"descriptor\": {\"name\":\"sre\", \"temp\": 0.2},\n  \"channels\": [\"stable\"]\n}"
	idem := "sess-" + store.UUIDv7()
	createPath := "/v1/workspaces/" + f.ws.ID + "/publish/sessions"
	w := gapDoReq(t, f, http.MethodPost, createPath, createBody, f.admin, map[string]string{
		"Idempotency-Key": idem,
		"Content-Type":    "application/json; charset=utf-8",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create status %d: %s", w.Code, w.Body.String())
	}
	out := iamJSON(t, w)
	for _, key := range []string{"session", "report", "pushPlan"} {
		if out[key] == nil {
			t.Errorf("create response missing %s: %v", key, out)
		}
	}
	if reg.sessionCreateCalls != 1 || string(reg.sessionCreateBody) != createBody {
		t.Errorf("raw create body altered: calls=%d body=%q", reg.sessionCreateCalls, reg.sessionCreateBody)
	}
	if reg.sessionCreateWS != f.ws.ID || reg.sessionCreateHdrWS != f.ws.ID || reg.sessionCreateHdrRol == "" {
		t.Errorf("create context ws=%q hdr=%q role=%q", reg.sessionCreateWS, reg.sessionCreateHdrWS, reg.sessionCreateHdrRol)
	}
	if reg.sessionCreateIdem != idem {
		t.Errorf("create idempotency = %q", reg.sessionCreateIdem)
	}
	sid := reg.sessionCreateID
	wsQuery := url.QueryEscape(f.ws.Name)

	// GET must not forward the caller's Idempotency-Key.
	w = gapDoReq(t, f, http.MethodGet, "/v1/publish/sessions/"+sid+"?workspace="+wsQuery, "", f.admin,
		map[string]string{"Idempotency-Key": "must-not-forward"})
	if w.Code != http.StatusOK {
		t.Fatalf("get status %d: %s", w.Code, w.Body.String())
	}
	getOut := iamJSON(t, w)
	if getOut["session"] == nil {
		t.Errorf("get response missing session: %v", getOut)
	}
	if reg.sessionGetCalls != 1 || reg.sessionGetID != sid || reg.sessionGetHdrWS != f.ws.ID {
		t.Errorf("get context calls=%d id=%q hdr=%q", reg.sessionGetCalls, reg.sessionGetID, reg.sessionGetHdrWS)
	}
	if reg.sessionGetIdemKey != "" {
		t.Errorf("GET forwarded Idempotency-Key %q", reg.sessionGetIdemKey)
	}

	manifestBody := `{"manifestDigest":"sha256:` + strings.Repeat("a", 64) + `"}`
	putIdem := "manifest-" + store.UUIDv7()
	w = gapDoReq(t, f, http.MethodPut, "/v1/publish/sessions/"+sid+"/manifest?workspace="+wsQuery,
		manifestBody, f.admin, map[string]string{"Idempotency-Key": putIdem})
	if w.Code != http.StatusOK {
		t.Fatalf("manifest status %d: %s", w.Code, w.Body.String())
	}
	putOut := iamJSON(t, w)
	if putOut["session"] == nil {
		t.Errorf("manifest response = %v", putOut)
	}
	if string(reg.sessionManifestBody) != manifestBody || reg.sessionManifestIdem != putIdem {
		t.Errorf("manifest forwarded body=%q idem=%q", reg.sessionManifestBody, reg.sessionManifestIdem)
	}
	if reg.putCalls != 1 || reg.manifestSent != "sha256:"+strings.Repeat("a", 64) {
		t.Errorf("manifest calls=%d sent=%q", reg.putCalls, reg.manifestSent)
	}

	cancelIdem := "cancel-" + store.UUIDv7()
	w = gapDoReq(t, f, http.MethodDelete, "/v1/publish/sessions/"+sid+"?workspace="+wsQuery, "", f.admin,
		map[string]string{"Idempotency-Key": cancelIdem})
	if w.Code != http.StatusOK {
		t.Fatalf("cancel status %d: %s", w.Code, w.Body.String())
	}
	cancelOut := iamJSON(t, w)
	if cancelOut["session"] == nil {
		t.Errorf("cancel response = %v", cancelOut)
	}
	if reg.sessionDeleteCalls != 1 || reg.sessionDeleteID != sid || reg.sessionDeleteIdem != cancelIdem {
		t.Errorf("delete calls=%d id=%q idem=%q", reg.sessionDeleteCalls, reg.sessionDeleteID, reg.sessionDeleteIdem)
	}

	// Path/workspace validation and authorization.
	w = gapDoReq(t, f, http.MethodGet, "/v1/publish/sessions/not-a-uuid?workspace="+wsQuery, "", f.admin, nil)
	if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
		t.Errorf("bad id status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodPost, "/v1/workspaces/does-not-exist/publish/sessions", createBody, f.admin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown workspace status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodGet, "/v1/publish/sessions/"+sid+"?workspace=does-not-exist", "", f.admin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown query workspace status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodGet, "/v1/publish/sessions/"+sid+"?workspace="+wsQuery, "", f.viewer, nil)
	if w.Code != http.StatusForbidden {
		t.Errorf("viewer get status %d: %s", w.Code, w.Body.String())
	}

	// Registry status passthrough.
	reg.scenario = "get404"
	w = gapDoReq(t, f, http.MethodGet, "/v1/publish/sessions/"+sid+"?workspace="+wsQuery, "", f.admin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("registry 404 passthrough status %d: %s", w.Code, w.Body.String())
	}
	reg.scenario = "get503"
	w = gapDoReq(t, f, http.MethodGet, "/v1/publish/sessions/"+sid+"?workspace="+wsQuery, "", f.admin, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("registry 503 passthrough status %d: %s", w.Code, w.Body.String())
	}
	f.s.registry = nil
	w = gapDoReq(t, f, http.MethodGet, "/v1/publish/sessions/"+sid+"?workspace="+wsQuery, "", f.admin, nil)
	if w.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, w), "registry-unavailable") {
		t.Errorf("nil registry status %d: %s", w.Code, w.Body.String())
	}
}

func fleetObject(ns, name string, generation int64, annotations map[string]string) *agentsv1alpha1.AgentFleet {
	return fleetObjectRef(ns, name, "rel-1", generation, annotations)
}

func fleetObjectRef(ns, name, releaseRef string, generation int64, annotations map[string]string) *agentsv1alpha1.AgentFleet {
	return &agentsv1alpha1.AgentFleet{
		TypeMeta: metav1.TypeMeta{APIVersion: "agents.weftplane.io/v1alpha1", Kind: "AgentFleet"},
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, Generation: generation, ResourceVersion: "1",
			Annotations:       annotations,
			CreationTimestamp: metav1.NewTime(time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)),
		},
		Spec: agentsv1alpha1.AgentFleetSpec{
			ReleaseRef: agentsv1alpha1.LocalObjectRef{Name: releaseRef},
		},
	}
}

// annFleetReleaseNamespace is Fleet's opaque AgentFleet annotation naming the
// namespace holding the source AgentRelease. Core preserves it on abort but
// never resolves it or treats it as ownership.
const annFleetReleaseNamespace = "weftplane.io/release-namespace"

func newFleetRESTFixture(t *testing.T, cl client.Client) *iamFixture {
	t.Helper()
	f := newIAMFixture(t, nil)
	f.s.gateway = NewGateway(cl)
	f.s.fleetNamespace = "weftplane-system"
	return f
}

func markFleetWorkspace(fleet *agentsv1alpha1.AgentFleet, workspaceID string) *agentsv1alpha1.AgentFleet {
	if fleet.Annotations == nil {
		fleet.Annotations = map[string]string{}
	}
	fleet.Annotations[kube.AnnWorkspace] = workspaceID
	return fleet
}

func createTestFleet(t *testing.T, f *iamFixture, fleet *agentsv1alpha1.AgentFleet) {
	t.Helper()
	fleet.ResourceVersion = ""
	if err := f.s.gateway.cl.Create(context.Background(), fleet); err != nil {
		t.Fatalf("create fleet %s: %v", fleet.Name, err)
	}
}

// seedWorkspaceRelease creates a project namespace and an AgentRelease in
// the fake client (with Core's workspace marker) and returns the project
// namespace so tests can model Fleet's weftplane.io/release-namespace.
func seedWorkspaceRelease(t *testing.T, f *iamFixture, ws store.Workspace, releaseName string) string {
	t.Helper()
	ctx := context.Background()
	proj, err := f.st.CreateProject(ctx, ws.ID, ws.Name, uniqueName("proj"), &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	rel := &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{
			Name: releaseName, Namespace: proj.Namespace,
			Annotations: map[string]string{kube.AnnWorkspace: ws.ID},
		},
		Spec: kube.AgentReleaseSpec{
			Artifact: kube.ArtifactRef{Repository: "ghcr.io/weftplane/agents", Digest: digest64('a')},
		},
	}
	if err := f.s.gateway.CreateRelease(ctx, rel); err != nil {
		t.Fatalf("create release %s: %v", releaseName, err)
	}
	return proj.Namespace
}

func TestFleetRESTListGetAndAbort(t *testing.T) {
	f := newFleetRESTFixture(t, fake.NewClientBuilder().WithScheme(testScheme(t)).Build())
	alpha := markFleetWorkspace(fleetObject("weftplane-system", "alpha", 2, map[string]string{"keep": "yes"}), f.ws.ID)
	zeta := markFleetWorkspace(fleetObject("weftplane-system", "zeta", 1, nil), f.ws.ID)
	other := markFleetWorkspace(fleetObject("weftplane-system", "other", 1, nil), store.UUIDv7())
	createTestFleet(t, f, alpha)
	createTestFleet(t, f, zeta)
	createTestFleet(t, f, other)
	wsPath := "/v1/workspaces/" + f.ws.Name + "/fleets"

	w := gapDoReq(t, f, http.MethodGet, wsPath, "", f.viewer, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list status %d: %s", w.Code, w.Body.String())
	}
	listOut := iamJSON(t, w)
	items, _ := listOut["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items = %v", listOut)
	}
	first, _ := items[0].(map[string]any)
	second, _ := items[1].(map[string]any)
	if first["name"] != "alpha" || second["name"] != "zeta" {
		t.Errorf("sort order = %v", items)
	}

	w = gapDoReq(t, f, http.MethodGet, wsPath+"/alpha", "", f.viewer, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get status %d: %s", w.Code, w.Body.String())
	}
	got := iamJSON(t, w)
	if got["name"] != "alpha" || got["namespace"] != "weftplane-system" || got["generation"] != float64(2) {
		t.Errorf("get response = %v", got)
	}
	if ref, _ := got["releaseRef"].(map[string]any); ref["name"] != "rel-1" {
		t.Errorf("releaseRef = %v", got["releaseRef"])
	}
	if anns, _ := got["annotations"].(map[string]any); anns["keep"] != "yes" {
		t.Errorf("annotations = %v", got["annotations"])
	}

	w = gapDoReq(t, f, http.MethodGet, wsPath+"/missing", "", f.viewer, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("missing status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodGet, wsPath+"/Bad_Name", "", f.viewer, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("invalid name status %d: %s", w.Code, w.Body.String())
	}

	abortPath := wsPath + "/alpha:abort"
	w = gapDoReq(t, f, http.MethodPost, abortPath, `{"rollback":false}`, f.viewer, nil)
	if w.Code != http.StatusForbidden {
		t.Errorf("viewer abort status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodPost, wsPath+"/alpha:stop", `{"rollback":false}`, f.admin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown action status %d: %s", w.Code, w.Body.String())
	}
	for _, bad := range []string{`{"rollback":"yes"}`, `{"rollback":false,"extra":1}`, `{"rollback":false} {}`, ``, `not-json`} {
		w = gapDoReq(t, f, http.MethodPost, abortPath, bad, f.admin, nil)
		if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
			t.Errorf("bad body %q status %d: %s", bad, w.Code, w.Body.String())
		}
	}

	w = gapDoReq(t, f, http.MethodPost, abortPath, `{"rollback":false}`, f.admin, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("abort status %d: %s", w.Code, w.Body.String())
	}
	aborted := iamJSON(t, w)
	anns, _ := aborted["annotations"].(map[string]any)
	if anns[kube.AnnFleetAbort] != "2" || anns["keep"] != "yes" || anns[kube.AnnWorkspace] != f.ws.ID {
		t.Errorf("abort annotations = %v", anns)
	}
	stored, err := f.s.gateway.GetAgentFleet(context.Background(), "weftplane-system", "alpha")
	if err != nil {
		t.Fatalf("get stored: %v", err)
	}
	if stored.Annotations[kube.AnnFleetAbort] != "2" || stored.Annotations["keep"] != "yes" || stored.Annotations[kube.AnnWorkspace] != f.ws.ID {
		t.Errorf("stored annotations = %v", stored.Annotations)
	}

	var payload, detail []byte
	var outcome string
	if err := f.st.Pool.QueryRow(context.Background(), `select payload, outcome_detail, outcome from events.audit_log where action='fleet.abort' order by id desc limit 1`).Scan(&payload, &detail, &outcome); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	var payloadObj map[string]any
	if err := json.Unmarshal(payload, &payloadObj); err != nil {
		t.Fatalf("audit payload: %v", err)
	}
	if outcome != "success" || payloadObj["name"] != "alpha" || payloadObj["namespace"] != "weftplane-system" || payloadObj["rollback"] != false {
		t.Errorf("audit payload=%s outcome=%s", payload, outcome)
	}
	var detailObj map[string]any
	if err := json.Unmarshal(detail, &detailObj); err != nil || detailObj["annotation"] != "2" || detailObj["rollback"] != false {
		t.Errorf("audit detail = %s (%v)", detail, err)
	}

	w = gapDoReq(t, f, http.MethodPost, abortPath, `{"rollback":true}`, f.admin, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback abort status %d: %s", w.Code, w.Body.String())
	}
	rollbackOut := iamJSON(t, w)
	anns, _ = rollbackOut["annotations"].(map[string]any)
	if anns[kube.AnnFleetAbort] != "2:rollback" || anns["keep"] != "yes" || anns[kube.AnnWorkspace] != f.ws.ID {
		t.Errorf("rollback annotation = %v", anns)
	}
	stored, err = f.s.gateway.GetAgentFleet(context.Background(), "weftplane-system", "alpha")
	if err != nil {
		t.Fatalf("get stored after rollback: %v", err)
	}
	if stored.Annotations[kube.AnnFleetAbort] != "2:rollback" || stored.Annotations["keep"] != "yes" || stored.Annotations[kube.AnnWorkspace] != f.ws.ID {
		t.Errorf("stored rollback annotations = %v", stored.Annotations)
	}
	if err := f.st.Pool.QueryRow(context.Background(), `select payload from events.audit_log where action='fleet.abort' order by id desc limit 1`).Scan(&payload); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if err := json.Unmarshal(payload, &payloadObj); err != nil || payloadObj["rollback"] != true {
		t.Errorf("rollback audit payload = %s", payload)
	}
}

func TestFleetRESTProjectNamespaceReleaseTopology(t *testing.T) {
	ctx := context.Background()
	f := newFleetRESTFixture(t, fake.NewClientBuilder().WithScheme(testScheme(t)).Build())
	fleetNS := f.s.fleetNamespaceOrDefault()
	if fleetNS != "weftplane-system" {
		t.Fatalf("default fleet namespace = %q, want weftplane-system", fleetNS)
	}

	// Core writes AgentReleases into wp-* project namespaces; Fleet runs in
	// weftplane-system and resolves releaseRef there via the opaque
	// weftplane.io/release-namespace annotation.
	releaseNS := seedWorkspaceRelease(t, f, f.ws, "rel-topo")
	if !strings.HasPrefix(releaseNS, "wp-") || releaseNS == fleetNS {
		t.Fatalf("project release namespace = %q, want wp-*", releaseNS)
	}
	if _, err := f.s.gateway.GetRelease(ctx, releaseNS, "rel-topo"); err != nil {
		t.Fatalf("source release in project namespace: %v", err)
	}
	if _, err := f.s.gateway.GetRelease(ctx, fleetNS, "rel-topo"); !errors.Is(err, ErrCRNotFound) {
		t.Fatalf("release must not exist in fleet namespace: %v", err)
	}

	topo := markFleetWorkspace(fleetObjectRef(fleetNS, "topo-fleet", "rel-topo", 4,
		map[string]string{annFleetReleaseNamespace: releaseNS}), f.ws.ID)
	createTestFleet(t, f, topo)
	wsPath := "/v1/workspaces/" + f.ws.Name + "/fleets"

	w := gapDoReq(t, f, http.MethodGet, wsPath, "", f.viewer, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list status %d: %s", w.Code, w.Body.String())
	}
	items, _ := iamJSON(t, w)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items = %v", items)
	}
	item, _ := items[0].(map[string]any)
	itemAnns, _ := item["annotations"].(map[string]any)
	if item["name"] != "topo-fleet" || item["namespace"] != fleetNS ||
		itemAnns[kube.AnnWorkspace] != f.ws.ID || itemAnns[annFleetReleaseNamespace] != releaseNS {
		t.Errorf("list item = %v", item)
	}

	w = gapDoReq(t, f, http.MethodGet, wsPath+"/topo-fleet", "", f.viewer, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get status %d: %s", w.Code, w.Body.String())
	}
	got := iamJSON(t, w)
	anns, _ := got["annotations"].(map[string]any)
	if got["namespace"] != fleetNS || anns[kube.AnnWorkspace] != f.ws.ID || anns[annFleetReleaseNamespace] != releaseNS {
		t.Errorf("get response = %v", got)
	}
	if ref, _ := got["releaseRef"].(map[string]any); ref["name"] != "rel-topo" {
		t.Errorf("releaseRef = %v", got["releaseRef"])
	}

	for _, tc := range []struct {
		rollback bool
		want     string
	}{
		{false, "4"},
		{true, "4:rollback"},
	} {
		body, _ := json.Marshal(map[string]bool{"rollback": tc.rollback})
		w = gapDoReq(t, f, http.MethodPost, wsPath+"/topo-fleet:abort", string(body), f.admin, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("abort rollback=%v status %d: %s", tc.rollback, w.Code, w.Body.String())
		}
		aborted := iamJSON(t, w)
		anns, _ = aborted["annotations"].(map[string]any)
		if anns[kube.AnnFleetAbort] != tc.want || anns[kube.AnnWorkspace] != f.ws.ID || anns[annFleetReleaseNamespace] != releaseNS {
			t.Errorf("abort rollback=%v annotations = %v", tc.rollback, anns)
		}
		stored, err := f.s.gateway.GetAgentFleet(ctx, fleetNS, "topo-fleet")
		if err != nil {
			t.Fatalf("get stored after rollback=%v: %v", tc.rollback, err)
		}
		if stored.Annotations[kube.AnnFleetAbort] != tc.want ||
			stored.Annotations[kube.AnnWorkspace] != f.ws.ID ||
			stored.Annotations[annFleetReleaseNamespace] != releaseNS {
			t.Errorf("stored rollback=%v annotations = %v", tc.rollback, stored.Annotations)
		}
	}
}

func TestFleetRESTCrossWorkspaceIsolation(t *testing.T) {
	ctx := context.Background()
	f := newFleetRESTFixture(t, fake.NewClientBuilder().WithScheme(testScheme(t)).Build())

	// Second workspace with an admin who must not see ws1 fleets.
	ws2, err := f.st.CreateWorkspace(ctx, uniqueName("other-ws"), "Other WS", "user", "", "req_other", nil, nil, &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create workspace 2: %v", err)
	}
	otherAdmin := store.UUIDv7()
	bindWS(t, f.st, ws2.ID, otherAdmin, "admin")
	if err := f.st.BumpRBACVersion(ctx); err != nil {
		t.Fatal(err)
	}
	f.s.bindings = rbac.NewSnapshotCache(f.st, time.Second)

	// Attack setup: ws1 owns a release with the same name as ws2's fleet
	// releaseRef (rel-2), and an unmarked fleet points at ws1's rel-1.
	// Annotation-only ownership must ignore both collisions, even when
	// Fleet's opaque weftplane.io/release-namespace annotation names ws1's
	// release namespace.
	rel1NS := seedWorkspaceRelease(t, f, f.ws, "rel-1")
	seedWorkspaceRelease(t, f, f.ws, "rel-2")
	rel2WS2NS := seedWorkspaceRelease(t, f, ws2, "rel-2")

	alpha := markFleetWorkspace(fleetObjectRef("weftplane-system", "alpha", "rel-1", 2,
		map[string]string{"keep": "yes", annFleetReleaseNamespace: rel1NS}), f.ws.ID)
	beta := markFleetWorkspace(fleetObjectRef("weftplane-system", "beta", "rel-2", 3,
		map[string]string{annFleetReleaseNamespace: rel2WS2NS}), ws2.ID)
	orphan := fleetObjectRef("weftplane-system", "orphan", "rel-missing", 1, nil)
	gamma := markFleetWorkspace(fleetObjectRef("weftplane-system", "gamma", "rel-foreign", 1,
		map[string]string{annFleetReleaseNamespace: rel1NS}), store.UUIDv7())
	unmarked := fleetObjectRef("weftplane-system", "unmarked", "rel-1", 1,
		map[string]string{annFleetReleaseNamespace: rel1NS})
	for _, fl := range []*agentsv1alpha1.AgentFleet{alpha, beta, orphan, gamma, unmarked} {
		createTestFleet(t, f, fl)
	}

	ws2Path := "/v1/workspaces/" + ws2.Name + "/fleets"
	w := gapDoReq(t, f, http.MethodGet, ws2Path, "", otherAdmin, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("ws2 list status %d: %s", w.Code, w.Body.String())
	}
	items, _ := iamJSON(t, w)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "beta" {
		t.Fatalf("ws2 list items = %v", items)
	}
	// ws1 sees only its annotated alpha; beta (ws2 marker), gamma
	// (mismatched marker), orphan, and unmarked (missing marker) are hidden.
	w = gapDoReq(t, f, http.MethodGet, "/v1/workspaces/"+f.ws.Name+"/fleets", "", f.viewer, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("ws1 list status %d: %s", w.Code, w.Body.String())
	}
	items, _ = iamJSON(t, w)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "alpha" {
		t.Fatalf("ws1 list items = %v", items)
	}

	// Foreign gets are indistinguishable from missing: 404.
	for _, tc := range []struct {
		path, user, name string
	}{
		{ws2Path, otherAdmin, "alpha"},
		{ws2Path, otherAdmin, "orphan"},
		{ws2Path, otherAdmin, "unmarked"},
		{"/v1/workspaces/" + f.ws.Name + "/fleets", f.viewer, "beta"},
		{"/v1/workspaces/" + f.ws.Name + "/fleets", f.viewer, "gamma"},
		{"/v1/workspaces/" + f.ws.Name + "/fleets", f.viewer, "unmarked"},
	} {
		w = gapDoReq(t, f, http.MethodGet, tc.path+"/"+tc.name, "", tc.user, nil)
		if w.Code != http.StatusNotFound {
			t.Errorf("foreign get %s status %d: %s", tc.name, w.Code, w.Body.String())
		}
	}
	// Foreign aborts return 404 and perform no mutation/audit.
	w = gapDoReq(t, f, http.MethodPost, ws2Path+"/alpha:abort", `{"rollback":false}`, otherAdmin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("ws2 foreign abort status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodPost, ws2Path+"/orphan:abort", `{"rollback":false}`, otherAdmin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("orphan abort status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodPost, ws2Path+"/unmarked:abort", `{"rollback":false}`, otherAdmin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("unmarked abort status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodPost, "/v1/workspaces/"+f.ws.Name+"/fleets/beta:abort", `{"rollback":false}`, f.admin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("ws1 foreign abort status %d: %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodPost, "/v1/workspaces/"+f.ws.Name+"/fleets/unmarked:abort", `{"rollback":false}`, f.admin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("ws1 unmarked abort status %d: %s", w.Code, w.Body.String())
	}
	var auditCount int
	if err := f.st.Pool.QueryRow(ctx, `select count(*) from events.audit_log where action='fleet.abort' and actor_id=$1::uuid`, otherAdmin).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 0 {
		t.Errorf("foreign abort wrote %d audit rows", auditCount)
	}
	if err := f.st.Pool.QueryRow(ctx, `select count(*) from events.audit_log where action='fleet.abort' and actor_id=$1::uuid`, f.admin).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 0 {
		t.Errorf("ws1 foreign abort wrote %d audit rows", auditCount)
	}
	storedBeta, err := f.s.gateway.GetAgentFleet(ctx, "weftplane-system", "beta")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := storedBeta.Annotations[kube.AnnFleetAbort]; ok {
		t.Errorf("foreign abort mutated beta: %v", storedBeta.Annotations)
	}
	storedUnmarked, err := f.s.gateway.GetAgentFleet(ctx, "weftplane-system", "unmarked")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := storedUnmarked.Annotations[kube.AnnFleetAbort]; ok {
		t.Errorf("unmarked fleet abort mutated: %v", storedUnmarked.Annotations)
	}
	stored, err := f.s.gateway.GetAgentFleet(ctx, "weftplane-system", "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stored.Annotations[kube.AnnFleetAbort]; ok {
		t.Errorf("foreign abort mutated alpha: %v", stored.Annotations)
	}
}

func TestFleetRESTDefaultNamespaceAndUnavailable(t *testing.T) {
	f := newFleetRESTFixture(t, fake.NewClientBuilder().WithScheme(testScheme(t)).Build())
	other := markFleetWorkspace(fleetObject("weftplane-system", "default-fleet", 1, nil), f.ws.ID)
	alpha := markFleetWorkspace(fleetObject("fleet-ns", "alpha", 1, nil), store.UUIDv7())
	createTestFleet(t, f, other)
	createTestFleet(t, f, alpha)
	f.s.fleetNamespace = ""
	wsPath := "/v1/workspaces/" + f.ws.Name + "/fleets"
	w := gapDoReq(t, f, http.MethodGet, wsPath, "", f.admin, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("default namespace list status %d: %s", w.Code, w.Body.String())
	}
	items, _ := iamJSON(t, w)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "default-fleet" {
		t.Errorf("default namespace items = %v", items)
	}

	f.s.gateway = NewGateway(nil)
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodGet, wsPath, ""},
		{http.MethodGet, wsPath + "/default-fleet", ""},
		{http.MethodPost, wsPath + "/default-fleet:abort", `{"rollback":false}`},
	} {
		w = gapDoReq(t, f, tc.method, tc.path, tc.body, f.admin, nil)
		if w.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, w), "kube-unavailable") {
			t.Errorf("%s %s status %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestFleetRESTAbortPreservesConcurrentMetadataPatch(t *testing.T) {
	base := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	cl := interceptor.NewClient(base, interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			current := &agentsv1alpha1.AgentFleet{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), current); err != nil {
				return err
			}
			if current.Annotations == nil {
				current.Annotations = map[string]string{}
			}
			current.Annotations["fleet-concurrent"] = "preserved"
			if err := c.Update(ctx, current); err != nil {
				return err
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	})
	f := newFleetRESTFixture(t, cl)
	createTestFleet(t, f, markFleetWorkspace(fleetObject("weftplane-system", "alpha", 2, map[string]string{"keep": "yes"}), f.ws.ID))
	wsPath := "/v1/workspaces/" + f.ws.Name + "/fleets"
	w := gapDoReq(t, f, http.MethodPost, wsPath+"/alpha:abort", `{"rollback":false}`, f.admin, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("abort status %d: %s", w.Code, w.Body.String())
	}
	anns, _ := iamJSON(t, w)["annotations"].(map[string]any)
	if anns[kube.AnnFleetAbort] != "2" || anns["keep"] != "yes" || anns[kube.AnnWorkspace] != f.ws.ID || anns["fleet-concurrent"] != "preserved" {
		t.Errorf("abort annotations = %v", anns)
	}
	stored, err := f.s.gateway.GetAgentFleet(context.Background(), "weftplane-system", "alpha")
	if err != nil {
		t.Fatalf("get stored: %v", err)
	}
	if stored.Annotations[kube.AnnFleetAbort] != "2" || stored.Annotations["keep"] != "yes" || stored.Annotations[kube.AnnWorkspace] != f.ws.ID || stored.Annotations["fleet-concurrent"] != "preserved" {
		t.Errorf("stored annotations = %v", stored.Annotations)
	}
}

func TestFleetRESTAbortConflict(t *testing.T) {
	base := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	var patchType types.PatchType
	var patchBody []byte
	cl := interceptor.NewClient(base, interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			patchType = patch.Type()
			patchBody, _ = patch.Data(obj)
			return apierrors.NewConflict(
				schema.GroupResource{Group: "agents.weftplane.io", Resource: "agentfleets"},
				obj.GetName(), errors.New("resourceVersion race"))
		},
	})
	f := newFleetRESTFixture(t, cl)
	createTestFleet(t, f, markFleetWorkspace(fleetObject("weftplane-system", "alpha", 2, nil), f.ws.ID))
	wsPath := "/v1/workspaces/" + f.ws.Name + "/fleets"
	w := gapDoReq(t, f, http.MethodPost, wsPath+"/alpha:abort", `{"rollback":false}`, f.admin, nil)
	if w.Code != http.StatusConflict || !strings.HasSuffix(gapProblemType(t, w), "conflict") {
		t.Fatalf("conflict status %d: %s", w.Code, w.Body.String())
	}
	wantPatch := `{"metadata":{"annotations":{"agents.weftplane.io/fleet-abort":"2"}}}`
	if patchType != types.MergePatchType || string(patchBody) != wantPatch {
		t.Errorf("patch type=%q body=%s", patchType, patchBody)
	}
	var outcome string
	if err := f.st.Pool.QueryRow(context.Background(), `select outcome from events.audit_log where action='fleet.abort' order by id desc limit 1`).Scan(&outcome); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if outcome != "failure" {
		t.Errorf("outcome = %q", outcome)
	}
	got, err := f.s.gateway.GetAgentFleet(context.Background(), "weftplane-system", "alpha")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if _, ok := got.Annotations[kube.AnnFleetAbort]; ok {
		t.Errorf("conflict mutated annotation: %v", got.Annotations)
	}
}

func TestDashboardDeepLinkMint(t *testing.T) {
	f := newIAMFixture(t, nil)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer
	f.s.keys = ts.keys
	f.s.consoleURL = "https://console.weftplane.local/"
	f.s.linkIssuer = ""
	path := "/v1/workspaces/" + f.ws.Name + "/dashboard/links"

	w := gapDoReq(t, f, http.MethodPost, path, `{"view":"/lens/traces"}`, f.viewer, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("mint status %d: %s", w.Code, w.Body.String())
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	out := iamJSON(t, w)
	token, _ := out["token"].(string)
	if token == "" {
		t.Fatalf("missing token: %v", out)
	}
	if out["workspace"] != f.ws.Name || out["view"] != "/lens/traces" {
		t.Errorf("response = %v", out)
	}
	linkURL, _ := out["url"].(string)
	wantPrefix := "https://console.weftplane.local/link?slt="
	if !strings.HasPrefix(linkURL, wantPrefix) || linkURL != wantPrefix+url.QueryEscape(token) {
		t.Errorf("url = %q", linkURL)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token not compact JWS: %q", token)
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("header decode: %v", err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		t.Fatalf("header json: %v", err)
	}
	if hdr["alg"] != "ES256" || hdr["kid"] != ts.signer.KID || hdr["typ"] != "JWT" {
		t.Errorf("header = %v", hdr)
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("payload decode: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		t.Fatalf("payload json: %v", err)
	}
	iat, iatOK := claims["iat"].(float64)
	exp, expOK := claims["exp"].(float64)
	if claims["iss"] != defaultLinkIssuer || claims["aud"] != "weftplane-console" ||
		claims["sub"] != f.viewer || claims["wfp_ws"] != f.ws.Name || claims["wfp_view"] != "/lens/traces" ||
		!iatOK || !expOK || int64(exp)-int64(iat) != 300 {
		t.Errorf("claims = %v", claims)
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		t.Errorf("missing jti: %v", claims)
	}
	expAt, err := time.Parse(time.RFC3339, fmt.Sprint(out["expiresAt"]))
	if err != nil || expAt.Unix() != int64(exp) {
		t.Errorf("expiresAt = %v (%v)", out["expiresAt"], err)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature len=%d err=%v", len(sig), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(ts.signer.Pub(), digest[:], r, s) {
		t.Error("JWS signature did not verify")
	}

	var payload, detail []byte
	var outcome string
	if err := f.st.Pool.QueryRow(context.Background(), `select payload, outcome_detail, outcome from events.audit_log where action='dashboard.link' order by id desc limit 1`).Scan(&payload, &detail, &outcome); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if outcome != "success" || !bytes.Contains(payload, []byte("/lens/traces")) ||
		!bytes.Contains(payload, []byte(jti)) || !bytes.Contains(payload, []byte(f.ws.Name)) {
		t.Errorf("audit payload=%s outcome=%s", payload, outcome)
	}
	if bytes.Contains(payload, []byte(token)) || bytes.Contains(detail, []byte(token)) {
		t.Error("audit persisted the token")
	}

	// All allowlisted views, and custom issuer without a Console URL.
	f.s.consoleURL = ""
	f.s.linkIssuer = "https://core.example.test"
	for _, view := range []string{"/lens/traces", "/lens/usage", "/lens/cost", "/lens/reconciliation", "/lens/deploy-events"} {
		w = gapDoReq(t, f, http.MethodPost, path, `{"view":"`+view+`"}`, f.admin, nil)
		if w.Code != http.StatusCreated {
			t.Fatalf("view %s status %d: %s", view, w.Code, w.Body.String())
		}
		o := iamJSON(t, w)
		if _, hasURL := o["url"]; hasURL {
			t.Errorf("url present without consoleURL: %v", o)
		}
		tok, _ := o["token"].(string)
		pp := strings.Split(tok, ".")
		body, _ := base64.RawURLEncoding.DecodeString(pp[1])
		var c map[string]any
		if err := json.Unmarshal(body, &c); err != nil {
			t.Fatalf("claims: %v", err)
		}
		if c["iss"] != f.s.linkIssuer || c["wfp_view"] != view {
			t.Errorf("view %s claims = %v", view, c)
		}
	}
}

func TestDashboardDeepLinkValidationAndSignerUnavailable(t *testing.T) {
	f := newIAMFixture(t, nil)
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer
	f.s.keys = ts.keys
	path := "/v1/workspaces/" + f.ws.Name + "/dashboard/links"

	var before int
	if err := f.st.Pool.QueryRow(context.Background(), `select count(*) from events.audit_log where action='dashboard.link'`).Scan(&before); err != nil {
		t.Fatalf("count: %v", err)
	}
	for _, bad := range []string{
		`{"view":"/lens/unknown"}`,
		`{"view":"/lens/traces/../evil"}`,
		`{"view":"https://evil.example/lens/traces"}`,
		`{"view":""}`,
		`{}`,
		`{"view":"/lens/traces","extra":1}`,
		`{"view":"/lens/traces"} {}`,
		`not-json`,
	} {
		w := gapDoReq(t, f, http.MethodPost, path, bad, f.admin, nil)
		if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
			t.Errorf("bad %q status %d: %s", bad, w.Code, w.Body.String())
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("bad %q Cache-Control = %q", bad, cc)
		}
	}
	var after int
	if err := f.st.Pool.QueryRow(context.Background(), `select count(*) from events.audit_log where action='dashboard.link'`).Scan(&after); err != nil {
		t.Fatalf("count: %v", err)
	}
	if after != before {
		t.Errorf("invalid requests audited: before=%d after=%d", before, after)
	}

	w := gapDoReq(t, f, http.MethodPost, "/v1/workspaces/no-such-ws/dashboard/links", `{"view":"/lens/traces"}`, f.admin, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown workspace status %d: %s", w.Code, w.Body.String())
	}

	f.s.signer = nil
	w = gapDoReq(t, f, http.MethodPost, path, `{"view":"/lens/traces"}`, f.admin, nil)
	if w.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, w), "signing-unavailable") {
		t.Errorf("nil signer status %d: %s", w.Code, w.Body.String())
	}
}
