package kube

import (
	"encoding/json"
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// fixtureAgentRelease is a representative frozen-schema AgentRelease document
// (operator 608644f): every field the gateway writes or reads must round-trip.
var fixtureAgentRelease = `{
  "apiVersion": "agents.weftplane.io/v1alpha1",
  "kind": "AgentRelease",
  "metadata": {
    "name": "my-agent",
    "namespace": "proj-abc",
    "resourceVersion": "4211",
    "generation": 1,
    "annotations": {"annotations.weftplane.io/digest": "sha256:aabb", "agents.weftplane.io/decision-id": "dec-1"}
  },
  "spec": {
    "artifact": {"repository": "ghcr.io/weftplane/agents", "digest": "sha256:` + sixtyFour("a") + `", "version": "1.2.3", "path": "layers/root"},
    "definitionRef": {"name": "my-agent-def"},
    "runtime": {
      "adapter": "kagent",
      "replicas": 3,
      "resources": {"limits": {"cpu": "500m"}, "requests": {"memory": "128Mi"}},
      "imagePullSecrets": [{"name": "regcred"}],
      "serviceAccountName": "my-agent-sa"
    },
    "values": {
      "temperature": {"value": "0.2"},
      "apiKey": {"secretKeyRef": {"name": "agent-secrets", "key": "api-key"}}
    }
  },
  "status": {
    "observedGeneration": 1,
    "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-11-18T00:00:00Z", "reason": "Reconciled", "message": ""}],
    "revision": 4,
    "appliedFleetRevision": 2,
    "children": [{"kind": "Deployment", "name": "my-agent", "digest": "sha256:` + sixtyFour("b") + `"}],
    "endpoint": "http://my-agent.proj-abc.svc:8080",
    "adapter": "kagent"
  }
}`

func sixtyFour(s string) string {
	out := make([]byte, 64)
	for i := range out {
		out[i] = s[0]
	}
	return string(out)
}

func TestAgentReleaseRoundTrip(t *testing.T) {
	var r AgentRelease
	if err := json.Unmarshal([]byte(fixtureAgentRelease), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if r.GroupVersionKind() != (schema.GroupVersionKind{
		Group: "agents.weftplane.io", Version: "v1alpha1", Kind: "AgentRelease"}) {
		t.Errorf("GVK = %v", r.GroupVersionKind())
	}
	if r.Spec.Artifact.Digest != "sha256:"+sixtyFour("a") || r.Spec.Artifact.Repository != "ghcr.io/weftplane/agents" {
		t.Errorf("artifact = %+v", r.Spec.Artifact)
	}
	if r.Spec.Runtime.Replicas == nil || *r.Spec.Runtime.Replicas != 3 {
		t.Errorf("replicas = %v", r.Spec.Runtime.Replicas)
	}
	if r.ObjectMeta.Annotations[AnnDigest] != "sha256:aabb" || r.ObjectMeta.Annotations[AnnDecisionID] != "dec-1" {
		t.Errorf("annotations = %v", r.ObjectMeta.Annotations)
	}
	if len(r.Status.Conditions) != 1 || r.Status.Revision != 4 || r.Status.AppliedFleetRevision != 2 {
		t.Errorf("status = %+v", r.Status)
	}
	if got := r.Spec.Values["apiKey"].SecretKeyRef.Name; got != "agent-secrets" {
		t.Errorf("secretKeyRef.name = %q", got)
	}

	// Re-marshal must preserve the fields the CRD carries (no lossy drops).
	b, err := json.Marshal(&r)
	if err != nil {
		t.Fatal(err)
	}
	var again AgentRelease
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r, again) {
		t.Errorf("marshal/unmarshal not lossless")
	}

	// runtime.Object contract (controller-runtime requirement).
	cp, ok := r.DeepCopyObject().(*AgentRelease)
	if !ok {
		t.Fatal("DeepCopyObject returned a different type")
	}
	if !reflect.DeepEqual(&r, cp) {
		t.Error("deep copy not equal")
	}
	cp.Spec.Artifact.Digest = "changed"
	if r.Spec.Artifact.Digest == "changed" {
		t.Error("deep copy aliases the original")
	}
}

func TestAgentDefinitionRoundTrip(t *testing.T) {
	src := &AgentDefinition{
		TypeMeta: metav1.TypeMeta{APIVersion: GroupVersion.String(), Kind: "AgentDefinition"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-agent-def", Namespace: "proj-abc", ResourceVersion: "99",
		},
		Spec: AgentDefinitionSpec{
			ModelProfile: ModelProfile{
				Provider:        "Anthropic",
				Model:           "claude-fable-5-2",
				APIKeySecretRef: &SecretKeyRef{Name: "agent-secrets", Key: "api-key"},
			},
			Instructions: Instructions{Inline: ptrString("You are a helpful agent.")},
			Skills:       []PinnedRef{{Ref: ObjectDigestRef{Name: "web-sum", Digest: "sha256:" + sixtyFour("c")}}},
			InputSchema:  rawJSON(`{"type":"object"}`),
		},
	}
	b, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	var d AgentDefinition
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if d.Spec.ModelProfile.Provider != "Anthropic" || d.Spec.Instructions.Inline == nil || *d.Spec.Instructions.Inline != "You are a helpful agent." {
		t.Errorf("round trip = %+v", d.Spec)
	}
	if len(d.Spec.Skills) != 1 || d.Spec.Skills[0].Ref.Name != "web-sum" {
		t.Errorf("skills = %+v", d.Spec.Skills)
	}
	cp, ok := d.DeepCopyObject().(*AgentDefinition)
	if !ok || !reflect.DeepEqual(&d, cp) {
		t.Error("deep copy broken")
	}
}

func TestSchemeRegistration(t *testing.T) {
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	for _, k := range []schema.GroupVersionKind{
		{Group: "agents.weftplane.io", Version: "v1alpha1", Kind: "AgentRelease"},
		{Group: "agents.weftplane.io", Version: "v1alpha1", Kind: "AgentDefinition"},
	} {
		if _, err := s.New(k); err != nil {
			t.Errorf("scheme cannot create %v: %v", k, err)
		}
	}
}

func ptrString(s string) *string { return &s }

func rawJSON(s string) *runtime.RawExtension {
	return &runtime.RawExtension{Raw: []byte(s)}
}
