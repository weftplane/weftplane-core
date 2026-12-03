package core

import (
	"context"
	"errors"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/weftplane/weftplane-core/internal/kube"
)

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := kube.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func digest64(t byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = t
	}
	return "sha256:" + string(b)
}

func TestGatewayReleaseCRUD(t *testing.T) {
	ctx := context.Background()
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	g := NewGateway(cl)

	rel := &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{Name: "my-agent", Namespace: "proj-abc"},
		Spec: kube.AgentReleaseSpec{
			Artifact: kube.ArtifactRef{
				Repository: "ghcr.io/weftplane/agents",
				Digest:     digest64('a'),
			},
		},
	}
	rel.Annotations = map[string]string{kube.AnnDigest: rel.Spec.Artifact.Digest}
	if err := g.CreateRelease(ctx, rel); err != nil {
		t.Fatalf("create: %v", err)
	}

	got, err := g.GetRelease(ctx, "proj-abc", "my-agent")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	// The typed client leaves TypeMeta empty on reads (scheme-known GVK);
	// the scheme test pins kind registration.
	if got.Spec.Artifact.Digest != digest64('a') {
		t.Errorf("got = %+v", got.Spec.Artifact)
	}

	items, err := g.ListReleases(ctx, "proj-abc")
	if err != nil || len(items) != 1 {
		t.Fatalf("list: %v (%d)", err, len(items))
	}

	// The fetch-update cycle is optimistic concurrency: Update carries the
	// fetched resourceVersion, so a racing writer's Update is rejected by
	// the apiserver with Conflict → ErrCRConflict (409 — refetch+retry).
	three := int32(3)
	one := int32(1)
	if _, err := g.PatchRelease(ctx, "proj-abc", "my-agent", &three, nil); err != nil {
		t.Fatalf("patch: %v", err)
	}
	got, err = g.GetRelease(ctx, "proj-abc", "my-agent")
	if err != nil || got.Spec.Runtime.Replicas == nil || *got.Spec.Runtime.Replicas != 3 {
		t.Fatalf("patch did not apply: %v %+v", err, got.Spec.Runtime)
	}
	if _, err := g.PatchRelease(ctx, "proj-abc", "my-agent", &one, nil); err != nil {
		t.Errorf("second patch: %v", err)
	}

	if err := g.DeleteRelease(ctx, "proj-abc", "my-agent"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := g.GetRelease(ctx, "proj-abc", "my-agent"); !errors.Is(err, ErrCRNotFound) {
		t.Errorf("get deleted = %v, want ErrCRNotFound", err)
	}
	if _, err := g.GetRelease(ctx, "proj-abc", "absent"); !errors.Is(err, ErrCRNotFound) {
		t.Errorf("get absent = %v, want ErrCRNotFound", err)
	}
}

// The apiserver's Conflict/NotFound are the 409/404 sources; mapGatewayErr
// must recognize them through the client's error wrapping.
func TestMapGatewayErr(t *testing.T) {
	gr := schema.GroupResource{Group: "agents.weftplane.io", Resource: "agentreleases"}
	if err := mapGatewayErr(apierrors.NewNotFound(gr, "x")); !errors.Is(err, ErrCRNotFound) {
		t.Errorf("notfound = %v", err)
	}
	if err := mapGatewayErr(apierrors.NewConflict(gr, "x", errors.New("rv race"))); !errors.Is(err, ErrCRConflict) {
		t.Errorf("conflict = %v", err)
	}
	// Bug 4: create-on-existing was an unmapped 500; it is a 409 conflict
	// (and the release path upserts before this can surface).
	if err := mapGatewayErr(apierrors.NewAlreadyExists(gr, "x")); !errors.Is(err, ErrCRConflict) {
		t.Errorf("alreadyexists = %v, want ErrCRConflict", err)
	}
	plain := errors.New("boom")
	if mapGatewayErr(plain) != plain {
		t.Error("unrecognized errors must pass through unchanged")
	}
}

// Create-on-existing maps to ErrCRConflict (409) through the client's
// error wrapping — the release handler upserts (§5.2 rule 4), other
// create paths surface an honest conflict instead of a 500.
func TestGatewayCreateExistingNameConflicts(t *testing.T) {
	ctx := context.Background()
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	g := NewGateway(cl)

	rel := &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{Name: "dup", Namespace: "proj-abc"},
		Spec:       kube.AgentReleaseSpec{Artifact: kube.ArtifactRef{Repository: "r", Digest: digest64('a')}},
	}
	if err := g.CreateRelease(ctx, rel); err != nil {
		t.Fatalf("first create: %v", err)
	}
	err := g.CreateRelease(ctx, &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{Name: "dup", Namespace: "proj-abc"},
		Spec:       kube.AgentReleaseSpec{Artifact: kube.ArtifactRef{Repository: "r", Digest: digest64('b')}},
	})
	if !errors.Is(err, ErrCRConflict) {
		t.Errorf("duplicate create = %v, want ErrCRConflict", err)
	}
	items, err := g.ListReleases(ctx, "proj-abc")
	if err != nil || len(items) != 1 {
		t.Errorf("list after duplicate create: %v (%d)", err, len(items))
	}
}

func TestGatewayAgentDefinitionCRUD(t *testing.T) {
	ctx := context.Background()
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	g := NewGateway(cl)

	d := &kube.AgentDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "def-1", Namespace: "proj-abc"},
		Spec: kube.AgentDefinitionSpec{
			ModelProfile: kube.ModelProfile{Provider: "Gateway", Model: "claude-fable-5-2"},
			Instructions: kube.Instructions{Inline: strPtr("You are an agent.")},
		},
	}
	if err := g.CreateAgentDefinition(ctx, d); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := g.GetAgentDefinition(ctx, "proj-abc", "def-1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Spec.ModelProfile.Provider != "Gateway" {
		t.Errorf("provider = %q", got.Spec.ModelProfile.Provider)
	}
	items, err := g.ListAgentDefinitions(ctx, "proj-abc")
	if err != nil || len(items) != 1 {
		t.Fatalf("list: %v (%d)", err, len(items))
	}
	updated, err := g.PatchAgentDefinition(ctx, "proj-abc", "def-1", &kube.AgentDefinitionSpec{
		ModelProfile: kube.ModelProfile{Provider: "Anthropic", Model: "claude-fable-5-2"},
		Instructions: kube.Instructions{Inline: strPtr("You are an agent.")},
	}, nil)
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if updated.Spec.ModelProfile.Provider != "Anthropic" {
		t.Errorf("patched provider = %q", updated.Spec.ModelProfile.Provider)
	}
}

func TestGatewayNoKube(t *testing.T) {
	g := NewGateway(nil)
	if _, err := g.GetRelease(context.Background(), "ns", "n"); !errors.Is(err, ErrNoKube) {
		t.Errorf("nil client get = %v, want ErrNoKube", err)
	}
	if err := g.CreateRelease(context.Background(), &kube.AgentRelease{}); !errors.Is(err, ErrNoKube) {
		t.Errorf("nil client create = %v, want ErrNoKube", err)
	}
}

func strPtr(s string) *string { return &s }
