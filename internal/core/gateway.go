package core

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	agentsv1alpha1 "github.com/weftplane/weftplane-operator/api/v1alpha1"

	"github.com/weftplane/weftplane-core/internal/kube"
)

// C4 CR gateway (design-core §6.2.2): the typed write/read path for the
// frozen agents.weftplane.io kinds. Gate's validating webhook is the
// authoritative enforcement at write time; this layer only resolves
// conflict/absence into typed errors the HTTP surface maps to problems.

var (
	// ErrNoKube: no cluster client (dev without kubeconfig, startup failure).
	ErrNoKube = errors.New("kube: cluster client unavailable")
	// ErrCRConflict: resourceVersion race on a conditional update (409).
	ErrCRConflict = errors.New("kube: resource version conflict")
	// ErrCRNotFound: the CR does not exist.
	ErrCRNotFound = errors.New("kube: resource not found")
)

// agentsAPIVersion is the shared group/version of every CR kind core writes
// (release, definition, MCPArtifact — one frozen C4 GV).
const agentsAPIVersion = "agents.weftplane.io/v1alpha1"

// Core-owned metadata annotations preserving C1 fields the frozen CR spec
// does not carry (additive metadata only — the operator webhook checks
// specific annotations and passes the rest through).
const (
	AnnArtifactType = "annotations.weftplane.io/artifact-type"
	AnnArtifactName = "annotations.weftplane.io/artifact-name"
	// AnnArtifactHistory carries the §5.2 rule 4 superseded artifact pins
	// (the frozen spec has no history field; additive metadata only — the
	// operator webhook passes unknown annotations through).
	AnnArtifactHistory = "annotations.weftplane.io/artifact-history"
	// AnnMCPDescriptorDigest/AnnMCPDescriptorRepository are the C-3
	// provenance pins: what registry /v1/resolve answered for the MCP
	// descriptor bundle (distinct from AnnDigest, which for image sources
	// is the IMAGE digest the caller resolved). Additive metadata — the
	// operator webhook passes unknown annotations through.
	AnnMCPDescriptorDigest     = "annotations.weftplane.io/mcp-descriptor-digest"
	AnnMCPDescriptorRepository = "annotations.weftplane.io/mcp-descriptor-repository"
)

// maxHistoryAnnotationBytes is the k8s metadata-annotations bound
// (TotalAnnotationSizeLimitB, 256KiB). It is a TOTAL across every
// annotation key on the object, not a per-key cap: the history annotation
// shares it with digest/type/name and any provenance pins, so trimming the
// history to this number alone still bricks the Update once the rest of
// the metadata grows.
const maxHistoryAnnotationBytes = 256 * 1024

const (
	// releaseDrainTimeout bounds the wait for a deleted release's
	// finalizer to release its name before a replacement is created.
	releaseDrainTimeout = 30 * time.Second
	// releaseDrainPoll is the re-check interval while draining.
	releaseDrainPoll = 200 * time.Millisecond
)

// annotationBudgetOverhead reserves room for the metadata envelope the
// byte count does not see (labels, finalizers, managed fields);
// annotationBudgetMargin keeps the write under the apiserver's limit even
// with drift between this accounting and admission's.
const (
	annotationBudgetOverhead = 4 * 1024
	annotationBudgetMargin   = 4 * 1024
)

// ErrHistoryBudgetExhausted: even the newest history entry cannot fit the
// CR's remaining annotation budget. The deploy refuses without writing
// anything (the caller maps it to 422) — writing it anyway would leave a
// CR every subsequent Update rejects.
var ErrHistoryBudgetExhausted = errors.New("kube: release history exceeds the CR annotation budget")

// Gateway wraps the controller-runtime client.
type Gateway struct {
	cl client.Client
}

// NewGateway builds the C4 gateway; nil client is valid (all calls fail
// ErrNoKube so dev-without-cluster degrades to explicit 503s).
func NewGateway(cl client.Client) *Gateway { return &Gateway{cl: cl} }

// isNotFound reports whether err is (or wraps) a k8s NotFound.
func isNotFound(err error) bool {
	return containsStatus(err, "NotFound")
}

// isConflict reports whether err is (or aggregates) a k8s Conflict.
func isConflict(err error) bool {
	return containsStatus(err, "Conflict")
}

// isAlreadyExists reports whether err is (or aggregates) a k8s
// AlreadyExists — create-on-existing. Mapped to ErrCRConflict (409), the
// RFC-conformant status for a request that conflicts with the target
// resource's current state; the release path upserts instead (§5.2 rule 4).
func isAlreadyExists(err error) bool {
	return containsStatus(err, "AlreadyExists")
}

// containsStatus walks error chains looking for a named apierrors reason.
func containsStatus(err error, reason string) bool {
	type reasoner interface{ Status() metav1.Status }
	for err != nil {
		if r, ok := err.(reasoner); ok && r.Status().Reason == metav1.StatusReason(reason) {
			return true
		}
		err = errors.Unwrap(err)
	}
	return false
}

// CreateRelease writes the AgentRelease CR: TypeMeta set, the digest
// annotation (webhook-enforced invariant) and Core-owned artifact metadata
// applied. The caller has already audited and authorized.
func (g *Gateway) CreateRelease(ctx context.Context, rel *kube.AgentRelease) error {
	if g.cl == nil {
		return ErrNoKube
	}
	rel.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentRelease"}
	if err := g.cl.Create(ctx, rel); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// GetRelease reads one CR in a project namespace.
func (g *Gateway) GetRelease(ctx context.Context, namespace, name string) (*kube.AgentRelease, error) {
	if g.cl == nil {
		return nil, ErrNoKube
	}
	rel := &kube.AgentRelease{}
	rel.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentRelease"}
	if err := g.cl.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, rel); err != nil {
		return nil, mapGatewayErr(err)
	}
	return rel, nil
}

// ListReleases returns the CRs in one project namespace.
func (g *Gateway) ListReleases(ctx context.Context, namespace string) ([]kube.AgentRelease, error) {
	if g.cl == nil {
		return nil, ErrNoKube
	}
	list := &kube.AgentReleaseList{}
	list.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentReleaseList"}
	if err := g.cl.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return nil, mapGatewayErr(err)
	}
	return list.Items, nil
}

// UpdateRelease writes a mutated AgentRelease — the §5.2 rule 4 upsert
// (re-deploying an existing name is a new revision of the same CR). The
// object's resourceVersion is the optimistic-concurrency precondition; a
// racing writer yields ErrCRConflict (409 — refetch + retry). Status is a
// subresource and stays operator-owned: the spec change bumps
// metadata.generation and the operator's maintainRevisions carries
// Status.Revision with it (§5.6).
func (g *Gateway) UpdateRelease(ctx context.Context, rel *kube.AgentRelease) error {
	if g.cl == nil {
		return ErrNoKube
	}
	if err := g.cl.Update(ctx, rel); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// CreateMCPArtifact writes the MCPArtifact CR (C-3, caller-supplied source
// per the ratified contract). Type is agentsv1alpha1 (the operator's api
// package is the canonical type home); the digest annotation is the
// webhook-enforced invariant — image sources pin the IMAGE digest, remote
// the descriptor digest.
func (g *Gateway) CreateMCPArtifact(ctx context.Context, m *agentsv1alpha1.MCPArtifact) error {
	if g.cl == nil {
		return ErrNoKube
	}
	m.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "MCPArtifact"}
	if err := g.cl.Create(ctx, m); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// GetMCPArtifact reads one CR in a project namespace.
func (g *Gateway) GetMCPArtifact(ctx context.Context, namespace, name string) (*agentsv1alpha1.MCPArtifact, error) {
	if g.cl == nil {
		return nil, ErrNoKube
	}
	m := &agentsv1alpha1.MCPArtifact{}
	m.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "MCPArtifact"}
	if err := g.cl.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, m); err != nil {
		return nil, mapGatewayErr(err)
	}
	return m, nil
}

// UpdateMCPArtifact writes a mutated MCPArtifact — the mcp re-deploy is a
// spec update of the same CR (rollback = re-deploy the previous source
// block; there is no revision history on MCP sources). The object's
// resourceVersion is the optimistic-concurrency precondition.
func (g *Gateway) UpdateMCPArtifact(ctx context.Context, m *agentsv1alpha1.MCPArtifact) error {
	if g.cl == nil {
		return ErrNoKube
	}
	if err := g.cl.Update(ctx, m); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// PatchRelease applies replicas/labels under optimistic concurrency: the
// fetch's resourceVersion is the precondition; a racing writer yields
// ErrCRConflict (409 — refetch + retry).
func (g *Gateway) PatchRelease(ctx context.Context, namespace, name string, replicas *int32, labels map[string]string) (*kube.AgentRelease, error) {
	rel, err := g.GetRelease(ctx, namespace, name)
	if err != nil {
		return nil, err
	}
	if replicas != nil {
		rel.Spec.Runtime.Replicas = replicas
	}
	if len(labels) > 0 {
		if rel.ObjectMeta.Labels == nil {
			rel.ObjectMeta.Labels = map[string]string{}
		}
		for k, v := range labels {
			rel.ObjectMeta.Labels[k] = v
		}
	}
	if g.cl == nil {
		return nil, ErrNoKube
	}
	if err := g.cl.Update(ctx, rel); err != nil {
		return nil, mapGatewayErr(err)
	}
	return rel, nil
}

// DeleteRelease retires the CR (§6.4: rollback is a new release; delete is
// the retire verb; the cleanup finalizer drives ordered drain).
func (g *Gateway) DeleteRelease(ctx context.Context, namespace, name string) error {
	if g.cl == nil {
		return ErrNoKube
	}
	rel := &kube.AgentRelease{}
	rel.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentRelease"}
	rel.ObjectMeta = metav1.ObjectMeta{Namespace: namespace, Name: name}
	if err := g.cl.Delete(ctx, rel); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// DeleteReleasePrecondition deletes only the object at the given
// resourceVersion, so a concurrent write between the caller's read and the
// delete surfaces as ErrCRConflict instead of being silently lost.
func (g *Gateway) DeleteReleasePrecondition(ctx context.Context, namespace, name, resourceVersion string) error {
	if g.cl == nil {
		return ErrNoKube
	}
	rel := &kube.AgentRelease{}
	rel.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentRelease"}
	rel.ObjectMeta = metav1.ObjectMeta{Namespace: namespace, Name: name}
	opts := &client.DeleteOptions{Preconditions: &metav1.Preconditions{ResourceVersion: &resourceVersion}}
	if err := g.cl.Delete(ctx, rel, opts); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// CreateAgentDefinition / GetAgentDefinition / ListAgentDefinitions /
// PatchAgentDefinition form the AgentDefinition CR proxy (§5.2).

func (g *Gateway) CreateAgentDefinition(ctx context.Context, d *kube.AgentDefinition) error {
	if g.cl == nil {
		return ErrNoKube
	}
	d.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentDefinition"}
	if err := g.cl.Create(ctx, d); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

func (g *Gateway) GetAgentDefinition(ctx context.Context, namespace, name string) (*kube.AgentDefinition, error) {
	if g.cl == nil {
		return nil, ErrNoKube
	}
	d := &kube.AgentDefinition{}
	d.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentDefinition"}
	if err := g.cl.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, d); err != nil {
		return nil, mapGatewayErr(err)
	}
	return d, nil
}

func (g *Gateway) ListAgentDefinitions(ctx context.Context, namespace string) ([]kube.AgentDefinition, error) {
	if g.cl == nil {
		return nil, ErrNoKube
	}
	list := &kube.AgentDefinitionList{}
	list.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentDefinitionList"}
	if err := g.cl.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return nil, mapGatewayErr(err)
	}
	return list.Items, nil
}

func (g *Gateway) PatchAgentDefinition(ctx context.Context, namespace, name string, spec *kube.AgentDefinitionSpec, labels map[string]string) (*kube.AgentDefinition, error) {
	d, err := g.GetAgentDefinition(ctx, namespace, name)
	if err != nil {
		return nil, err
	}
	if spec != nil {
		d.Spec = *spec
	}
	if len(labels) > 0 {
		if d.ObjectMeta.Labels == nil {
			d.ObjectMeta.Labels = map[string]string{}
		}
		for k, v := range labels {
			d.ObjectMeta.Labels[k] = v
		}
	}
	if err := g.cl.Update(ctx, d); err != nil {
		return nil, mapGatewayErr(err)
	}
	return d, nil
}

// GetAgentFleet reads one AgentFleet CR in the configured Fleet namespace.
func (g *Gateway) GetAgentFleet(ctx context.Context, namespace, name string) (*agentsv1alpha1.AgentFleet, error) {
	if g == nil || g.cl == nil {
		return nil, ErrNoKube
	}
	fleet := &agentsv1alpha1.AgentFleet{}
	fleet.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentFleet"}
	if err := g.cl.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, fleet); err != nil {
		return nil, mapGatewayErr(err)
	}
	return fleet, nil
}

// ListAgentFleets returns the AgentFleet CRs in the configured Fleet namespace.
func (g *Gateway) ListAgentFleets(ctx context.Context, namespace string) ([]agentsv1alpha1.AgentFleet, error) {
	if g == nil || g.cl == nil {
		return nil, ErrNoKube
	}
	list := &agentsv1alpha1.AgentFleetList{}
	list.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "AgentFleetList"}
	if err := g.cl.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return nil, mapGatewayErr(err)
	}
	return list.Items, nil
}

// AbortAgentFleet reads the current generation and stamps the abort
// annotation with a key-scoped JSON merge patch, preserving concurrently
// patched metadata such as Fleet's workspace marker. Apiserver conflicts
// still map to ErrCRConflict (409).
func (g *Gateway) AbortAgentFleet(ctx context.Context, namespace, name string, rollback bool) (*agentsv1alpha1.AgentFleet, error) {
	fleet, err := g.GetAgentFleet(ctx, namespace, name)
	if err != nil {
		return nil, err
	}
	value := strconv.FormatInt(fleet.Generation, 10)
	if rollback {
		value += ":rollback"
	}
	patchBody, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{kube.AnnFleetAbort: value},
		},
	})
	if err != nil {
		return nil, err
	}
	if err := g.cl.Patch(ctx, fleet, client.RawPatch(types.MergePatchType, patchBody)); err != nil {
		return nil, mapGatewayErr(err)
	}
	return fleet, nil
}

func mapGatewayErr(err error) error {
	switch {
	case isNotFound(err):
		return ErrCRNotFound
	case isConflict(err) || isAlreadyExists(err):
		return ErrCRConflict
	default:
		return err
	}
}

// CreateSandboxRun writes the SandboxRun CR into weftplane-system (D-13:
// studio never touches the API server — Core's SA is the sanctioned writer).
// The caller has validated, audited, and authorized.
func (g *Gateway) CreateSandboxRun(ctx context.Context, s *kube.SandboxRun) error {
	if g.cl == nil {
		return ErrNoKube
	}
	s.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "SandboxRun"}
	if err := g.cl.Create(ctx, s); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// GetSandboxRun reads one SandboxRun CR.
func (g *Gateway) GetSandboxRun(ctx context.Context, name string) (*kube.SandboxRun, error) {
	if g.cl == nil {
		return nil, ErrNoKube
	}
	s := &kube.SandboxRun{}
	s.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "SandboxRun"}
	s.ObjectMeta = metav1.ObjectMeta{Namespace: kube.SandboxSystemNamespace, Name: name}
	if err := g.cl.Get(ctx, client.ObjectKey{Namespace: kube.SandboxSystemNamespace, Name: name}, s); err != nil {
		return nil, mapGatewayErr(err)
	}
	return s, nil
}

// DeleteSandboxRun removes the CR; the Operator's finalizer does the rest
// (namespace teardown, lease revocation, budget close). NotFound maps to
// ErrCRNotFound so the HTTP surface can treat teardown as idempotent.
func (g *Gateway) DeleteSandboxRun(ctx context.Context, name string) error {
	if g.cl == nil {
		return ErrNoKube
	}
	s := &kube.SandboxRun{}
	s.TypeMeta = metav1.TypeMeta{APIVersion: agentsAPIVersion, Kind: "SandboxRun"}
	s.ObjectMeta = metav1.ObjectMeta{Namespace: kube.SandboxSystemNamespace, Name: name}
	if err := g.cl.Delete(ctx, s); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}

// ErrLeaseConflict: the named lease Secret is owned by a different
// SandboxRun (cross-sandbox token rotation is refused, not overwritten).
var ErrLeaseConflict = errors.New("kube: lease secret owned by another sandbox")

// WriteSandboxLeaseSecret writes the run-scoped gateway lease Secret in
// weftplane-system (key "token"), stamped with the owning CR's name. The
// lease token never rides the CR, logs, or audit payload — this write and
// the Secret itself are its only resting places. An existing Secret whose
// owner marker names the same CR (a retry after a failed CR create) is
// updated; a different owner is refused — ErrLeaseConflict — so one
// workspace's author cannot rotate another sandbox's lease.
func (g *Gateway) WriteSandboxLeaseSecret(ctx context.Context, name, crName, token string) error {
	if g.cl == nil {
		return ErrNoKube
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   kube.SandboxSystemNamespace,
			Annotations: map[string]string{kube.AnnSandboxOwner: crName},
		},
		Data: map[string][]byte{"token": []byte(token)},
	}
	if err := g.cl.Create(ctx, secret); err == nil {
		return nil
	} else if !isAlreadyExists(err) {
		return mapGatewayErr(err)
	}
	existing := &corev1.Secret{}
	if err := g.cl.Get(ctx, client.ObjectKey{Name: name, Namespace: kube.SandboxSystemNamespace}, existing); err != nil {
		return mapGatewayErr(err)
	}
	if existing.Annotations[kube.AnnSandboxOwner] != crName {
		return ErrLeaseConflict
	}
	if existing.Data == nil {
		existing.Data = map[string][]byte{}
	}
	existing.Data["token"] = []byte(token)
	if err := g.cl.Update(ctx, existing); err != nil {
		return mapGatewayErr(err)
	}
	return nil
}
