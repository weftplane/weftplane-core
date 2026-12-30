// Package kube is Core's C4 CR gateway substrate: minimal typed structs for
// the agents.weftplane.io/v1alpha1 kinds Core writes or proxies, matching
// the frozen schema (operator 608644f) field-for-field. Deliberately NOT an
// import of the operator module for the kinds Core owns locally — the
// dependency direction is operator → frozen CRDs, core → frozen CRDs.
//
// Exception (C-3 ruling 2026-11-22): kinds core never defines locally are
// used from the operator module's api package — the canonical type home —
// rather than duplicated here. MCPArtifact registers from there; a full
// AddToScheme of both packages would double-register the shared kinds.
package kube

import (
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"

	agentsv1alpha1 "github.com/weftplane/weftplane-operator/api/v1alpha1"
)

// GroupVersion is the frozen C4 contract (agents.weftplane.io/v1alpha1).
var GroupVersion = schema.GroupVersion{Group: "agents.weftplane.io", Version: "v1alpha1"}

// SchemeBuilder registers this package's types with a runtime scheme.
var SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}

// AddToScheme adds the agents.weftplane.io types to a runtime scheme.
var AddToScheme = SchemeBuilder.AddToScheme

// Annotations and conditions shared with the Operator's contract (§4.0). The
// digest-annotation check is NOT expressible in CRD validation CEL — the
// Gate validating webhook enforces it at write time, so Core must set it on
// every AgentRelease it writes (see operator api/v1alpha1 note).
const (
	AnnDigest     = "annotations.weftplane.io/digest"
	AnnDecisionID = "agents.weftplane.io/decision-id"
	// AnnWorkspace is the Core-owned workspace UUID marker on AgentRelease.
	// Caller PATCH only writes labels, so the annotation stays authoritative.
	AnnWorkspace = "weftplane.io/workspace"

	ConditionReady = "Ready"
)

// AnnSandbox is the SandboxRun marker annotation (design-studio §5.1);
// the value is always "true".
const AnnSandbox = "weftplane.io/sandbox"

// AnnReleaseDigest carries the published artifact's digest onto the
// SandboxRun so the Operator can pin the definition's release provenance.
// Optional; when present it must be a sha256 digest.
const AnnReleaseDigest = "weftplane.release.digest"

// AnnFleetAbort requests a manual AgentFleet abort; the value is the target
// generation, optionally suffixed ":rollback".
const AnnFleetAbort = "agents.weftplane.io/fleet-abort"

// AnnSandboxOwner marks the lease Secret's owning SandboxRun CR name.
// The Secret lives in the shared weftplane-system namespace with a
// caller-chosen name, so the marker is what stops one workspace's author
// from rotating another sandbox's lease token via a colliding secretName.
const AnnSandboxOwner = "weftplane.io/sandbox-name"

// SandboxSystemNamespace is the namespace Core writes the SandboxRun CR and
// lease Secret into (D-13: Core's SA is the sanctioned writer; the Operator
// creates the per-run wp-sbx-* workload namespace).
const SandboxSystemNamespace = "weftplane-system"

// ArtifactRef pins an OCI artifact by digest (§4.9). Channels resolve at
// write time, never at runtime (§5.4); the digest is the only authoritative
// reference.
type ArtifactRef struct {
	// Repository is `<registry-host>/<path>` (OCI distribution grammar; no
	// tag/digest suffix — the pin lives in Digest).
	Repository string `json:"repository"`
	// Digest is the immutable pin; enforced to sha256 form everywhere.
	Digest string `json:"digest"`
	// Version is informational only; the digest is authoritative.
	Version string `json:"version,omitempty"`
	// Path is layer-relative; traversal is rejected (§4.4).
	Path string `json:"path,omitempty"`
}

// ValueSource is plain data or a secret reference — never a literal secret
// Exactly one of the two sources must be set (CEL on the wire).
type ValueSource struct {
	// Value is plain configuration data; never a secret.
	Value string `json:"value,omitempty"`
	// SecretKeyRef is resolved by kubelet at pod start; the Operator never
	// reads it.
	SecretKeyRef *SecretKeyRef `json:"secretKeyRef,omitempty"`
}

// SecretKeyRef targets a key of a Secret in the same namespace.
type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// ConfigMapKeyRef targets a key of a ConfigMap in the same namespace.
type ConfigMapKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// LocalObjectRef names an object in the same namespace.
type LocalObjectRef struct {
	Name string `json:"name"`
}

// ObjectDigestRef names a same-namespace object plus its pinned digest.
type ObjectDigestRef struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// PinnedRef nests an ObjectDigestRef under a "ref" key — the on-wire shape
// of AgentDefinition.spec.skills/prompts items (§4.1).
type PinnedRef struct {
	Ref ObjectDigestRef `json:"ref"`
}

// RuntimeSpec is the release runtime: adapter selection plus workload shape
// (§4.2).
type RuntimeSpec struct {
	// Adapter is kagent | custom-agent; the default renders via kagent.
	Adapter string `json:"adapter,omitempty"`
	// Replicas defaults to 1; range 0..99.
	Replicas *int32 `json:"replicas,omitempty"`
	// Resources are the compute resource requirements (int-or-string
	// quantities preserved exactly).
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`
	// ImagePullSecrets are secret *references* only; kubelet resolves
	// them.
	ImagePullSecrets []LocalObjectRef `json:"imagePullSecrets,omitempty"`
	// ServiceAccountName must resolve to an existing SA in-namespace
	// (webhook check, §7.1).
	ServiceAccountName string `json:"serviceAccountName,omitempty"`
}

// AgentReleaseSpec is the desired state of a release (§4.2). The artifact
// pin is immutable: changing it is a new release, never an in-place
// mutation (§6.3).
type AgentReleaseSpec struct {
	// Artifact is THE reference: by digest, always (§5.1 rule 1).
	Artifact ArtifactRef `json:"artifact"`
	// DefinitionRef is an optional AgentDefinition overlay in the same
	// namespace.
	DefinitionRef *LocalObjectRef `json:"definitionRef,omitempty"`
	Runtime       RuntimeSpec     `json:"runtime,omitempty"`
	// Values are per-release config; exactly one of value | secretKeyRef per
	// entry, and secret-shaped keys may not carry a literal value.
	Values map[string]ValueSource `json:"values,omitempty"`
}

// StatusCommon is the observedGeneration + conditions preamble shared by
// statuses (§4.0).
type StatusCommon struct {
	ObservedGeneration int64              `json:"observedGeneration"`
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

// ChildRef identifies a rendered child and its canonical digest (§5.5
// digest-set).
type ChildRef struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Digest string `json:"digest,omitempty"`
}

// AgentReleaseStatus is the observed state of a release (§4.2/§4.9).
// Revision and AppliedFleetRevision are monotonic at the schema level
// (§5.6).
type AgentReleaseStatus struct {
	StatusCommon `json:",inline"`
	// Revision is monotonically increasing (§5.6).
	Revision int64 `json:"revision"`
	// AppliedFleetRevision mirrors agents.weftplane.io/fleet-revision (0 =
	// none); regressions are denied.
	AppliedFleetRevision int64      `json:"appliedFleetRevision"`
	Children             []ChildRef `json:"children,omitempty"`
	Endpoint             string     `json:"endpoint,omitempty"`
	// Adapter is the adapter that rendered (== spec.runtime.adapter).
	Adapter string `json:"adapter,omitempty"`
}

// AgentRelease binds an immutable artifact (by digest) to a target
// environment; it drives all reconciliation and carries deployment status
// (§4.2). Rollback creates a NEW release (§6.3).
// +kubebuilder:object:root=true
type AgentRelease struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentReleaseSpec   `json:"spec"`
	Status AgentReleaseStatus `json:"status,omitempty"`
}

// AgentReleaseList contains a list of AgentRelease.
// +kubebuilder:object:root=true
type AgentReleaseList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentRelease `json:"items"`
}

// ModelProfile selects the model provider and parameters (§4.1).
type ModelProfile struct {
	// Provider is an open string; adapters fail closed on
	// unmapped values.
	Provider string `json:"provider"`
	Model    string `json:"model"`
	// BaseURL is a self-hosted or gateway endpoint; never a secret.
	BaseURL string `json:"baseUrl,omitempty"`
	// Parameters are plain data only.
	Parameters map[string]string `json:"parameters,omitempty"`
	// APIKeySecretRef is required unless Provider is "Gateway" (key held by
	// the Gateway).
	APIKeySecretRef *SecretKeyRef `json:"apiKeySecretRef,omitempty"`
}

// Instructions is the system-prompt source; exactly one of the three
// sources (CEL on the wire).
type Instructions struct {
	Inline       *string          `json:"inline,omitempty"`
	ConfigMapRef *ConfigMapKeyRef `json:"configMapRef,omitempty"`
	ArtifactRef  *ArtifactRef     `json:"artifactRef,omitempty"`
}

// ToolRef references an MCPArtifact in the same namespace with an optional
// tool allowlist.
type ToolRef struct {
	MCPRef LocalObjectRef `json:"mcpRef"`
	// Tools is an allowlist; the subset check against the MCPArtifact is a
	// validating-webhook referential check (§3.4), not in-schema CEL.
	Tools []string `json:"tools,omitempty"`
}

// SubAgentRef names an AgentDefinition in the same namespace (§4.1).
type SubAgentRef struct {
	Name string `json:"name"`
}

// AgentDefinitionRuntime selects the rendering adapter (§4.1).
type AgentDefinitionRuntime struct {
	Adapter string `json:"adapter,omitempty"`
}

// AgentDefinitionSpec is the declarative shape of an agent — the identity
// half; AgentRelease is the deployment half (§4.1).
type AgentDefinitionSpec struct {
	Description  string       `json:"description,omitempty"`
	ModelProfile ModelProfile `json:"modelProfile"`
	Instructions Instructions `json:"instructions"`
	Tools        []ToolRef    `json:"tools,omitempty"`
	// Skills and Prompts items cross-check the named object's digest at
	// reconcile time — a cross-object check in the webhook/controller.
	Skills    []PinnedRef   `json:"skills,omitempty"`
	Prompts   []PinnedRef   `json:"prompts,omitempty"`
	SubAgents []SubAgentRef `json:"subAgents,omitempty"`
	// InputSchema and OutputSchema are JSON Schemas, preserved verbatim.
	InputSchema  *runtime.RawExtension  `json:"inputSchema,omitempty"`
	OutputSchema *runtime.RawExtension  `json:"outputSchema,omitempty"`
	Runtime      AgentDefinitionRuntime `json:"runtime,omitempty"`
}

// AgentDefinition is the identity half of an agent: model profile,
// instructions, tool/skill/prompt references, sub-agents, and I/O schemas
// (§4.1).
// +kubebuilder:object:root=true
type AgentDefinition struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentDefinitionSpec `json:"spec"`
	Status StatusCommon        `json:"status,omitempty"`
}

// AgentDefinitionList contains a list of AgentDefinition.
// +kubebuilder:object:root=true
type AgentDefinitionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentDefinition `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AgentRelease{}, &AgentReleaseList{}, &AgentDefinition{}, &AgentDefinitionList{})
	// C-3: the MCP source of truth is the operator's api package (canonical
	// type home) — core writes MCPArtifact CRs but does not redefine them.
	SchemeBuilder.Register(&agentsv1alpha1.MCPArtifact{}, &agentsv1alpha1.MCPArtifactList{})
	SchemeBuilder.Register(&SandboxRun{}, &SandboxRunList{})
	// AgentFleet is shared with Fleet/Operator; Core reads and aborts it.
	SchemeBuilder.Register(&agentsv1alpha1.AgentFleet{}, &agentsv1alpha1.AgentFleetList{})
}

// SandboxResources are the per-namespace ResourceQuota inputs (design-studio
// §5.1). CPU/memory are k8s quantity strings; Pods is a plain count.
type SandboxResources struct {
	CPU    string `json:"cpu"`
	Memory string `json:"memory"`
	Pods   int64  `json:"pods"`
}

// SandboxBudget carries the studio-computed clamped caps (§5.5), mirroring
// the operator CRD's spec.budget (api/v1alpha1/sandboxrun_types.go): both
// caps ride together, Minimum=0 at the schema, and a zero-value budget
// composes as absent (nil omits spec.budget entirely).
type SandboxBudget struct {
	// +kubebuilder:validation:Minimum=0
	TokenCap int64 `json:"tokenCap"`
	// +kubebuilder:validation:Minimum=0
	CostCapMicros int64 `json:"costCapMicros"`
}

// SandboxGatewayLease names the lease Secret the studio-api token rides in
// (written by Core's SA before the CR; the token itself never enters the
// CR). The name is pinned to the composer's derivation (wp-sbx-<runId>-lease)
// at validation; Core never writes a caller-chosen Secret.
type SandboxGatewayLease struct {
	SecretName string `json:"secretName"`
}

// SandboxRedaction selects the Lens redaction ruleset applied to run data.
type SandboxRedaction struct {
	Ruleset int64 `json:"ruleset"`
}

// SandboxTelemetry toggles the lens-ingest egress path.
type SandboxTelemetry struct {
	Ingest bool `json:"ingest"`
}

// SandboxRunSpec is the desired state of a sandbox test run (design-studio
// §5.1). Definition rides inline, hash-verified by Core at write time
// (OQ-studio-03): materialization must not depend on Studio being reachable.
type SandboxRunSpec struct {
	Workspace        string              `json:"workspace"`
	Project          string              `json:"project"`
	DefinitionDigest string              `json:"definitionDigest"`
	Definition       json.RawMessage     `json:"definition"`
	TTL              string              `json:"ttl"`
	Resources        SandboxResources    `json:"resources"`
	Budget           *SandboxBudget      `json:"budget,omitempty"`
	GatewayLease     SandboxGatewayLease `json:"gatewayLease"`
	EgressProfile    string              `json:"egressProfile"`
	Redaction        SandboxRedaction    `json:"redaction"`
	Telemetry        SandboxTelemetry    `json:"telemetry"`
}

// SandboxRunStatus is operator-owned: Core only reads it (the status
// subresource is never written by the provision path).
type SandboxRunStatus struct {
	Namespace     string             `json:"namespace,omitempty"`
	Conditions    []metav1.Condition `json:"conditions,omitempty"`
	ProvisionedAt *metav1.Time       `json:"provisionedAt,omitempty"`
	ExpiresAt     *metav1.Time       `json:"expiresAt,omitempty"`
}

// SandboxRun is one ephemeral test-run namespace request: Studio composes it,
// Core writes it (validated, via Core's SA), the Operator reconciles it and
// reaps it at the TTL deadline (design-studio §5).
// +kubebuilder:object:root=true
type SandboxRun struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SandboxRunSpec   `json:"spec"`
	Status SandboxRunStatus `json:"status,omitempty"`
}

// SandboxRunList contains a list of SandboxRun.
// +kubebuilder:object:root=true
type SandboxRunList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SandboxRun `json:"items"`
}

// DeepCopyObject implements runtime.Object.
func (r *SandboxRun) DeepCopyObject() runtime.Object { return deepCopyObject(r) }

// DeepCopyObject implements runtime.Object.
func (r *SandboxRunList) DeepCopyObject() runtime.Object { return deepCopyObject(r) }
