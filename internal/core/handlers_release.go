package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	agentsv1alpha1 "github.com/weftplane/weftplane-operator/api/v1alpha1"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

// §5.2 release + AgentDefinition surfaces (C4). Flow per §6.4: resolve →
// authorize → write-ahead audit (decision recorded BEFORE the action) → CR
// write → complete the audit outcome. Namespace-scoped handlers authorize on
// the project the namespace maps to; a missing mapping is 404.

func (s *Server) releaseRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/workspaces/{workspace}/releases", s.authenticated(s.handleReleaseList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/releases",
		s.authenticated(s.idempotent(s.handleReleaseCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/releases/{namespace}/{name}",
		s.authenticated(s.handleReleaseGet))
	mux.HandleFunc("PATCH /v1/workspaces/{workspace}/releases/{namespace}/{name}",
		s.authenticated(s.idempotent(s.handleReleasePatch)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/releases/{namespace}/{name}",
		s.authenticated(s.idempotent(s.handleReleaseDelete)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/releases/{namespace}/{name}/describe",
		s.authenticated(s.handleReleaseDescribe))

	mux.HandleFunc("GET /v1/workspaces/{workspace}/agent_definitions", s.authenticated(s.handleDefinitionList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/agent_definitions",
		s.authenticated(s.idempotent(s.handleDefinitionCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/agent_definitions/{namespace}/{name}",
		s.authenticated(s.handleDefinitionGet))
	mux.HandleFunc("PATCH /v1/workspaces/{workspace}/agent_definitions/{namespace}/{name}",
		s.authenticated(s.idempotent(s.handleDefinitionPatch)))
}

// resolveReleaseScope maps the path to (workspace, project) for a CR in a
// project namespace, writing the 404 problem when the mapping fails.
func (s *Server) resolveReleaseScope(w http.ResponseWriter, r *http.Request) (store.Workspace, store.Project, bool) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return store.Workspace{}, store.Project{}, false
	}
	p, err := s.st.GetProjectByNamespace(r.Context(), ws.ID, r.PathValue("namespace"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Project namespace not found", Status: http.StatusNotFound,
		})
		return store.Workspace{}, store.Project{}, false
	}
	if err != nil {
		internal(w, r)
		return store.Workspace{}, store.Project{}, false
	}
	return ws, p, true
}

func releaseTarget(ws store.Workspace, p store.Project, name string) rbac.Target {
	return rbac.Target{
		WorkspaceID: ws.ID, ProjectID: p.ID,
		Kind: "release", ResourceID: p.Namespace + "/" + name,
	}
}

func (s *Server) writeProblemKube(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrNoKube):
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "kube-unavailable", Title: "Cluster client unavailable",
			Status: http.StatusServiceUnavailable,
		})
	case errors.Is(err, ErrCRNotFound):
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Resource not found", Status: http.StatusNotFound,
		})
	case errors.Is(err, ErrCRConflict):
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "conflict", Title: "Concurrent modification; refetch and retry",
			Status: http.StatusConflict,
		})
	case containsStatus(err, "Invalid") && strings.Contains(err.Error(), "Too long") && strings.Contains(err.Error(), "annotations"):
		// Belt for the history budget: if the apiserver still rejects an
		// oversized annotation (accounting drift, a foreign writer), the
		// caller gets the same truthful 422 instead of a 500.
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:   "history-budget-exhausted",
			Title:  "CR annotations exceed the apiserver's total annotation budget",
			Status: http.StatusUnprocessableEntity,
		})
	default:
		internal(w, r)
	}
}

// rbacSnapshotCap bounds the rule snapshot inside an audit payload.
const rbacSnapshotCap = 4096

// rbacSnapshot renders the decision's rule text:
// the target-matching bindings with their effect on the action, stamped
// with the rbac_version they were read at. Nil on any error or when the
// principal is unresolved — the snapshot is context; the write-ahead
// decision row never blocks on it (same availability-first posture as the
// audit Append itself).
func (s *Server) rbacSnapshot(ctx context.Context, p Principal, ruleAction rbac.Action, t rbac.Target) json.RawMessage {
	if p.Type == "" {
		return nil
	}
	version, err := s.st.RBACVersion(ctx)
	if err != nil {
		return nil
	}
	bindings, err := s.bindings.Bindings(ctx, p.Type, p.ID, nil,
		func(ctx context.Context) ([]rbac.Binding, error) { return s.collectBindings(ctx, p) })
	if err != nil {
		return nil
	}
	vb := rbac.ViewFor(rbac.Subject{Type: p.Type, ID: p.ID}, ruleAction, t, bindings)
	for i := len(vb); i >= 0; i-- {
		snap := map[string]any{
			"version":   version,
			"action":    string(ruleAction),
			"bindings":  vb[:i],
			"truncated": i < len(vb),
		}
		doc, err := json.Marshal(snap)
		if err == nil && len(doc) <= rbacSnapshotCap {
			return json.RawMessage(doc)
		}
	}
	return nil
}

// auditPayload merges the rule snapshot into a write-ahead payload under
// "rbac"; payloads are already-bounded JSON so the merge cannot explode.
func (s *Server) auditPayload(ctx context.Context, p Principal, ruleAction rbac.Action, t rbac.Target, payload []byte) []byte {
	snap := s.rbacSnapshot(ctx, p, ruleAction, t)
	if snap == nil {
		return payload
	}
	var base map[string]any
	if err := json.Unmarshal(payload, &base); err != nil || base == nil {
		base = map[string]any{}
	}
	base["rbac"] = json.RawMessage(snap)
	return mustJSON(base)
}

// auditRelease records the write-ahead decision (own tx: the mutation is
// a CR write, not a DB tx) and returns its id for completion.
func (s *Server) auditRelease(r *http.Request, ws store.Workspace, action, resourceID string, p Principal, payload []byte) *store.AuditEntry {
	e := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: ws.ID,
		Action: action, ResourceType: "release", ResourceID: resourceID,
		RequestID: httpx.RequestID(r), Payload: payload,
	}
	if err := s.st.Append(r.Context(), e); err != nil && s.log != nil {
		s.log.Warn("audit write-ahead failed", "action", action, "err", err)
	}
	return e
}

// deployRequest is the §5.3 DeployRequest (C1 contract; deviations:
// name, runtime, seam below).
type deployRequest struct {
	Project  string `json:"project"`
	Name     string `json:"name"`
	Artifact struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		Digest     string `json:"digest"`
		Version    string `json:"version"`
		Channel    string `json:"channel"`
		Repository string `json:"repository"`
	} `json:"artifact"`
	Target struct {
		Cluster  string `json:"cluster"`
		Replicas *int32 `json:"replicas"`
	} `json:"target"`
	Runtime struct {
		Adapter            string                       `json:"adapter"`
		ServiceAccountName string                       `json:"serviceAccountName"`
		Resources          *corev1.ResourceRequirements `json:"resources"`
		ImagePullSecrets   []kube.LocalObjectRef        `json:"imagePullSecrets"`
	} `json:"runtime"`
	Values map[string]kube.ValueSource `json:"values"`
	// MCP is the caller-supplied MCPArtifact spec (C-3, ratified): the CLI
	// resolves the source — the registry descriptor's container field is an
	// unvalidated free string and carries no image digest, so the source
	// block rides the deploy and the resolve pins the descriptor
	// digest+repo server-side as provenance.
	MCP *agentsv1alpha1.MCPArtifactSpec `json:"mcp,omitempty"`
}

// mcpSourceRE mirrors the CRD's Repository pattern (kubebuilder marker on
// MCPImageSource.Repository — the OCI distribution grammar).
var mcpSourceRE = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)

// mcpDigestRE mirrors MCPImageSource.Digest's pattern.
var mcpDigestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// mcpSubdomainRE mirrors the SecretKeyRef/ConfigMapKeyRef Name pattern
// (DNS-1123 subdomain); mcpKeyRE mirrors the Key charset pattern.
var (
	mcpSubdomainRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	mcpKeyRE       = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
)

// mcpHeaderNameRE mirrors HeaderSource.Name's pattern.
var mcpHeaderNameRE = regexp.MustCompile(`^[a-zA-Z0-9-]+$`)

// validateMCPSpec mirrors the MCPArtifact CRD validation (the CEL rules on
// MCPSource/MCPArtifactSpec plus the structural bounds) EXACTLY — core does
// not improve on the CRD contract (lead ruling); the operator webhook is
// the second enforcement. The error string is the CLI-facing 400 detail.
func validateMCPSpec(spec *agentsv1alpha1.MCPArtifactSpec) error {
	sources := 0
	if spec.Source.Image != nil {
		sources++
	}
	if spec.Source.Remote != nil {
		sources++
	}
	if spec.Source.Stdio != nil {
		sources++
	}
	if sources != 1 {
		return errors.New("mcp.source: exactly one of image, remote, stdio is required")
	}
	switch spec.Transport {
	case "stdio", "sse", "streamable-http":
	default:
		return errors.New("mcp.transport: must be stdio, sse, or streamable-http")
	}
	switch {
	case spec.Source.Image != nil:
		img := spec.Source.Image
		if len(img.Repository) > 255 || !mcpSourceRE.MatchString(img.Repository) {
			return errors.New("mcp.source.image.repository: invalid OCI repository path")
		}
		if !mcpDigestRE.MatchString(img.Digest) {
			return errors.New("mcp.source.image.digest: must be sha256:<64 hex> (the CLI resolves the image digest)")
		}
		// Port 0 = absent on the wire; the CRD structural default (8080)
		// applies at admission, so only an explicit out-of-range port
		// rejects here — the exact mirror of Minimum=1/Maximum=65535.
		if img.Port != 0 && (img.Port < 1 || img.Port > 65535) {
			return errors.New("mcp.source.image.port: must be 1-65535")
		}
		if err := validateConfigMapKeyRef(img.ArgsFrom, "mcp.source.image.argsFrom"); err != nil {
			return err
		}
	case spec.Source.Remote != nil:
		u := spec.Source.Remote.URL
		if len(u) > 2048 || !strings.HasPrefix(u, "https://") {
			return errors.New("mcp.source.remote.url: must be https and at most 2048 bytes")
		}
		if spec.Transport != "sse" && spec.Transport != "streamable-http" {
			return errors.New("mcp.transport: incompatible with the remote source")
		}
	case spec.Source.Stdio != nil:
		if spec.Transport != "stdio" {
			return errors.New("mcp.transport: incompatible with the stdio source")
		}
	}
	if len(spec.Tools) > 50 {
		return errors.New("mcp.tools: at most 50 entries")
	}
	seen := map[string]bool{}
	for _, t := range spec.Tools {
		if t.Name == "" || len(t.Name) > 255 {
			return errors.New("mcp.tools[].name: required, at most 255 bytes")
		}
		if len(t.Description) > 1024 {
			return errors.New("mcp.tools[].description: at most 1024 bytes")
		}
		if seen[t.Name] {
			return errors.New("mcp.tools[].name: must be unique")
		}
		seen[t.Name] = true
	}
	for _, c := range spec.Capabilities {
		switch c {
		case "tools", "resources", "prompts", "sampling", "roots":
		default:
			return errors.New("mcp.capabilities[]: unknown capability " + c)
		}
	}
	for _, h := range spec.HeadersFrom {
		if len(h.Name) < 1 || len(h.Name) > 128 || !mcpHeaderNameRE.MatchString(h.Name) {
			return errors.New("mcp.headersFrom[].name: must match ^[a-zA-Z0-9-]+$ and be 1-128 bytes")
		}
		if len(h.SecretKeyRef.Name) < 1 || len(h.SecretKeyRef.Name) > 253 || !mcpSubdomainRE.MatchString(h.SecretKeyRef.Name) {
			return errors.New("mcp.headersFrom[].secretKeyRef.name: must be a DNS-1123 subdomain")
		}
		if len(h.SecretKeyRef.Key) < 1 || len(h.SecretKeyRef.Key) > 253 || !mcpKeyRE.MatchString(h.SecretKeyRef.Key) {
			return errors.New("mcp.headersFrom[].secretKeyRef.key: invalid Secret key")
		}
	}
	return nil
}

// validateConfigMapKeyRef mirrors ConfigMapKeyRef's CRD patterns —
// refs that would die at admission surface here as a decode
// 400 instead of a post-admission 500 (fail-closed either way).
func validateConfigMapKeyRef(ref *agentsv1alpha1.ConfigMapKeyRef, field string) error {
	if ref == nil {
		return nil
	}
	if len(ref.Name) < 1 || len(ref.Name) > 253 || !mcpSubdomainRE.MatchString(ref.Name) {
		return errors.New(field + ".name: must be a DNS-1123 subdomain")
	}
	if len(ref.Key) < 1 || len(ref.Key) > 253 || !mcpKeyRE.MatchString(ref.Key) {
		return errors.New(field + ".key: invalid ConfigMap key")
	}
	return nil
}

var artifactTypes = map[string]bool{"agent": true, "mcp": true, "skill": true, "prompt": true}

// Artifact field bounds that persist into the CR spec and ride the
// history annotation: an unbounded version or repository could make one
// history entry exceed the 256KiB annotation cap and the trim silently
// drop the just-appended superseded pin (the audit-trail guarantee the
// cap exists for). repository enforces the DeployRequest contract bound
// (openapi maxLength 255); version's bound is new and documented there.
const (
	maxArtifactRepository = 255
	maxArtifactVersion    = 1024
)

func (s *Server) handleReleaseCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	p, _ := principalOf(r)
	var req deployRequest
	if err := decodeJSON(r, &req); err != nil || req.Project == "" || req.Name == "" ||
		req.Artifact.Name == "" || !artifactTypes[req.Artifact.Type] ||
		len(req.Artifact.Version) > maxArtifactVersion ||
		len(req.Artifact.Repository) > maxArtifactRepository {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid deploy request", Status: http.StatusBadRequest,
		})
		return
	}
	if req.Target.Cluster != "" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:   "validation-failed",
			Title:  "target.cluster routing is not supported by Core; create the AgentFleet separately",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	// C-3: a type=mcp deploy carries the caller-supplied MCPArtifactSpec,
	// validated to the CRD's exact contract (the CEL mirror). The source
	// block IS the pin, so the F4 digest/version/channel requirement does
	// not apply.
	if req.Artifact.Type == "mcp" {
		if req.MCP == nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid deploy request: mcp spec required when artifact.type=mcp",
				Status: http.StatusBadRequest,
			})
			return
		}
		if err := validateMCPSpec(req.MCP); err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid deploy request",
				Detail: err.Error(), Status: http.StatusBadRequest,
			})
			return
		}
	}
	// F4: the frozen CRD pins digest+repository; either comes from the
	// request or is resolved below (§7.1). A bare name is unresolvable.
	if req.Artifact.Type != "mcp" &&
		req.Artifact.Digest == "" && req.Artifact.Version == "" && req.Artifact.Channel == "" {
		unpinnedProblem(w, r, "digest, version, or channel required")
		return
	}
	proj, err := s.st.GetProjectByName(r.Context(), ws.ID, req.Project)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Project not found", Status: http.StatusNotFound,
		})
		return
	}
	if err != nil {
		internal(w, r)
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseWrite, releaseTarget(ws, proj, req.Name)) {
		return
	}
	if _, gerr := s.gateway.GetRelease(r.Context(), proj.Namespace, req.Name); errors.Is(gerr, ErrCRNotFound) {
		count, cerr := s.countWorkspaceReleases(r, ws.ID)
		if cerr != nil {
			internal(w, r)
			return
		}
		if !s.checkQuota(w, r, &ws, int64(count), "maxReleases", "max_releases") {
			return
		}
	}

	// New AgentRelease writes refuse while Gate's validating
	// webhook is absent (policy.enforced=false override honored upstream in
	// the watcher).
	if s.policy != nil && !s.policy.Enforced() {
		policyGateProblem(w, r)
		return
	}

	// Write-ahead: the decision row commits before the action (§6.4
	// step 1 precedes the pre-check).
	audit := s.auditRelease(r, ws, "release.create", proj.Namespace+"/"+req.Name, p,
		s.auditPayload(r.Context(), p, rbac.ActionReleaseWrite, releaseTarget(ws, proj, req.Name),
			mustJSON(map[string]any{"project": req.Project, "digest": req.Artifact.Digest})))

	// F4 §7.1: resolve the ref through Registry C2. Resolution is
	// authoritative for digest + policy_state when it answers
	// — including negative answers: a 4xx (unknown artifact,
	// tombstone, visibility refusal) refuses the deploy as unpinned rather
	// than deferring. Only an OUTAGE (transport/5xx) defers to admission
	// (§6.4 — Gate's webhook is the sole enforcement, and admission pulls
	// publish state independently with unavailable ⇒ deny).
	verification := map[string]any{}
	// mcpDescriptorDigest/Repo are what resolve answered for the mcp
	// descriptor bundle (C-3 provenance); empty when the registry never
	// answered (nil client or outage defer).
	var mcpDescriptorDigest, mcpDescriptorRepo string
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, releaseTarget(ws, proj, req.Name)))
	if s.registry != nil {
		res, err := s.registry.Resolve(r.Context(), cx, req.Artifact.Type, req.Artifact.Name,
			req.Artifact.Version, req.Artifact.Digest, req.Artifact.Channel)
		switch {
		case err == nil:
			req.Artifact.Digest = res.Digest
			// The registry answer is authoritative for the repository too
			// (L-1): a caller-supplied value that disagrees with what the
			// registry actually resolved would pin a CR pointing somewhere
			// the artifact is not. A caller-supplied repository still
			// governs when the registry never answers (test seam —
			// nil client or outage defer below).
			req.Artifact.Repository = res.Repo
			if req.Artifact.Type == "mcp" {
				mcpDescriptorDigest, mcpDescriptorRepo = res.Digest, res.Repo
			}
			verification["policyState"] = res.PolicyState
			// Policy-pending artifacts refuse at deploy until a
			// publish decision exists — deploy admission never evaluates
			// publish-only rules, so the pending state is the only guard.
			if res.PolicyState == "pending" {
				s.completeAudit(r.Context(), audit, "failure",
					errors.New("artifact policy_state=pending"))
				httpx.WriteProblem(w, r, httpx.Problem{
					Type:   "policy-pending",
					Title:  "Artifact publish decision pending; deploys refused (S-core-1.1)",
					Status: http.StatusUnprocessableEntity,
				})
				return
			}
			// Cosign status is advisory metadata: surfaced, never decided.
			if v, err := s.registry.Verification(r.Context(), cx, res.ArtifactID, res.Version); err == nil && v.Cosign.Status != "" {
				verification["cosignStatus"] = v.Cosign.Status
			}
		case errors.Is(err, spoke.ErrUnavailable):
			if s.log != nil {
				s.log.Warn("registry resolve unavailable; deferring to admission", "err", err)
			}
		default:
			// A definite "no" from the registry must not ride into
			// admission as a silent defer — pinned callers included.
			s.completeAuditDetail(r.Context(), audit, "failure",
				mustJSON(map[string]any{"resolve": err.Error()}))
			unpinnedProblem(w, r, "artifact reference refused by the registry")
			return
		}
	}
	// The agent path's hard unresolved check. mcp deploys pin differently:
	// image sources carry their own digest, and a remote source without a
	// resolved descriptor digest has no honest annotation — admission has
	// no independent pull state for MCP descriptors, so refuse rather than
	// write a CR the webhook must deny (fail-closed posture).
	if req.Artifact.Type != "mcp" && (req.Artifact.Digest == "" || req.Artifact.Repository == "") {
		s.completeAudit(r.Context(), audit, "failure", errors.New("unresolved artifact reference"))
		unpinnedProblem(w, r, "artifact could not be resolved to a digest+repository")
		return
	}
	if req.Artifact.Type == "mcp" && req.MCP.Source.Remote != nil && mcpDescriptorDigest == "" {
		s.completeAudit(r.Context(), audit, "failure", errors.New("remote mcp without a resolved descriptor digest"))
		unpinnedProblem(w, r, "remote MCP requires a registry-resolved descriptor digest")
		return
	}
	if req.Artifact.Type == "mcp" {
		s.deployMCPArtifact(w, r, ws, proj, req, audit, cx, verification, mcpDescriptorDigest, mcpDescriptorRepo)
		return
	}

	rel := &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{
			Name: req.Name, Namespace: proj.Namespace,
			Annotations: map[string]string{
				kube.AnnDigest:    req.Artifact.Digest,
				AnnArtifactType:   req.Artifact.Type,
				AnnArtifactName:   req.Artifact.Name,
				kube.AnnWorkspace: ws.ID,
			},
		},
		Spec: kube.AgentReleaseSpec{
			Artifact: kube.ArtifactRef{
				Repository: req.Artifact.Repository,
				Digest:     req.Artifact.Digest,
				Version:    req.Artifact.Version,
			},
			Runtime: kube.RuntimeSpec{
				Adapter:            req.Runtime.Adapter,
				Replicas:           req.Target.Replicas,
				Resources:          req.Runtime.Resources,
				ImagePullSecrets:   req.Runtime.ImagePullSecrets,
				ServiceAccountName: req.Runtime.ServiceAccountName,
			},
			Values: req.Values,
		},
	}
	if rel.Spec.Runtime.Adapter == "" {
		rel.Spec.Runtime.Adapter = "kagent"
	}
	if rel.Spec.Runtime.ServiceAccountName == "" {
		rel.Spec.Runtime.ServiceAccountName = "default"
	}
	// The operator resolves spec.definitionRef (agentrelease_inputs.go — a
	// missing overlay is RenderFailed), so the deploy must name it: the
	// AgentDefinition overlay is expected to be created (C4) under the
	// agent artifact's own name in the release namespace. Non-agent
	// artifacts have no overlay; the operator fails closed on those.
	if req.Artifact.Type == "agent" {
		rel.Spec.DefinitionRef = &kube.LocalObjectRef{Name: req.Artifact.Name}
	}

	// F4 step 2: the advisory Gate pre-check (fast feedback; never
	// authoritative — §6.4). Deny (or require-approval: admission would
	// block the write) skips the CR and records outcome=failure with the
	// rule ids; an unavailable Gate proceeds — the validating webhook
	// decides. The eval's policySetHash rides the audit row when
	// one was produced (content-bound evidence of the rule set in
	// force at decision time).
	pc, ok := s.evalDeployPrecheck(w, r, cx, ws.Name, spoke.OperationCreate, audit, rel, verification)
	if !ok {
		return
	}

	if err := s.gateway.CreateRelease(r.Context(), rel); err != nil {
		if !errors.Is(err, ErrCRConflict) {
			s.completeAudit(r.Context(), audit, "failure", err)
			s.writeProblemKube(w, r, err)
			return
		}
		// §5.2 rule 4: re-deploying an existing release name is a new
		// revision, never a duplicate CR and never a 500. The superseded pin
		// rides the Core-owned history annotation. A create cannot race a
		// resourceVersion, so ErrCRConflict here is create-on-existing; if
		// the CR vanished in between, the refetch surfaces it honestly.
		var existing *kube.AgentRelease
		var gerr error
		for attempt := 0; ; attempt++ {
			// Re-read on each attempt: a concurrent writer between the
			// fetch and the delete wins the precondition, and the rebuild
			// must see the state that actually exists.
			existing, gerr = s.gateway.GetRelease(r.Context(), proj.Namespace, req.Name)
			if gerr != nil {
				s.completeAudit(r.Context(), audit, "failure", gerr)
				s.writeProblemKube(w, r, gerr)
				return
			}
			pinMoved := existing.Spec.Artifact.Digest != req.Artifact.Digest ||
				existing.Spec.Artifact.Repository != req.Artifact.Repository
			if !pinMoved {
				rel, err = s.upsertRelease(existing, req, ws.ID)
				if err != nil {
					s.completeAudit(r.Context(), audit, "failure", err)
					if errors.Is(err, ErrHistoryBudgetExhausted) {
						httpx.WriteProblem(w, r, httpx.Problem{
							Type:   "history-budget-exhausted",
							Title:  "Release history exceeds the CR annotation budget",
							Status: http.StatusUnprocessableEntity,
							Detail: "The release CR's annotations leave no room for the superseded pin; nothing was written. Shrink the release's annotations or retire it before re-deploying.",
						})
						return
					}
					internal(w, r)
					return
				}
				// The upsert is a different admission: the webhook sees
				// Operation UPDATE with the mutated object, not the create
				// simulation above.
				pc, ok = s.evalDeployPrecheck(w, r, cx, ws.Name, spoke.OperationUpdate, audit, rel, verification)
				if !ok {
					return
				}
				// C-4: a re-deploy that skipped the pre-check (gate
				// unavailable) must not leave a parked decision's annotation
				// standing — the stale decisionId would survive the supersede.
				if !pc.parked && pc.decisionID == "" {
					delete(rel.Annotations, kube.AnnDecisionID)
				}
				if err := s.gateway.UpdateRelease(r.Context(), rel); err != nil {
					s.completeAudit(r.Context(), audit, "failure", err)
					s.writeProblemKube(w, r, err)
					return
				}
				break
			}
			// Operator §6.3 makes spec.artifact immutable: a pin move is a
			// new AgentRelease object, not an in-place spec mutation. Replace
			// the CR under the same logical name after the advisory pre-check
			// (a deny must not cost the caller the existing release).
			rel, err = s.replaceRelease(existing, req, ws.ID)
			if err != nil {
				s.completeAudit(r.Context(), audit, "failure", err)
				if errors.Is(err, ErrHistoryBudgetExhausted) {
					httpx.WriteProblem(w, r, httpx.Problem{
						Type:   "history-budget-exhausted",
						Title:  "Release history exceeds the CR annotation budget",
						Status: http.StatusUnprocessableEntity,
						Detail: "The release CR's annotations leave no room for the superseded pin; nothing was written. Shrink the release's annotations or retire it before re-deploying.",
					})
					return
				}
				internal(w, r)
				return
			}
			pc, ok = s.evalDeployPrecheck(w, r, cx, ws.Name, spoke.OperationCreate, audit, rel, verification)
			if !ok {
				return
			}
			// The delete is conditioned on the fetched resourceVersion: a
			// concurrent patch/re-deploy surfaces as a conflict, not as
			// silently lost metadata, and the loop rebuilds from fresh state.
			if err := s.gateway.DeleteReleasePrecondition(r.Context(), proj.Namespace, req.Name, existing.ResourceVersion); err != nil {
				if errors.Is(err, ErrCRConflict) && attempt < 2 {
					continue
				}
				s.completeAudit(r.Context(), audit, "failure", err)
				s.writeProblemKube(w, r, err)
				return
			}
			// The operator drains the old release before its finalizer
			// releases the name; creating before the delete completes is
			// AlreadyExists, not a retryable conflict. Wait for the name.
			if err := s.waitReleaseGone(r.Context(), proj.Namespace, req.Name); err != nil {
				s.completeAudit(r.Context(), audit, "failure", err)
				httpx.WriteProblem(w, r, httpx.Problem{
					Type:   "unavailable",
					Title:  "Release replacement timed out",
					Status: http.StatusServiceUnavailable,
					Detail: "The superseded release is still draining; retry the deploy.",
				})
				return
			}
			if err := s.gateway.CreateRelease(r.Context(), rel); err != nil {
				// The delete already happened: restore the old object so a
				// failed replacement never leaves the release absent.
				_ = s.gateway.CreateRelease(r.Context(), restorableRelease(existing))
				s.completeAudit(r.Context(), audit, "failure", err)
				s.writeProblemKube(w, r, err)
				return
			}
			break
		}
	}
	s.emitEvent(r.Context(), store.Event{
		Type: store.EventReleaseCreated, Subject: string(rel.UID), WorkspaceID: ws.ID,
		Data: mustJSON(map[string]any{
			"workspaceId": ws.ID, "workspace": ws.Name, "project": proj.Name,
			"namespace": proj.Namespace, "name": rel.Name, "digest": rel.Spec.Artifact.Digest,
			"repository": rel.Spec.Artifact.Repository, "version": rel.Spec.Artifact.Version,
			"artifactType": req.Artifact.Type, "artifactName": req.Artifact.Name,
			"revision": rel.Status.Revision, "parked": pc.parked,
		}),
	})
	if pc.parked {
		// §6.4 park seam: the CR holds the desired state; the 202 names the
		// pending decision. Resume is Gate's controller flipping the policy
		// condition — core has no reconciler in this flow and relays only.
		s.completeAuditDetail(r.Context(), audit, "success",
			mustJSON(map[string]any{"parked": true, "decisionId": pc.decisionID,
				"policySetHash": pc.policySetHash}))
		writeJSON(w, http.StatusAccepted, map[string]any{
			"state": "awaiting_approval", "decisionId": pc.decisionID, "ruleIds": pc.ruleIDs,
		})
		return
	}
	if pc.policySetHash != "" {
		s.completeAuditDetail(r.Context(), audit, "success",
			mustJSON(map[string]any{"policySetHash": pc.policySetHash}))
	} else {
		s.completeAudit(r.Context(), audit, "success", nil)
	}
	writeJSON(w, http.StatusCreated, renderRelease(rel, ws.Name, proj.Name, verification))
}

// artifactHistoryEntry is one superseded pin in the Core-owned release
// history (§5.2 rule 4: the prior digest remains in history).
type artifactHistoryEntry struct {
	Digest     string `json:"digest"`
	Repository string `json:"repository,omitempty"`
	Version    string `json:"version,omitempty"`
	Type       string `json:"type,omitempty"`
	Name       string `json:"name,omitempty"`
	// Revision is the Status.Revision the pin was current at (operator
	// §5.6; 0 until its first reconcile).
	Revision   int64  `json:"revision"`
	RecordedAt string `json:"recordedAt"`
}

// upsertRelease mutates an existing AgentRelease into its next revision
// (§5.2 rule 4): the new artifact pin, runtime, and values replace the old;
// the superseded pin rides the Core-owned history annotation (the frozen
// spec has no history field). The fetched object's metadata (UID, labels,
// resourceVersion) is preserved — the Update's optimistic-concurrency
// precondition — and Status stays operator-owned (subresource).
func (s *Server) upsertRelease(existing *kube.AgentRelease, req deployRequest, workspaceID string) (*kube.AgentRelease, error) {
	hist, err := buildHistory(existing, req, workspaceID)
	if err != nil {
		return nil, err
	}
	if existing.Annotations == nil {
		existing.Annotations = map[string]string{}
	}
	existing.Spec.Artifact = kube.ArtifactRef{
		Repository: req.Artifact.Repository,
		Digest:     req.Artifact.Digest,
		Version:    req.Artifact.Version,
	}
	existing.Spec.Runtime = kube.RuntimeSpec{
		Adapter:            req.Runtime.Adapter,
		Replicas:           req.Target.Replicas,
		Resources:          req.Runtime.Resources,
		ImagePullSecrets:   req.Runtime.ImagePullSecrets,
		ServiceAccountName: req.Runtime.ServiceAccountName,
	}
	if existing.Spec.Runtime.Adapter == "" {
		existing.Spec.Runtime.Adapter = "kagent"
	}
	if existing.Spec.Runtime.ServiceAccountName == "" {
		existing.Spec.Runtime.ServiceAccountName = "default"
	}
	existing.Spec.Values = req.Values
	// A type switch must not leave the previous artifact's overlay behind:
	// the operator renders DefinitionRef (RenderFailed on a missing one, and
	// a wrong one points the release at a foreign agent).
	if req.Artifact.Type == "agent" {
		existing.Spec.DefinitionRef = &kube.LocalObjectRef{Name: req.Artifact.Name}
	} else {
		existing.Spec.DefinitionRef = nil
	}
	existing.Annotations[kube.AnnDigest] = req.Artifact.Digest
	existing.Annotations[AnnArtifactType] = req.Artifact.Type
	existing.Annotations[AnnArtifactName] = req.Artifact.Name
	existing.Annotations[AnnArtifactHistory] = hist
	existing.Annotations[kube.AnnWorkspace] = workspaceID
	return existing, nil
}

// buildHistory returns the marshaled history annotation with the superseded
// pin appended. The history shares the CR's TOTAL metadata-annotation budget
// (k8s caps the sum across all annotation keys at 256KiB, not per key):
// digest/type/name and every other pin ride the same pool, so a history
// trimmed to the cap alone still bricks the write once the rest of the
// metadata grows. The history and decision-id KEYS ride that pool too —
// reserve them up front (the park path stamps the decision id after this
// write). Trim the OLDEST entries until the marshaled history fits what the
// rest of the object leaves; a newest entry that cannot fit even alone
// refuses the deploy — nothing pruned, nothing written — instead of
// stranding the release behind a permanent 500.
func buildHistory(existing *kube.AgentRelease, req deployRequest, workspaceID string) (string, error) {
	entry := artifactHistoryEntry{
		Digest:     existing.Spec.Artifact.Digest,
		Repository: existing.Spec.Artifact.Repository,
		Version:    existing.Spec.Artifact.Version,
		Type:       existing.Annotations[AnnArtifactType],
		Name:       existing.Annotations[AnnArtifactName],
		Revision:   existing.Status.Revision,
		RecordedAt: time.Now().UTC().Format(timeRFC3339),
	}
	hist := []artifactHistoryEntry{}
	if ann := existing.Annotations[AnnArtifactHistory]; ann != "" {
		if err := json.Unmarshal([]byte(ann), &hist); err != nil {
			return "", fmt.Errorf("release history annotation: %w", err)
		}
	}
	hist = append(hist, entry)
	others := len(AnnArtifactHistory) + len(kube.AnnDecisionID) +
		len(kube.AnnDigest) + len(req.Artifact.Digest) +
		len(AnnArtifactType) + len(req.Artifact.Type) +
		len(AnnArtifactName) + len(req.Artifact.Name) +
		len(kube.AnnWorkspace) + len(workspaceID)
	for k, v := range existing.Annotations {
		switch k {
		case AnnArtifactHistory, kube.AnnDigest, AnnArtifactType, AnnArtifactName, kube.AnnWorkspace:
		default:
			others += len(k) + len(v)
		}
	}
	budget := maxHistoryAnnotationBytes - others - annotationBudgetOverhead - annotationBudgetMargin
	raw := mustJSON(hist)
	for len(raw) > budget && len(hist) > 1 {
		hist = hist[1:]
		raw = mustJSON(hist)
	}
	if len(raw) > budget {
		return "", ErrHistoryBudgetExhausted
	}
	return string(raw), nil
}

// replaceRelease builds the fresh AgentRelease object that supersedes an
// existing one when the artifact pin moves. The operator CRD makes
// spec.artifact immutable (§6.3: changing the pin is a new release, never an
// in-place mutation), so Core honors the same rule: a re-deploy with a new
// pin replaces the CR object under the same logical release name, carrying
// the Core-owned history annotation. The new object is a CREATE from
// admission's point of view, so the require-approval verdict binds a fresh
// generation (the old approval cannot cover different bytes).
func (s *Server) replaceRelease(existing *kube.AgentRelease, req deployRequest, workspaceID string) (*kube.AgentRelease, error) {
	hist, err := buildHistory(existing, req, workspaceID)
	if err != nil {
		return nil, err
	}
	// Carry caller metadata across the replacement (labels and annotations
	// set via PATCH are not re-derivable); the pin keys and history are
	// overwritten below, and a stale decision binding is dropped.
	ann := make(map[string]string, len(existing.Annotations)+4)
	for k, v := range existing.Annotations {
		if k == kube.AnnDecisionID {
			continue
		}
		ann[k] = v
	}
	ann[kube.AnnDigest] = req.Artifact.Digest
	ann[AnnArtifactType] = req.Artifact.Type
	ann[AnnArtifactName] = req.Artifact.Name
	ann[AnnArtifactHistory] = hist
	ann[kube.AnnWorkspace] = workspaceID
	rel := &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{
			Name: req.Name, Namespace: existing.Namespace,
			Labels:      existing.Labels,
			Annotations: ann,
		},
		Spec: kube.AgentReleaseSpec{
			Artifact: kube.ArtifactRef{
				Repository: req.Artifact.Repository,
				Digest:     req.Artifact.Digest,
				Version:    req.Artifact.Version,
			},
			Runtime: kube.RuntimeSpec{
				Adapter:            req.Runtime.Adapter,
				Replicas:           req.Target.Replicas,
				Resources:          req.Runtime.Resources,
				ImagePullSecrets:   req.Runtime.ImagePullSecrets,
				ServiceAccountName: req.Runtime.ServiceAccountName,
			},
			Values: req.Values,
		},
	}
	if rel.Spec.Runtime.Adapter == "" {
		rel.Spec.Runtime.Adapter = "kagent"
	}
	if rel.Spec.Runtime.ServiceAccountName == "" {
		rel.Spec.Runtime.ServiceAccountName = "default"
	}
	if req.Artifact.Type == "agent" {
		rel.Spec.DefinitionRef = &kube.LocalObjectRef{Name: req.Artifact.Name}
	}
	return rel, nil
}

// waitReleaseGone blocks until the deleted release name is free. The
// operator's finalizer drains children before releasing the object, so a
// delete is not instantaneous; a create racing the terminating object is
// AlreadyExists and would otherwise strand the replacement.
func (s *Server) waitReleaseGone(ctx context.Context, namespace, name string) error {
	deadline := time.Now().Add(releaseDrainTimeout)
	for {
		if _, err := s.gateway.GetRelease(ctx, namespace, name); errors.Is(err, ErrCRNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("release %s/%s still terminating after %s", namespace, name, releaseDrainTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(releaseDrainPoll):
		}
	}
}

// restorableRelease strips server-populated metadata from a fetched release
// so it can be re-created as-is after a failed replacement (a create rejects
// a UID or resourceVersion on the object).
func restorableRelease(existing *kube.AgentRelease) *kube.AgentRelease {
	return &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{
			Name:        existing.Name,
			Namespace:   existing.Namespace,
			Labels:      existing.Labels,
			Annotations: existing.Annotations,
		},
		Spec: existing.Spec,
	}
}

// applyMCPPins stamps the C-3 annotation set on an MCPArtifact: image
// sources pin the IMAGE digest (the webhook-checked invariant — it must
// equal spec.source.image.digest), remote/stdio pin the descriptor bundle
// digest when resolve answered (remote's format-only webhook rule needs
// it; stdio is exempt). The descriptor digest+repo ride the provenance
// annotations whenever available; a stale provenance from a previous
// deploy is deleted when resolve did not answer this time.
func applyMCPPins(m *agentsv1alpha1.MCPArtifact, req deployRequest, descriptorDigest, descriptorRepo string) {
	if m.Annotations == nil {
		m.Annotations = map[string]string{}
	}
	m.Annotations[AnnArtifactType] = req.Artifact.Type
	m.Annotations[AnnArtifactName] = req.Artifact.Name
	switch {
	case req.MCP.Source.Image != nil:
		m.Annotations[kube.AnnDigest] = req.MCP.Source.Image.Digest
	case descriptorDigest != "":
		m.Annotations[kube.AnnDigest] = descriptorDigest
	default:
		delete(m.Annotations, kube.AnnDigest)
	}
	if descriptorDigest != "" {
		m.Annotations[AnnMCPDescriptorDigest] = descriptorDigest
	} else {
		delete(m.Annotations, AnnMCPDescriptorDigest)
	}
	if descriptorRepo != "" {
		m.Annotations[AnnMCPDescriptorRepository] = descriptorRepo
	} else {
		delete(m.Annotations, AnnMCPDescriptorRepository)
	}
}

// deployMCPArtifact is the C-3 mcp write path (artifact.type=mcp): the
// caller-supplied MCPArtifactSpec rides the deploy (the registry
// descriptor's container field is an unvalidated free string — the CLI
// resolves the source); the resolve's descriptor digest+repo are pinned
// server-side as provenance. Re-deploying an existing name is a spec
// update of the same CR — rollback is re-deploying the previous source
// block, and there is no revision history on MCP sources. Policy and
// audit flow are the agent path's, evaluated on the MCPArtifact CR.
func (s *Server) deployMCPArtifact(w http.ResponseWriter, r *http.Request, ws store.Workspace, proj store.Project, req deployRequest, audit *store.AuditEntry, cx spoke.Context, verification map[string]any, descriptorDigest, descriptorRepo string) {
	mcp := &agentsv1alpha1.MCPArtifact{
		ObjectMeta: metav1.ObjectMeta{Name: req.Name, Namespace: proj.Namespace},
		Spec:       *req.MCP,
	}
	applyMCPPins(mcp, req, descriptorDigest, descriptorRepo)
	pin := mcp.Annotations[kube.AnnDigest]
	repo := descriptorRepo
	if img := req.MCP.Source.Image; img != nil {
		repo = img.Repository
	}

	pc, ok := s.evalPrecheck(w, r, cx, ws.Name, spoke.OperationCreate, audit, "MCPArtifact", mcp, pin, repo, verification)
	if !ok {
		return
	}
	if err := s.gateway.CreateMCPArtifact(r.Context(), mcp); err != nil {
		if !errors.Is(err, ErrCRConflict) {
			s.completeAudit(r.Context(), audit, "failure", err)
			s.writeProblemKube(w, r, err)
			return
		}
		// Re-deploy of an existing name: spec update of the same CR. The
		// fetched object's metadata (UID, labels, resourceVersion) is the
		// optimistic-concurrency precondition; status stays operator-owned.
		existing, gerr := s.gateway.GetMCPArtifact(r.Context(), proj.Namespace, req.Name)
		if gerr != nil {
			s.completeAudit(r.Context(), audit, "failure", gerr)
			s.writeProblemKube(w, r, gerr)
			return
		}
		mcp = existing
		mcp.Spec = *req.MCP
		applyMCPPins(mcp, req, descriptorDigest, descriptorRepo)
		pin = mcp.Annotations[kube.AnnDigest]
		// The update is a different admission: the webhook sees Operation
		// UPDATE with the mutated object, not the create simulation above.
		pc, ok = s.evalPrecheck(w, r, cx, ws.Name, spoke.OperationUpdate, audit, "MCPArtifact", mcp, pin, repo, verification)
		if !ok {
			return
		}
		// C-4 symmetric: drop a stale parked decision on a
		// precheck-skip re-deploy (see the agent upsert branch).
		if !pc.parked && pc.decisionID == "" {
			delete(mcp.Annotations, kube.AnnDecisionID)
		}
		if err := s.gateway.UpdateMCPArtifact(r.Context(), mcp); err != nil {
			s.completeAudit(r.Context(), audit, "failure", err)
			s.writeProblemKube(w, r, err)
			return
		}
	}
	if pc.parked {
		// §6.4 park seam: the CR holds the desired state; the 202 names the
		// pending decision. Resume is Gate's controller flipping the policy
		// condition — core has no reconciler in this flow and relays only.
		s.completeAuditDetail(r.Context(), audit, "success",
			mustJSON(map[string]any{"parked": true, "decisionId": pc.decisionID,
				"policySetHash": pc.policySetHash}))
		writeJSON(w, http.StatusAccepted, map[string]any{
			"state": "awaiting_approval", "decisionId": pc.decisionID, "ruleIds": pc.ruleIDs,
		})
		return
	}
	if pc.policySetHash != "" {
		s.completeAuditDetail(r.Context(), audit, "success",
			mustJSON(map[string]any{"policySetHash": pc.policySetHash}))
	} else {
		s.completeAudit(r.Context(), audit, "success", nil)
	}
	writeJSON(w, http.StatusCreated, renderMCPArtifact(mcp, ws.Name, proj.Name, verification))
}

// renderMCPArtifact is the §5.3 release-shape response for a type=mcp
// deploy: the pin digests ride artifact, the caller-supplied spec rides
// mcp, verification (policyState/cosignStatus/decisionId) rides resolve.
func renderMCPArtifact(m *agentsv1alpha1.MCPArtifact, workspace, project string, verification map[string]any) map[string]any {
	artifact := map[string]any{
		"type": m.Annotations[AnnArtifactType],
		"name": m.Annotations[AnnArtifactName],
	}
	if v := m.Annotations[kube.AnnDigest]; v != "" {
		artifact["digest"] = v
	}
	if v := m.Annotations[AnnMCPDescriptorDigest]; v != "" {
		artifact["descriptorDigest"] = v
	}
	if v := m.Annotations[AnnMCPDescriptorRepository]; v != "" {
		artifact["descriptorRepository"] = v
	}
	if len(verification) > 0 {
		artifact["verification"] = verification
	}
	var conditions []any
	for _, c := range m.Status.Conditions {
		conditions = append(conditions, map[string]any{
			"type": c.Type, "status": string(c.Status), "reason": c.Reason,
			"message": c.Message, "lastTransitionTime": c.LastTransitionTime.UTC().Format(timeRFC3339),
		})
	}
	return map[string]any{
		"id":              string(m.UID),
		"name":            m.Name,
		"namespace":       m.Namespace,
		"workspace":       workspace,
		"project":         project,
		"artifact":        artifact,
		"mcp":             m.Spec,
		"resourceVersion": m.ResourceVersion,
		"conditions":      conditions,
		"createdAt":       m.CreationTimestamp.UTC().Format(timeRFC3339),
	}
}

// evalDeployPrecheck is the §6.4 advisory pre-check shared by the create
// and update paths. It is an admission simulation (ledger ruling
// 2026-11-20): the eval runs under the principal the validating webhook
// will see (the SA that writes this CR, whose mappings resolve — the HTTP
// caller's UUID form never matches iam.k8s_identity_mappings), presents
// the full CR the webhook would receive (metadata carries the canonical
// pin annotation the digest-pinned baseline probes — a bare spec has none;
// SpecDigest mirrors spec.artifact.digest, bug 3), and uses the operation
// admission would see (CREATE fresh, UPDATE for the §5.2 rule 4 upsert).
// The forwarded context presents the simulated principal (Actor-Type
// "service" per gate's own self-call convention; the caller's role is not
// the SA's) so Gate's header-over-body preference lands on the same value;
// Workspace is advisory (Gate re-derives it from the mapping, as admission
// does). Deny → failure audit + 422 problem, false returned;
// require-approval → the §6.4 park seam: the CR write PROCEEDS (the parked
// release is the stored CR) and the caller answers 202 awaiting_approval —
// Gate's controller writes the ApprovalPending condition and resume is the
// condition flip, never a decide-response. Unavailable → warn + proceed
// (the validating webhook is the sole enforcement).
type precheckOutcome struct {
	policySetHash string
	decisionID    string
	ruleIDs       []string
	parked        bool
}

func (s *Server) evalDeployPrecheck(w http.ResponseWriter, r *http.Request, cx spoke.Context, wsName, op string, audit *store.AuditEntry, rel *kube.AgentRelease, verification map[string]any) (precheckOutcome, bool) {
	return s.evalPrecheck(w, r, cx, wsName, op, audit, "AgentRelease", rel,
		rel.Spec.Artifact.Digest, rel.Spec.Artifact.Repository, verification)
}

// evalPrecheck is the kind-generic admission simulation (C-3: MCPArtifact
// CRs eval identically — the pin digest is the annotation value, the repo
// is the descriptor repo or image repository). obj is the full CR the
// webhook would receive; the park branch stamps AnnDecisionID on it.
func (s *Server) evalPrecheck(w http.ResponseWriter, r *http.Request, cx spoke.Context, wsName, op string, audit *store.AuditEntry, kind string, obj metav1.Object, digest, repo string, verification map[string]any) (precheckOutcome, bool) {
	if s.gate == nil {
		return precheckOutcome{}, true
	}
	if s.admissionPrincipal == "" {
		if s.log != nil {
			s.log.Warn("gate pre-check skipped: admission principal unknown (no mounted service-account token)")
		}
		return precheckOutcome{}, true
	}
	simCx := cx
	simCx.ActorType = "service"
	simCx.ActorID = s.admissionPrincipal
	simCx.Role = ""
	ev, err := s.gate.Eval(r.Context(), simCx, spoke.EvalRequest{
		EvalPoint:  spoke.EvalDeployPrecheck,
		RequestID:  cx.RequestID,
		Username:   s.admissionPrincipal,
		Operation:  op,
		Kind:       kind,
		Namespace:  obj.GetNamespace(),
		Name:       obj.GetName(),
		Workspace:  wsName,
		SpecDigest: digest,
		Repo:       repo,
		Digest:     digest,
		Object:     mustJSON(obj),
	})
	switch {
	case err != nil:
		if s.log != nil {
			s.log.Warn("gate pre-check unavailable; proceeding to admission", "err", err)
		}
	case ev.Decision == "require-approval":
		// Park, not refuse: the desired state is legitimate and the CR is
		// its holding cell. Core never enforces the resume — the flipped
		// §6.4 policy condition is what the operator waits on.
		ann := obj.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
			obj.SetAnnotations(ann)
		}
		ann[kube.AnnDecisionID] = ev.DecisionID
		return precheckOutcome{policySetHash: ev.PolicySetHash, decisionID: ev.DecisionID,
			ruleIDs: ev.RuleIDs, parked: true}, true
	case ev.Decision != "allow":
		s.completeAuditDetail(r.Context(), audit, "failure",
			mustJSON(map[string]any{"precheck": "deny", "decisionId": ev.DecisionID,
				"ruleIds": ev.RuleIDs, "policySetHash": ev.PolicySetHash}))
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:    "policy-denied",
			Title:   "Policy pre-check denied",
			Status:  http.StatusUnprocessableEntity,
			Detail:  ev.Message,
			RuleIDs: ev.RuleIDs,
		})
		return precheckOutcome{}, false
	default:
		ann := obj.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
			obj.SetAnnotations(ann)
		}
		ann[kube.AnnDecisionID] = ev.DecisionID
		verification["decisionId"] = ev.DecisionID
		return precheckOutcome{policySetHash: ev.PolicySetHash, decisionID: ev.DecisionID}, true
	}
	return precheckOutcome{}, true
}

func (s *Server) handleReleaseList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	field, desc, ok := parseListSort(w, r, "id", "name", "namespace", "project", "workspace", "revision", "createdAt")
	if !ok {
		return
	}
	if field == "" {
		field, desc = "createdAt", true
	}
	projs, _, err := listAllPages(r.Context(), func(ctx context.Context, cur string, lim int) ([]store.Project, string, int, error) {
		return s.st.ListProjects(ctx, ws.ID, cur, lim)
	})
	if err != nil {
		writeListError(w, r, err)
		return
	}
	all := []map[string]any{}
	for _, proj := range projs {
		rels, err := s.gateway.ListReleases(r.Context(), proj.Namespace)
		if err != nil {
			s.writeProblemKube(w, r, err)
			return
		}
		for i := range rels {
			all = append(all, renderRelease(&rels[i], ws.Name, proj.Name, nil))
		}
	}
	cursor, limit := listPageParams(r)
	page, next, total, err := sortAndPageByField(all, cursor, limit, desc, field)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, page, next, total,
		"id", "name", "namespace", "workspace", "project", "artifact", "runtime",
		"revision", "resourceVersion", "history", "conditions", "createdAt")
}

func (s *Server) countWorkspaceReleases(r *http.Request, workspaceID string) (int, error) {
	nsList, err := s.st.ListProjectNamespaces(r.Context(), workspaceID)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, ns := range nsList {
		rels, err := s.gateway.ListReleases(r.Context(), ns)
		if err != nil {
			return 0, err
		}
		total += len(rels)
	}
	return total, nil
}

func (s *Server) handleReleaseGet(w http.ResponseWriter, r *http.Request) {
	ws, proj, ok := s.resolveReleaseScope(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseRead, releaseTarget(ws, proj, r.PathValue("name"))) {
		return
	}
	rel, err := s.gateway.GetRelease(r.Context(), proj.Namespace, r.PathValue("name"))
	if err != nil {
		s.writeProblemKube(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, renderRelease(rel, ws.Name, proj.Name, nil))
}

// reservedLabelDomain reports whether a label key's DNS prefix falls under
// a domain reserved for the platform or Kubernetes: the
// release PATCH merges caller labels into the CR's ObjectMeta, and a
// merged weftplane.io/kubernetes.io/k8s.io label could forge selection or
// ownership semantics that controllers and selectors trust. The apiserver
// already rejects syntactically invalid keys — this gates the valid-but-
// reserved ones.
func reservedLabelDomain(key string) bool {
	prefix, _, ok := strings.Cut(key, "/")
	if !ok {
		return false
	}
	for _, dom := range []string{"weftplane.io", "kubernetes.io", "k8s.io"} {
		if prefix == dom || strings.HasSuffix(prefix, "."+dom) {
			return true
		}
	}
	return false
}

func (s *Server) handleReleasePatch(w http.ResponseWriter, r *http.Request) {
	ws, proj, ok := s.resolveReleaseScope(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseWrite, releaseTarget(ws, proj, r.PathValue("name"))) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Replicas *int32            `json:"replicas"`
		Labels   map[string]string `json:"labels"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid release patch", Status: http.StatusBadRequest,
		})
		return
	}
	for k := range req.Labels {
		if reservedLabelDomain(k) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type:  "validation-failed",
				Title: "Invalid release patch",
				Detail: "label key " + k +
					" falls under a domain reserved for the platform or Kubernetes",
				Status: http.StatusUnprocessableEntity,
			})
			return
		}
	}
	audit := s.auditRelease(r, ws, "release.patch", proj.Namespace+"/"+r.PathValue("name"), p,
		s.auditPayload(r.Context(), p, rbac.ActionReleaseWrite, releaseTarget(ws, proj, r.PathValue("name")),
			mustJSON(map[string]any{"replicas": req.Replicas})))
	rel, err := s.gateway.PatchRelease(r.Context(), proj.Namespace, r.PathValue("name"), req.Replicas, req.Labels)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderRelease(rel, ws.Name, proj.Name, nil))
}

func (s *Server) handleReleaseDelete(w http.ResponseWriter, r *http.Request) {
	ws, proj, ok := s.resolveReleaseScope(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseWrite, releaseTarget(ws, proj, r.PathValue("name"))) {
		return
	}
	p, _ := principalOf(r)
	audit := s.auditRelease(r, ws, "release.delete", proj.Namespace+"/"+r.PathValue("name"), p,
		s.auditPayload(r.Context(), p, rbac.ActionReleaseWrite,
			releaseTarget(ws, proj, r.PathValue("name")), []byte("{}")))
	if err := s.gateway.DeleteRelease(r.Context(), proj.Namespace, r.PathValue("name")); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleReleaseDescribe(w http.ResponseWriter, r *http.Request) {
	ws, proj, ok := s.resolveReleaseScope(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseRead, releaseTarget(ws, proj, r.PathValue("name"))) {
		return
	}
	rel, err := s.gateway.GetRelease(r.Context(), proj.Namespace, r.PathValue("name"))
	if err != nil {
		s.writeProblemKube(w, r, err)
		return
	}
	out := map[string]any{"release": renderRelease(rel, ws.Name, proj.Name, nil)}
	if ref := rel.Spec.DefinitionRef; ref != nil {
		if def, err := s.gateway.GetAgentDefinition(r.Context(), proj.Namespace, ref.Name); err == nil {
			out["definition"] = renderDefinition(def, ws.Name)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// renderRelease is the §5.3 Release schema over a CR. artifact.type/name
// ride Core-owned annotations (the frozen spec has no such fields);
// verification (cosignStatus/policyState/decisionId) rides the F4 resolve
// when provided.
func renderRelease(rel *kube.AgentRelease, workspace, project string, verification map[string]any) map[string]any {
	artifact := map[string]any{
		"digest":     rel.Spec.Artifact.Digest,
		"repository": rel.Spec.Artifact.Repository,
	}
	if len(verification) > 0 {
		artifact["verification"] = verification
	}
	if v := rel.Spec.Artifact.Version; v != "" {
		artifact["version"] = v
	}
	if v := rel.Annotations[AnnArtifactType]; v != "" {
		artifact["type"] = v
	}
	if v := rel.Annotations[AnnArtifactName]; v != "" {
		artifact["name"] = v
	}
	runtimeOut := map[string]any{
		"adapter": rel.Spec.Runtime.Adapter,
	}
	if rel.Spec.Runtime.Replicas != nil {
		runtimeOut["replicas"] = *rel.Spec.Runtime.Replicas
	}
	if v := rel.Spec.Runtime.ServiceAccountName; v != "" {
		runtimeOut["serviceAccountName"] = v
	}
	// §5.2 rule 4: superseded pins ride the Core-owned history annotation
	// (the timeline source). Omitted when absent or malformed —
	// a foreign annotation must never break the render.
	var history []artifactHistoryEntry
	if ann := rel.Annotations[AnnArtifactHistory]; ann != "" {
		if err := json.Unmarshal([]byte(ann), &history); err != nil {
			history = nil
		}
	}
	var conditions []any
	for _, c := range rel.Status.Conditions {
		conditions = append(conditions, map[string]any{
			"type": c.Type, "status": string(c.Status), "reason": c.Reason,
			"message": c.Message, "lastTransitionTime": c.LastTransitionTime.UTC().Format(timeRFC3339),
		})
	}
	out := map[string]any{
		"id":              string(rel.UID),
		"name":            rel.Name,
		"namespace":       rel.Namespace,
		"workspace":       workspace,
		"project":         project,
		"artifact":        artifact,
		"runtime":         runtimeOut,
		"revision":        rel.Status.Revision,
		"resourceVersion": rel.ResourceVersion,
		"conditions":      conditions,
		"createdAt":       rel.CreationTimestamp.UTC().Format(timeRFC3339),
	}
	if history != nil {
		out["history"] = history
	}
	return out
}

// AgentDefinition proxy (C4). The contract's workspace-level endpoint needs
// a project namespace: optional `project` in the body, defaulting to
// the workspace's only project when exactly one exists.

func (s *Server) handleDefinitionCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Name    string                   `json:"name"`
		Project string                   `json:"project"`
		Spec    kube.AgentDefinitionSpec `json:"spec"`
	}
	if err := decodeJSON(r, &req); err != nil || !validName(req.Name) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid AgentDefinition", Status: http.StatusBadRequest,
		})
		return
	}
	proj, ok := s.resolveDefinitionProject(w, r, ws, req.Project)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseWrite, rbac.Target{
		WorkspaceID: ws.ID, ProjectID: proj.ID, Kind: "agent_definition",
		ResourceID: proj.Namespace + "/" + req.Name,
	}) {
		return
	}
	defTarget := rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID, Kind: "agent_definition",
		ResourceID: proj.Namespace + "/" + req.Name}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: ws.ID,
		Action: "definition.create", ResourceType: "agent_definition",
		ResourceID: defTarget.ResourceID, RequestID: httpx.RequestID(r),
		Payload: s.auditPayload(r.Context(), p, rbac.ActionReleaseWrite, defTarget, []byte("{}")),
	}
	if err := s.st.Append(r.Context(), audit); err != nil && s.log != nil {
		s.log.Warn("audit write-ahead failed", "action", "definition.create", "err", err)
	}
	def := &kube.AgentDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: req.Name, Namespace: proj.Namespace},
		Spec:       req.Spec,
	}
	if err := s.gateway.CreateAgentDefinition(r.Context(), def); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, renderDefinition(def, ws.Name))
}

// resolveDefinitionProject: explicit project name, or the workspace's only
// project; 422 when ambiguous.
func (s *Server) resolveDefinitionProject(w http.ResponseWriter, r *http.Request, ws store.Workspace, project string) (store.Project, bool) {
	if project != "" {
		p, err := s.st.GetProjectByName(r.Context(), ws.ID, project)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Project not found", Status: http.StatusNotFound,
			})
			return store.Project{}, false
		}
		if err != nil {
			internal(w, r)
			return store.Project{}, false
		}
		return p, true
	}
	namespaces, err := s.st.ListProjectNamespaces(r.Context(), ws.ID)
	if err != nil {
		internal(w, r)
		return store.Project{}, false
	}
	if len(namespaces) != 1 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "project-required", Title: "Workspace has multiple projects; specify project",
			Status: http.StatusUnprocessableEntity,
		})
		return store.Project{}, false
	}
	p, err := s.st.GetProjectByNamespace(r.Context(), ws.ID, namespaces[0])
	if err != nil {
		internal(w, r)
		return store.Project{}, false
	}
	return p, true
}

func (s *Server) handleDefinitionList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	field, desc, ok := parseListSort(w, r, "name", "namespace", "workspace", "resourceVersion", "createdAt")
	if !ok {
		return
	}
	if field == "" {
		field, desc = "createdAt", true
	}
	namespaces, err := s.st.ListProjectNamespaces(r.Context(), ws.ID)
	if err != nil {
		internal(w, r)
		return
	}
	all := []map[string]any{}
	for _, ns := range namespaces {
		defs, err := s.gateway.ListAgentDefinitions(r.Context(), ns)
		if err != nil {
			s.writeProblemKube(w, r, err)
			return
		}
		for i := range defs {
			all = append(all, renderDefinition(&defs[i], ws.Name))
		}
	}
	cursor, limit := listPageParams(r)
	page, next, total, err := sortAndPageByField(all, cursor, limit, desc, field)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, page, next, total,
		"name", "namespace", "workspace", "spec", "resourceVersion", "createdAt")
}

func (s *Server) handleDefinitionGet(w http.ResponseWriter, r *http.Request) {
	ws, proj, ok := s.resolveReleaseScope(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseRead, rbac.Target{
		WorkspaceID: ws.ID, ProjectID: proj.ID, Kind: "agent_definition",
		ResourceID: proj.Namespace + "/" + r.PathValue("name"),
	}) {
		return
	}
	def, err := s.gateway.GetAgentDefinition(r.Context(), proj.Namespace, r.PathValue("name"))
	if err != nil {
		s.writeProblemKube(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, renderDefinition(def, ws.Name))
}

func (s *Server) handleDefinitionPatch(w http.ResponseWriter, r *http.Request) {
	ws, proj, ok := s.resolveReleaseScope(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseWrite, rbac.Target{
		WorkspaceID: ws.ID, ProjectID: proj.ID, Kind: "agent_definition",
		ResourceID: proj.Namespace + "/" + r.PathValue("name"),
	}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Name    string                   `json:"name"`
		Project string                   `json:"project"`
		Spec    kube.AgentDefinitionSpec `json:"spec"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid AgentDefinition patch", Status: http.StatusBadRequest,
		})
		return
	}
	defTarget := rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID, Kind: "agent_definition",
		ResourceID: proj.Namespace + "/" + r.PathValue("name")}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: ws.ID,
		Action: "definition.patch", ResourceType: "agent_definition",
		ResourceID: defTarget.ResourceID, RequestID: httpx.RequestID(r),
		Payload: s.auditPayload(r.Context(), p, rbac.ActionReleaseWrite, defTarget, []byte("{}")),
	}
	if err := s.st.Append(r.Context(), audit); err != nil && s.log != nil {
		s.log.Warn("audit write-ahead failed", "err", err)
	}
	def, err := s.gateway.PatchAgentDefinition(r.Context(), proj.Namespace, r.PathValue("name"), &req.Spec, nil)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderDefinition(def, ws.Name))
}

func renderDefinition(d *kube.AgentDefinition, workspace string) map[string]any {
	return map[string]any{
		"name":            d.Name,
		"namespace":       d.Namespace,
		"workspace":       workspace,
		"spec":            d.Spec,
		"resourceVersion": d.ResourceVersion,
		"createdAt":       d.CreationTimestamp.UTC().Format(timeRFC3339),
	}
}
