package core

// §5.2 sandbox surfaces (OQ-studio-03, design-studio §5.2): the studio
// executor provisions, polls, and tears down SandboxRun CRs through Core —
// D-13: studio issues no API-server calls, Core's SA is the sanctioned
// writer. Flow mirrors §6.4: strict-allowlist validation → resolve →
// authorize → write-ahead audit → lease Secret → CR write → audit outcome.
// No policy gate: SandboxRun has no Gate admission of its own (the sandbox
// context is OQ-studio-10, enforced at materialization).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

const (
	sandboxNamePrefix  = "sbx-"
	sandboxNSPrefix    = "wp-sbx-"
	maxSandboxTTL      = 8 * time.Hour
	maxDefinitionBytes = 256 * 1024
	// Lease tokens are short-lived JWTs; the cap keeps a hostile body from
	// parking megabytes in etcd via the Secret.
	maxLeaseTokenBytes = 8 * 1024
)

var sandboxNameRE = regexp.MustCompile(`^sbx-[a-z0-9]([a-z0-9-]{0,48}[a-z0-9])?$`)

func (s *Server) sandboxRoutes(mux routeRegistrar) {
	mux.HandleFunc("POST /v1/sandboxes", s.authenticated(s.idempotent(s.handleSandboxProvision)))
	mux.HandleFunc("GET /v1/sandboxes/{name}", s.authenticated(s.handleSandboxGet))
	mux.HandleFunc("POST /v1/sandboxes/{name}/teardown", s.authenticated(s.idempotent(s.handleSandboxTeardown)))
}

// sandboxProvisionRequest is the ratified request body: the composed CR and
// the lease token, which must never ride the CR itself.
type sandboxProvisionRequest struct {
	Sandbox    json.RawMessage `json:"sandbox"`
	LeaseToken string          `json:"leaseToken"`
}

// sandboxCRWire is the strict CR allowlist. Unknown fields are refused
// outright (decode error), so a caller cannot smuggle spec fields, a
// namespace override, labels, or a status block into the written object —
// blind CR writes are admin-equivalent power.
type sandboxCRWire struct {
	APIVersion string              `json:"apiVersion"`
	Kind       string              `json:"kind"`
	Metadata   sandboxMetadataWire `json:"metadata"`
	Spec       sandboxSpecWire     `json:"spec"`
}

type sandboxMetadataWire struct {
	Name        *string           `json:"name"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type sandboxSpecWire struct {
	Workspace        *string               `json:"workspace"`
	Project          *string               `json:"project"`
	DefinitionDigest *string               `json:"definitionDigest"`
	Definition       json.RawMessage       `json:"definition"`
	TTL              *string               `json:"ttl"`
	Resources        *sandboxResourcesWire `json:"resources"`
	Budget           *sandboxBudgetWire    `json:"budget,omitempty"`
	GatewayLease     *sandboxLeaseWire     `json:"gatewayLease"`
	EgressProfile    *string               `json:"egressProfile"`
	Redaction        *sandboxRedactionWire `json:"redaction,omitempty"`
	Telemetry        *sandboxTelemetryWire `json:"telemetry,omitempty"`
}

// sandboxBudgetWire mirrors the operator CRD's spec.budget: both caps ride
// together (schema-required) and neither may be negative (§5.5).
type sandboxBudgetWire struct {
	TokenCap      *int64 `json:"tokenCap"`
	CostCapMicros *int64 `json:"costCapMicros"`
}

type sandboxLeaseWire struct {
	SecretName *string `json:"secretName"`
}

type sandboxResourcesWire struct {
	CPU    *string `json:"cpu"`
	Memory *string `json:"memory"`
	Pods   *int64  `json:"pods"`
}

type sandboxRedactionWire struct {
	Ruleset *int64 `json:"ruleset,omitempty"`
}

type sandboxTelemetryWire struct {
	Ingest *bool `json:"ingest,omitempty"`
}

// decodeSandboxJSON reads a bounded body and rejects unknown fields — the
// strict allowlist posture for CR-carrying bodies.
func decodeSandboxJSON(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyJSON+1))
	if err != nil {
		return err
	}
	if len(body) > maxBodyJSON {
		return errors.New("payload too large")
	}
	return strictUnmarshal(body, v)
}

func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func sandboxValidationProblem(w http.ResponseWriter, r *http.Request, detail string) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "sandbox-invalid", Title: "Invalid SandboxRun",
		Detail: detail, Status: http.StatusUnprocessableEntity,
	})
}

func sandboxNameProblem(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "validation-failed", Title: "Invalid sandbox name", Status: http.StatusBadRequest,
	})
}

// handleSandboxProvision validates the composed CR, writes the lease Secret,
// then the SandboxRun CR — in that order (§5.2 step 3); the token exists
// nowhere else. A live duplicate name is a 409 (the executor treats it as a
// failed provision; Idempotency-Key replays per C1).
func (s *Server) handleSandboxProvision(w http.ResponseWriter, r *http.Request) {
	var req sandboxProvisionRequest
	if err := decodeSandboxJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid sandbox provision request",
			Status: http.StatusBadRequest,
		})
		return
	}
	if len(req.LeaseToken) == 0 || len(req.LeaseToken) > maxLeaseTokenBytes {
		sandboxValidationProblem(w, r, "leaseToken: required, at most 8KiB")
		return
	}
	var cr sandboxCRWire
	if err := strictUnmarshal(req.Sandbox, &cr); err != nil {
		sandboxValidationProblem(w, r, "sandbox: "+err.Error())
		return
	}
	name, spec, annotations, err := validateSandboxCR(&cr)
	if err != nil {
		sandboxValidationProblem(w, r, err.Error())
		return
	}
	ws, ok := s.resolveNamedWorkspace(w, r, *cr.Spec.Workspace)
	if !ok {
		return
	}
	p, _ := principalOf(r)
	if !s.authorize(w, r, rbac.ActionSandboxesWrite, sandboxTarget(ws, name)) {
		return
	}

	audit := s.auditSandbox(r, &ws, "sandbox.provision", name, p,
		s.auditPayload(r.Context(), p, rbac.ActionSandboxesWrite, sandboxTarget(ws, name),
			mustJSON(map[string]any{
				"workspace":        ws.Name,
				"project":          *cr.Spec.Project,
				"definitionDigest": *cr.Spec.DefinitionDigest,
				"secretName":       *cr.Spec.GatewayLease.SecretName,
			})))

	// Duplicate fast-path: refuse before touching the lease Secret so a
	// replayed provision cannot rotate a live sandbox's token. The create
	// below still maps AlreadyExists → 409 for the check-then-create race.
	if _, err := s.gateway.GetSandboxRun(r.Context(), name); err == nil {
		s.completeAudit(r.Context(), audit, "failure", errors.New("sandbox name already live"))
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "conflict", Title: "Sandbox name already live", Status: http.StatusConflict,
		})
		return
	} else if !errors.Is(err, ErrCRNotFound) {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}

	if err := s.gateway.WriteSandboxLeaseSecret(r.Context(), *cr.Spec.GatewayLease.SecretName, name, req.LeaseToken); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, ErrLeaseConflict) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Lease secret owned by another sandbox", Status: http.StatusConflict,
			})
			return
		}
		s.writeProblemKube(w, r, err)
		return
	}

	if err := s.gateway.CreateSandboxRun(r.Context(), &kube.SandboxRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   kube.SandboxSystemNamespace,
			Annotations: annotations,
		},
		Spec: *spec,
	}); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"name":      name,
		"namespace": sandboxNamespaceOf(name),
	})
}

// handleSandboxGet relays CR status: 404 until the CR exists (the executor
// backs off and retries while provisioning), then {name, namespace,
// conditions, provisionedAt, expiresAt}. Reads require sandbox.read scoped
// to the CR's workspace.
func (s *Server) handleSandboxGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !sandboxNameRE.MatchString(name) {
		sandboxNameProblem(w, r)
		return
	}
	cr, ok := s.getSandboxCR(w, r, name)
	if !ok {
		return
	}
	ws, err := s.st.GetWorkspaceByName(r.Context(), cr.Spec.Workspace)
	if errors.Is(err, store.ErrNotFound) {
		// The workspace died under a live sandbox: degrade to a
		// platform-only target (workspace bindings stop matching).
		ws = store.Workspace{}
	} else if err != nil {
		internal(w, r)
		return
	}
	if !s.authorize(w, r, rbac.ActionSandboxesRead, sandboxTarget(ws, name)) {
		return
	}
	resp := map[string]any{
		"name":      name,
		"namespace": cr.Status.Namespace,
	}
	if cr.Status.Namespace == "" {
		resp["namespace"] = sandboxNamespaceOf(name)
	}
	if len(cr.Status.Conditions) > 0 {
		resp["conditions"] = cr.Status.Conditions
	}
	if cr.Status.ProvisionedAt != nil {
		resp["provisionedAt"] = cr.Status.ProvisionedAt.UTC().Format(timeRFC3339)
	}
	if cr.Status.ExpiresAt != nil {
		resp["expiresAt"] = cr.Status.ExpiresAt.UTC().Format(timeRFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleSandboxTeardown deletes the CR; the Operator's finalizer does the
// rest (§5.6). Idempotent: an absent CR is a no-op 202 with no audit —
// nothing changed, so nothing is recorded.
func (s *Server) handleSandboxTeardown(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !sandboxNameRE.MatchString(name) {
		sandboxNameProblem(w, r)
		return
	}
	cr, err := s.gateway.GetSandboxRun(r.Context(), name)
	if errors.Is(err, ErrCRNotFound) {
		writeJSON(w, http.StatusAccepted, map[string]any{"name": name})
		return
	}
	if err != nil {
		s.writeProblemKube(w, r, err)
		return
	}
	ws, err := s.st.GetWorkspaceByName(r.Context(), cr.Spec.Workspace)
	if errors.Is(err, store.ErrNotFound) {
		ws = store.Workspace{}
	} else if err != nil {
		internal(w, r)
		return
	}
	if !s.authorize(w, r, rbac.ActionSandboxesWrite, sandboxTarget(ws, name)) {
		return
	}
	p, _ := principalOf(r)
	audit := s.auditSandbox(r, &ws, "sandbox.teardown", name, p,
		s.auditPayload(r.Context(), p, rbac.ActionSandboxesWrite, sandboxTarget(ws, name),
			mustJSON(map[string]any{"workspace": ws.Name})))
	if err := s.gateway.DeleteSandboxRun(r.Context(), name); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"name": name})
}

// getSandboxCR fetches the CR, mapping kube-unavailable to 503 and absence
// to the ratified 404 (the executor's retryable backoff).
func (s *Server) getSandboxCR(w http.ResponseWriter, r *http.Request, name string) (*kube.SandboxRun, bool) {
	cr, err := s.gateway.GetSandboxRun(r.Context(), name)
	if err != nil {
		if errors.Is(err, ErrCRNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Sandbox not found", Status: http.StatusNotFound,
			})
			return nil, false
		}
		s.writeProblemKube(w, r, err)
		return nil, false
	}
	return cr, true
}

// resolveNamedWorkspace resolves a workspace name carried in a body/CR (not
// a path parameter) — same 404 contract as resolveWorkspace.
func (s *Server) resolveNamedWorkspace(w http.ResponseWriter, r *http.Request, name string) (store.Workspace, bool) {
	ws, err := s.st.GetWorkspaceByName(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Workspace not found", Status: http.StatusNotFound,
		})
		return store.Workspace{}, false
	}
	if err != nil {
		internal(w, r)
		return store.Workspace{}, false
	}
	return ws, true
}

func sandboxTarget(ws store.Workspace, name string) rbac.Target {
	return rbac.Target{WorkspaceID: ws.ID, Kind: "sandbox", ResourceID: name}
}

// auditSandbox records the write-ahead decision row (§6.8) naming the actor
// principal; payloads never carry lease material.
func (s *Server) auditSandbox(r *http.Request, ws *store.Workspace, action, resourceID string, p Principal, payload []byte) *store.AuditEntry {
	e := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID,
		Action: action, ResourceType: "sandbox", ResourceID: resourceID,
		RequestID: httpx.RequestID(r), Payload: payload,
	}
	if ws != nil {
		e.WorkspaceID = ws.ID
	}
	if err := s.st.Append(r.Context(), e); err != nil && s.log != nil {
		s.log.Warn("audit write-ahead failed", "action", action, "err", err)
	}
	return e
}

// validateSandboxCR applies the ratified refusals and renders the typed CR
// spec: definition JSON ≤256KiB hashing to definitionDigest, ttl ≤8h,
// egress profile fixed, sbx-* name, positive resources, non-negative §5.5
// budget caps, the derived lease Secret name, and the exact sandbox marker
// annotation. Anything Core would not write is refused, not dropped.
func validateSandboxCR(cr *sandboxCRWire) (string, *kube.SandboxRunSpec, map[string]string, error) {
	if cr.APIVersion != agentsAPIVersion {
		return "", nil, nil, errors.New("apiVersion: must be " + agentsAPIVersion)
	}
	if cr.Kind != "SandboxRun" {
		return "", nil, nil, errors.New("kind: must be SandboxRun")
	}
	if cr.Metadata.Name == nil || !sandboxNameRE.MatchString(*cr.Metadata.Name) {
		return "", nil, nil, errors.New("metadata.name: must be sbx-<suffix> (lowercase DNS-1123, suffix ≤ 50 chars)")
	}
	if v, ok := cr.Metadata.Annotations[kube.AnnSandbox]; !ok || v != "true" {
		return "", nil, nil, errors.New("metadata.annotations: " + kube.AnnSandbox + ` must be "true"`)
	}
	annotations := map[string]string{kube.AnnSandbox: "true"}
	for k, v := range cr.Metadata.Annotations {
		switch k {
		case kube.AnnSandbox:
		case kube.AnnReleaseDigest:
			if !mcpDigestRE.MatchString(v) {
				return "", nil, nil, errors.New("metadata.annotations." + kube.AnnReleaseDigest + ": must be sha256:<64 hex>")
			}
			annotations[k] = v
		default:
			return "", nil, nil, errors.New("metadata.annotations: only " + kube.AnnSandbox + " and " + kube.AnnReleaseDigest + " are allowed")
		}
	}
	if cr.Spec.Workspace == nil || *cr.Spec.Workspace == "" {
		return "", nil, nil, errors.New("spec.workspace: required")
	}
	if cr.Spec.Project == nil || *cr.Spec.Project == "" {
		return "", nil, nil, errors.New("spec.project: required")
	}
	if cr.Spec.DefinitionDigest == nil || !mcpDigestRE.MatchString(*cr.Spec.DefinitionDigest) {
		return "", nil, nil, errors.New("spec.definitionDigest: must be sha256:<64 hex>")
	}
	def, err := validateSandboxDefinition(cr.Spec.Definition, *cr.Spec.DefinitionDigest)
	if err != nil {
		return "", nil, nil, err
	}
	if cr.Spec.TTL == nil {
		return "", nil, nil, errors.New("spec.ttl: required")
	}
	ttl, err := time.ParseDuration(*cr.Spec.TTL)
	if err != nil {
		return "", nil, nil, errors.New("spec.ttl: invalid duration")
	}
	if ttl <= 0 || ttl > maxSandboxTTL {
		return "", nil, nil, errors.New("spec.ttl: must be > 0 and ≤ 8h")
	}
	if cr.Spec.Resources == nil {
		return "", nil, nil, errors.New("spec.resources: required")
	}
	res := cr.Spec.Resources
	if res.CPU == nil || res.Memory == nil || res.Pods == nil {
		return "", nil, nil, errors.New("spec.resources: cpu, memory, and pods are required")
	}
	for name, v := range map[string]*string{"cpu": res.CPU, "memory": res.Memory} {
		q, perr := resource.ParseQuantity(*v)
		if perr != nil || q.Sign() <= 0 {
			return "", nil, nil, errors.New("spec.resources." + name + ": must be a positive quantity")
		}
	}
	if *res.Pods <= 0 {
		return "", nil, nil, errors.New("spec.resources.pods: must be positive")
	}
	// §5.5: the applied budget caps ride together and are never negative
	// (the operator schema's Minimum=0 is the backstop); a zero-value
	// budget composes as absent, mirroring the studio composer.
	var budget *kube.SandboxBudget
	if b := cr.Spec.Budget; b != nil {
		if b.TokenCap == nil || b.CostCapMicros == nil {
			return "", nil, nil, errors.New("spec.budget: tokenCap and costCapMicros are required")
		}
		if *b.TokenCap < 0 {
			return "", nil, nil, errors.New("spec.budget.tokenCap: must not be negative")
		}
		if *b.CostCapMicros < 0 {
			return "", nil, nil, errors.New("spec.budget.costCapMicros: must not be negative")
		}
		if *b.TokenCap != 0 || *b.CostCapMicros != 0 {
			budget = &kube.SandboxBudget{TokenCap: *b.TokenCap, CostCapMicros: *b.CostCapMicros}
		}
	}
	if cr.Spec.GatewayLease == nil || cr.Spec.GatewayLease.SecretName == nil {
		return "", nil, nil, errors.New("spec.gatewayLease.secretName: required")
	}
	// The lease Secret name is not caller-chosen: it is derived from the run
	// id exactly as the studio composer does (wp-sbx-<runId>-lease), so the
	// write-ahead lease write can never aim at a foreign Secret.
	if want := sandboxNamespaceOf(*cr.Metadata.Name) + "-lease"; *cr.Spec.GatewayLease.SecretName != want {
		return "", nil, nil, fmt.Errorf("spec.gatewayLease.secretName: must be the derived lease name %q", want)
	}
	if cr.Spec.EgressProfile == nil || *cr.Spec.EgressProfile != "gateway+lens" {
		return "", nil, nil, errors.New("spec.egressProfile: must be gateway+lens")
	}
	spec := &kube.SandboxRunSpec{
		Workspace:        *cr.Spec.Workspace,
		Project:          *cr.Spec.Project,
		DefinitionDigest: *cr.Spec.DefinitionDigest,
		Definition:       json.RawMessage(def),
		TTL:              *cr.Spec.TTL,
		Resources: kube.SandboxResources{
			CPU:    *res.CPU,
			Memory: *res.Memory,
			Pods:   *res.Pods,
		},
		Budget:        budget,
		GatewayLease:  kube.SandboxGatewayLease{SecretName: *cr.Spec.GatewayLease.SecretName},
		EgressProfile: *cr.Spec.EgressProfile,
	}
	if cr.Spec.Redaction != nil && cr.Spec.Redaction.Ruleset != nil {
		spec.Redaction = kube.SandboxRedaction{Ruleset: *cr.Spec.Redaction.Ruleset}
	}
	if cr.Spec.Telemetry != nil && cr.Spec.Telemetry.Ingest != nil {
		spec.Telemetry = kube.SandboxTelemetry{Ingest: *cr.Spec.Telemetry.Ingest}
	}
	return *cr.Metadata.Name, spec, annotations, nil
}

// validateSandboxDefinition hashes the canonical JSON form (sorted keys,
// compact, preserved number spelling, no HTML escaping) and writes that same
// form: the apiserver re-encodes preserved-unknown objects, so hashing the
// served bytes would let a non-canonical client pass Core then fail the
// Operator's canonical digest check.
func validateSandboxDefinition(def json.RawMessage, want string) ([]byte, error) {
	if len(def) == 0 {
		return nil, errors.New("spec.definition: required")
	}
	dec := json.NewDecoder(bytes.NewReader(def))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("spec.definition: must be valid JSON")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("spec.definition: must be a single JSON value")
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, errors.New("spec.definition: must be valid JSON")
	}
	out := bytes.TrimRight(canonical.Bytes(), "\n")
	if len(out) > maxDefinitionBytes {
		return nil, errors.New("spec.definition: exceeds 256KiB")
	}
	sum := sha256.Sum256(out)
	if "sha256:"+hex.EncodeToString(sum[:]) != want {
		return nil, errors.New("spec.definition: sha256 does not match spec.definitionDigest")
	}
	return out, nil
}

// sandboxNamespaceOf derives the operator's wp-sbx-{suffix} namespace from
// the CR name (§5.1) — the same value the Operator stamps into status.
func sandboxNamespaceOf(name string) string {
	return sandboxNSPrefix + strings.TrimPrefix(name, sandboxNamePrefix)
}
