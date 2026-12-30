package core

// F6 cluster registration (design-core §6.6): platform-admin mints the
// registry row and its one-time bootstrap token — returned exactly once
// and stored only as its SHA-256 hash (§7.1); the agent burns it at §5.2
// Register.

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	agentsv1alpha1 "github.com/weftplane/weftplane-operator/api/v1alpha1"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// fleetRoutes registers the §6.6 cluster surface and the workspace-scoped
// AgentFleet read/abort surface. Cluster registry mutation is a platform act
// gated at platform-scope iam.write; fleets gate at workspace release
// read/write, and abort is Core-mediated so Fleet never receives direct
// caller CR patches.
func (s *Server) fleetRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/clusters", s.require(rbac.ActionIAMWrite, platformTarget, s.handleClusterList))
	mux.HandleFunc("POST /v1/clusters", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleClusterCreate)))
	mux.HandleFunc("GET /v1/clusters/{name}", s.require(rbac.ActionIAMWrite, platformTarget, s.handleClusterGet))
	mux.HandleFunc("DELETE /v1/clusters/{name}", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleClusterDelete)))
	// ServeMux wildcards must occupy a whole segment, so the documented
	// /v1/clusters/{name}:rotate-token path matches as one segment and the
	// suffix is split in the handler.
	mux.HandleFunc("POST /v1/clusters/{clusterAction}", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleClusterRotateToken)))
	mux.HandleFunc("GET /v1/clusters/{name}/identity_mappings", s.require(rbac.ActionIAMWrite, platformTarget, s.handleIdentityMappingList))
	mux.HandleFunc("POST /v1/clusters/{name}/identity_mappings", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleIdentityMappingUpsert)))
	mux.HandleFunc("DELETE /v1/clusters/{name}/identity_mappings/{principal}", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleIdentityMappingDelete)))

	mux.HandleFunc("GET /v1/workspaces/{workspace}/fleets", s.authenticated(s.handleFleetList))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/fleets/{name}", s.authenticated(s.handleFleetGet))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/fleets/{fleetAction}", s.authenticated(s.idempotent(s.handleFleetAbort)))
}

const (
	// agentBootstrapTokenPrefix marks the §7.1 agent-bootstrap token
	// family (distinct from the admin wfp_boot_); agentBootstrapTokenTTL
	// is that table's maximum one-time validity.
	agentBootstrapTokenPrefix = "wfp_abt_" // #nosec G101 -- token prefix identifier, not a credential
	agentBootstrapTokenTTL    = 30 * 24 * time.Hour
)

// validClusterName rejects delimiters that would make a name unroutable or
// ambiguous: ':' collides with the :rotate-token action suffix, and '/',
// '%', '?', '#' collide with URL path/query delimiters ('foo/bar' would be
// accepted yet never reach this handler as one name segment). Control
// characters are unsafe in URLs, logs, and the registry's citext key.
func validClusterName(name string) bool {
	if strings.TrimSpace(name) == "" || len(name) > 255 {
		return false
	}
	for _, r := range name {
		switch r {
		case ':', '/', '%', '?', '#':
			return false
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

type clusterRegistered struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Status         string          `json:"status"`
	Labels         json.RawMessage `json:"labels"`
	BootstrapToken string          `json:"bootstrapToken"`
	CreatedAt      string          `json:"createdAt"`
}

// clusterSummary is one GET /v1/clusters item: the agent-connectivity
// view (§6.6 verification) — no labels, certs, or registry internals.
type clusterSummary struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Status   string  `json:"status"`
	LastSeen *string `json:"lastSeen"`
}

// handleClusterList is GET /v1/clusters: every non-revoked cluster with
// its registry status and last agent sighting (nil until first contact).
func (s *Server) handleClusterList(w http.ResponseWriter, r *http.Request) {
	clusters, err := s.st.ListClusters(r.Context())
	if err != nil {
		internal(w, r)
		return
	}
	items := make([]clusterSummary, 0, len(clusters))
	for _, c := range clusters {
		var lastSeen *string
		if c.LastSeenAt != nil {
			t := c.LastSeenAt.UTC().Format(timeRFC3339)
			lastSeen = &t
		}
		items = append(items, clusterSummary{ID: c.ID, Name: c.Name, Status: c.Status, LastSeen: lastSeen})
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleClusterCreate(w http.ResponseWriter, r *http.Request) {
	p, _ := principalOf(r)
	var req struct {
		Name   string          `json:"name"`
		Labels json.RawMessage `json:"labels"`
	}
	if err := decodeJSON(r, &req); err != nil || !validClusterName(req.Name) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid cluster", Status: http.StatusBadRequest,
			Detail: "Cluster names must be non-empty, at most 255 bytes, and free of ':', '/', '%', '?', '#' and control characters ('/' and ':' would collide with URL path and action-suffix delimiters).",
		})
		return
	}
	labels := req.Labels
	if string(labels) == "null" {
		labels = nil
	}
	if len(labels) > 0 {
		var obj map[string]any
		if err := json.Unmarshal(labels, &obj); err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "labels must be a JSON object", Status: http.StatusBadRequest,
			})
			return
		}
	}
	ws, err := s.workspaceQuotaFor(r)
	if err != nil {
		switch {
		case errors.Is(err, errWorkspaceQuotaScope):
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Workspace scope required",
				Detail: "Pass ?workspace=<name> when multiple workspaces exist so maxClusters is scoped.",
				Status: http.StatusBadRequest,
			})
		case errors.Is(err, errWorkspaceQuotaUnknown):
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Workspace not found", Status: http.StatusNotFound,
			})
		default:
			internal(w, r)
		}
		return
	}
	wsID := ""
	if ws != nil {
		wsID = ws.ID
		n, err := s.st.CountClustersInWorkspace(r.Context(), wsID)
		if err != nil {
			internal(w, r)
			return
		}
		if !s.checkQuota(w, r, ws, int64(n), "maxClusters", "max_clusters") {
			return
		}
	}
	token, hash, err := auth.NewPrefixedToken(agentBootstrapTokenPrefix)
	if err != nil {
		internal(w, r)
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	c, err := s.st.RegisterClusterWithBootstrapToken(r.Context(), req.Name, labels, hash, agentBootstrapTokenPrefix, p.ID, agentBootstrapTokenTTL, audit, wsID)
	if err != nil {
		// AppendTx assigned audit.ID inside the transaction that just
		// rolled back, so there is no row to settle: clear it and let
		// completeAudit no-op instead of issuing a 0-row update.
		audit.ID = ""
		s.completeAudit(r.Context(), audit, "failure", err)
		if isUniqueViolation(err) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Cluster name already exists", Status: http.StatusConflict,
			})
			return
		}
		internal(w, r)
		return
	}
	if labels == nil {
		labels = json.RawMessage("{}")
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	s.emitEvent(r.Context(), store.Event{
		Type: store.EventClusterRegistered, Subject: c.ID, WorkspaceID: wsID,
		Data: mustJSON(map[string]any{
			"clusterId": c.ID, "name": c.Name, "status": c.Status,
			"labels": labels, "createdAt": c.CreatedAt.UTC().Format(timeRFC3339),
		}),
	})
	writeJSON(w, http.StatusCreated, clusterRegistered{
		ID: c.ID, Name: c.Name, Status: c.Status, Labels: labels,
		BootstrapToken: token, CreatedAt: c.CreatedAt.UTC().Format(timeRFC3339),
	})
}

// clusterDetailJSON is GET /v1/clusters/{name}: registry identity + labels
// + last sighting, including retired rows (status retired).
type clusterDetailJSON struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Status    string          `json:"status"`
	Labels    json.RawMessage `json:"labels"`
	LastSeen  *string         `json:"lastSeen"`
	CreatedAt string          `json:"createdAt"`
}

func (s *Server) handleClusterGet(w http.ResponseWriter, r *http.Request) {
	d, err := s.st.GetClusterDetailByName(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Cluster not found", Status: http.StatusNotFound,
		})
		return
	}
	if err != nil {
		internal(w, r)
		return
	}
	var lastSeen *string
	if d.LastSeenAt != nil {
		t := d.LastSeenAt.UTC().Format(timeRFC3339)
		lastSeen = &t
	}
	labels := d.Labels
	if len(labels) == 0 {
		labels = json.RawMessage("{}")
	}
	writeJSON(w, http.StatusOK, clusterDetailJSON{
		ID: d.ID, Name: d.Name, Status: d.Status, Labels: labels,
		LastSeen: lastSeen, CreatedAt: d.CreatedAt.UTC().Format(timeRFC3339),
	})
}

// handleClusterDelete is DELETE /v1/clusters/{name}: retire the cluster and
// revoke its unused bootstrap tokens atomically. Idempotent — an already
// retired cluster is 204 with no further change or audit row.
func (s *Server) handleClusterDelete(w http.ResponseWriter, r *http.Request) {
	p, _ := principalOf(r)
	name := r.PathValue("name")
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r),
		Payload: mustJSON(map[string]any{"name": name}),
	}
	_, already, err := s.st.RevokeClusterByName(r.Context(), name, audit)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Cluster not found", Status: http.StatusNotFound,
		})
		return
	}
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	if already {
		// Nothing changed, so no write-ahead row was appended.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// handleClusterRotateToken is POST /v1/clusters/{name}:rotate-token: revoke
// the cluster's prior unused bootstrap tokens and mint a replacement,
// returned exactly once. Missing or retired clusters are 404.
func (s *Server) handleClusterRotateToken(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(r.PathValue("clusterAction"), ":rotate-token")
	if !ok || name == "" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Cluster not found", Status: http.StatusNotFound,
		})
		return
	}
	p, _ := principalOf(r)
	token, hash, err := auth.NewPrefixedToken(agentBootstrapTokenPrefix)
	if err != nil {
		internal(w, r)
		return
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r),
		Payload: mustJSON(map[string]any{"name": name}),
	}
	_, expiresAt, err := s.st.RotateClusterBootstrapToken(r.Context(), name, hash,
		agentBootstrapTokenPrefix, p.ID, agentBootstrapTokenTTL, audit)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Cluster not found", Status: http.StatusNotFound,
		})
		return
	}
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"bootstrapToken": token,
		"expiresAt":      expiresAt.UTC().Format(timeRFC3339),
	})
}

// ---- identity mappings ----

type identityMappingJSON struct {
	K8sPrincipal string  `json:"k8sPrincipal"`
	PrincipalID  *string `json:"principalId"`
	CreatedAt    string  `json:"createdAt"`
}

func renderIdentityMapping(m store.IdentityMapping) identityMappingJSON {
	return identityMappingJSON{
		K8sPrincipal: m.K8sPrincipal,
		PrincipalID:  m.PrincipalID,
		CreatedAt:    m.CreatedAt.UTC().Format(timeRFC3339),
	}
}

// resolveCluster resolves {name} for the cluster-scoped identity routes; a
// missing cluster is the 404 problem. Revoked clusters still resolve (the
// rows remain manageable after retirement).
func (s *Server) resolveCluster(w http.ResponseWriter, r *http.Request) (store.Cluster, bool) {
	c, err := s.st.GetClusterByName(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Cluster not found", Status: http.StatusNotFound,
		})
		return store.Cluster{}, false
	}
	if err != nil {
		internal(w, r)
		return store.Cluster{}, false
	}
	return c, true
}

func (s *Server) handleIdentityMappingList(w http.ResponseWriter, r *http.Request) {
	c, ok := s.resolveCluster(w, r)
	if !ok {
		return
	}
	rows, err := s.st.ListIdentityMappings(r.Context(), c.Name)
	if err != nil {
		internal(w, r)
		return
	}
	items := make([]identityMappingJSON, 0, len(rows))
	for _, m := range rows {
		items = append(items, renderIdentityMapping(m))
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleIdentityMappingUpsert(w http.ResponseWriter, r *http.Request) {
	c, ok := s.resolveCluster(w, r)
	if !ok {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		K8sPrincipal string `json:"k8sPrincipal"`
		PrincipalID  string `json:"principalId"`
	}
	if err := decodeJSON(r, &req); err != nil ||
		strings.TrimSpace(req.K8sPrincipal) == "" || len(req.K8sPrincipal) > 255 ||
		!isUUID(req.PrincipalID) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid identity mapping", Status: http.StatusBadRequest,
		})
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	m, err := s.st.UpsertIdentityMapping(r.Context(), c.Name, req.K8sPrincipal, req.PrincipalID, p.ID, audit)
	if errors.Is(err, store.ErrInvalidPrincipal) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:   "invalid-principal",
			Title:  "principalId is not an active user",
			Detail: "Identity mappings must target an active iam.users row; service accounts and disabled users are refused.",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	if errors.Is(err, store.ErrIdentityMappingConflict) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:   "identity-mapping-conflict",
			Title:  "Kubernetes principal already mapped",
			Detail: "Identity mappings are global by k8s principal (Gate ignores the cluster): this principal is already mapped to a different user — on this cluster or another — or carries an explicit deny row. Delete the principal's mapping first.",
			Status: http.StatusConflict,
		})
		return
	}
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, renderIdentityMapping(m))
}

func (s *Server) handleIdentityMappingDelete(w http.ResponseWriter, r *http.Request) {
	c, ok := s.resolveCluster(w, r)
	if !ok {
		return
	}
	p, _ := principalOf(r)
	// ServeMux already URL-decodes the path segment; PathValue returns the
	// decoded k8s principal (e.g. %3A → ":").
	principal := r.PathValue("principal")
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	deleted, err := s.st.DeleteIdentityMapping(r.Context(), c.Name, principal, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	if deleted {
		s.completeAudit(r.Context(), audit, "success", nil)
	}
	// 204 either way: absent is a no-op with no audit row.
	w.WriteHeader(http.StatusNoContent)
}

var fleetNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

type fleetJSON struct {
	Name            string                          `json:"name"`
	Namespace       string                          `json:"namespace"`
	Generation      int64                           `json:"generation"`
	ResourceVersion string                          `json:"resourceVersion,omitempty"`
	ReleaseRef      agentsv1alpha1.LocalObjectRef   `json:"releaseRef"`
	Placement       agentsv1alpha1.Placement        `json:"placement"`
	Status          agentsv1alpha1.AgentFleetStatus `json:"status"`
	Annotations     map[string]string               `json:"annotations,omitempty"`
	CreatedAt       string                          `json:"createdAt,omitempty"`
}

func (s *Server) fleetNamespaceOrDefault() string {
	if s.fleetNamespace != "" {
		return s.fleetNamespace
	}
	return "weftplane-system"
}

func renderFleet(f agentsv1alpha1.AgentFleet) fleetJSON {
	createdAt := ""
	if !f.CreationTimestamp.IsZero() {
		createdAt = f.CreationTimestamp.UTC().Format(time.RFC3339)
	}
	return fleetJSON{
		Name: f.Name, Namespace: f.Namespace, Generation: f.Generation,
		ResourceVersion: f.ResourceVersion, ReleaseRef: f.Spec.ReleaseRef,
		Placement: f.Spec.Placement, Status: f.Status,
		Annotations: f.Annotations, CreatedAt: createdAt,
	}
}

// fleetOwnedByWorkspace enforces the Fleet-mirrored workspace ownership
// marker. AgentFleet metadata annotation weftplane.io/workspace is the sole
// authority: missing or mismatched markers are unowned (fail closed), with no
// inference from release names, namespaces, or releaseRef. Fleet's opaque
// weftplane.io/release-namespace annotation is preserved but never resolved
// or used for ownership by Core.
func fleetOwnedByWorkspace(workspaceID string, fleet *agentsv1alpha1.AgentFleet) bool {
	return fleet != nil && fleet.Annotations[kube.AnnWorkspace] == workspaceID
}

func fleetNotFound(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "not-found", Title: "Fleet not found", Status: http.StatusNotFound,
	})
}

func (s *Server) resolveFleetName(w http.ResponseWriter, r *http.Request, raw string) (string, bool) {
	if raw == "" || len(raw) > 253 || !fleetNameRE.MatchString(raw) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Fleet not found", Status: http.StatusNotFound,
		})
		return "", false
	}
	return raw, true
}

func (s *Server) handleFleetList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionReleaseRead, rbac.Target{WorkspaceID: ws.ID, Kind: "fleet"}) {
		return
	}
	ns := s.fleetNamespaceOrDefault()
	fleets, err := s.gateway.ListAgentFleets(r.Context(), ns)
	if err != nil {
		s.writeProblemKube(w, r, err)
		return
	}
	filtered := make([]agentsv1alpha1.AgentFleet, 0, len(fleets))
	for i := range fleets {
		if fleetOwnedByWorkspace(ws.ID, &fleets[i]) {
			filtered = append(filtered, fleets[i])
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].Name < filtered[j].Name })
	items := make([]fleetJSON, 0, len(filtered))
	for _, f := range filtered {
		items = append(items, renderFleet(f))
	}
	writeList(w, r, items, "", len(items))
}

func (s *Server) handleFleetGet(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	name, ok := s.resolveFleetName(w, r, r.PathValue("name"))
	if !ok {
		return
	}
	ns := s.fleetNamespaceOrDefault()
	if !s.authorize(w, r, rbac.ActionReleaseRead, rbac.Target{
		WorkspaceID: ws.ID, Kind: "fleet", ResourceID: ns + "/" + name,
	}) {
		return
	}
	fleet, err := s.gateway.GetAgentFleet(r.Context(), ns, name)
	if err != nil {
		s.writeProblemKube(w, r, err)
		return
	}
	if !fleetOwnedByWorkspace(ws.ID, fleet) {
		fleetNotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, renderFleet(*fleet))
}

func decodeFleetAbort(data []byte) (bool, error) {
	var req struct {
		Rollback bool `json:"rollback"`
	}
	if err := strictUnmarshal(data, &req); err != nil {
		return false, err
	}
	return req.Rollback, nil
}

func (s *Server) handleFleetAbort(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("fleetAction")
	name, ok := strings.CutSuffix(action, ":abort")
	if !ok {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Unknown fleet action", Status: http.StatusNotFound,
		})
		return
	}
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if name, ok = s.resolveFleetName(w, r, name); !ok {
		return
	}
	ns := s.fleetNamespaceOrDefault()
	target := rbac.Target{WorkspaceID: ws.ID, Kind: "fleet", ResourceID: ns + "/" + name}
	if !s.authorize(w, r, rbac.ActionReleaseWrite, target) {
		return
	}
	fleet, err := s.gateway.GetAgentFleet(r.Context(), ns, name)
	if err != nil {
		s.writeProblemKube(w, r, err)
		return
	}
	if !fleetOwnedByWorkspace(ws.ID, fleet) {
		fleetNotFound(w, r)
		return
	}
	body, ok := readBoundedRaw(w, r, maxBodyJSON)
	if !ok {
		return
	}
	rollback, err := decodeFleetAbort(body)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid body",
			Detail: "expected {\"rollback\": bool}", Status: http.StatusBadRequest,
		})
		return
	}
	p, _ := principalOf(r)
	payload := s.auditPayload(r.Context(), p, rbac.ActionReleaseWrite, target,
		mustJSON(map[string]any{"name": name, "namespace": ns, "rollback": rollback}))
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: ws.ID,
		Action: "fleet.abort", ResourceType: "fleet", ResourceID: ns + "/" + name,
		RequestID: httpx.RequestID(r), Payload: payload,
	}
	if err := s.st.Append(r.Context(), audit); err != nil {
		internal(w, r)
		return
	}
	updated, err := s.gateway.AbortAgentFleet(r.Context(), ns, name, rollback)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		s.writeProblemKube(w, r, err)
		return
	}
	s.completeAuditDetail(r.Context(), audit, "success", mustJSON(map[string]any{
		"generation": updated.Generation, "rollback": rollback,
		"annotation": updated.Annotations[kube.AnnFleetAbort],
	}))
	writeJSON(w, http.StatusOK, renderFleet(*updated))
}
