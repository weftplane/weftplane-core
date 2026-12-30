package core

// §5.2 management surface (batch-1): projects, role bindings (workspace/
// project/platform), custom roles, users, groups, service accounts, and
// their tokens. Name-keyed routes resolve then authorize (the
// handleWorkspaceGet template); the PA-only platform routes gate at
// require(rbac.ActionIAMWrite, platformTarget) so only platform-scope
// bindings match. Every unsafe route honors Idempotency-Key (§5.1) — the
// first DELETEs in the codebase to do so, an intentional §5.1 upgrade.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// iamRoutes registers the §5.2 surface. Reads are ≥viewer on the resolved
// workspace/project (auditor excluded — no project.read); project mutations
// are project.create; other IAM writes are iam.write; token ops are
// admin-only per spec (the mint/list/revoke are secrets-adjacent).
func (s *Server) iamRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/workspaces/{workspace}/projects", s.authenticated(s.handleProjectList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/projects", s.authenticated(s.idempotent(s.handleProjectCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/projects/{project}", s.authenticated(s.handleProjectGet))
	mux.HandleFunc("PATCH /v1/workspaces/{workspace}/projects/{project}", s.authenticated(s.idempotent(s.handleProjectPatch)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/projects/{project}", s.authenticated(s.idempotent(s.handleProjectDelete)))

	mux.HandleFunc("GET /v1/workspaces/{workspace}/role_bindings", s.authenticated(s.handleWorkspaceBindingList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/role_bindings", s.authenticated(s.idempotent(s.handleWorkspaceBindingCreate)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/role_bindings/{bindingId}", s.authenticated(s.idempotent(s.handleWorkspaceBindingDelete)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/projects/{project}/role_bindings", s.authenticated(s.handleProjectBindingList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/projects/{project}/role_bindings", s.authenticated(s.idempotent(s.handleProjectBindingCreate)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/projects/{project}/role_bindings/{bindingId}", s.authenticated(s.idempotent(s.handleProjectBindingDelete)))

	mux.HandleFunc("GET /v1/platform/role_bindings", s.require(rbac.ActionIAMWrite, platformTarget, s.handlePlatformBindingList))
	mux.HandleFunc("POST /v1/platform/role_bindings", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handlePlatformBindingCreate)))
	mux.HandleFunc("DELETE /v1/platform/role_bindings/{bindingId}", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handlePlatformBindingDelete)))

	mux.HandleFunc("GET /v1/workspaces/{workspace}/roles", s.authenticated(s.handleCustomRoleList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/roles", s.authenticated(s.idempotent(s.handleCustomRoleCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/roles/{roleId}", s.authenticated(s.handleCustomRoleGet))
	mux.HandleFunc("PATCH /v1/workspaces/{workspace}/roles/{roleId}", s.authenticated(s.idempotent(s.handleCustomRolePatch)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/roles/{roleId}", s.authenticated(s.idempotent(s.handleCustomRoleDelete)))

	mux.HandleFunc("GET /v1/users", s.require(rbac.ActionIAMWrite, platformTarget, s.handleUserList))
	mux.HandleFunc("PATCH /v1/users/{userId}", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleUserPatch)))
	mux.HandleFunc("GET /v1/groups", s.require(rbac.ActionIAMWrite, platformTarget, s.handleGroupList))
	mux.HandleFunc("POST /v1/groups", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleGroupCreate)))
	mux.HandleFunc("POST /v1/groups/{groupId}/members", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleGroupMemberAdd)))
	mux.HandleFunc("DELETE /v1/groups/{groupId}/members", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleGroupMemberRemove)))

	mux.HandleFunc("GET /v1/workspaces/{workspace}/service_accounts", s.authenticated(s.handleServiceAccountList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/service_accounts", s.authenticated(s.idempotent(s.handleServiceAccountCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/service_accounts/{serviceAccountId}", s.authenticated(s.handleServiceAccountGet))
	mux.HandleFunc("PATCH /v1/workspaces/{workspace}/service_accounts/{serviceAccountId}", s.authenticated(s.idempotent(s.handleServiceAccountPatch)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/service_accounts/{serviceAccountId}", s.authenticated(s.idempotent(s.handleServiceAccountDelete)))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/service_accounts/{serviceAccountId}/tokens", s.authenticated(s.idempotent(s.handleTokenCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/service_accounts/{serviceAccountId}/tokens", s.authenticated(s.handleTokenList))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/service_accounts/{serviceAccountId}/tokens/{tokenId}", s.authenticated(s.idempotent(s.handleTokenDelete)))
}

// validRuleActions is the §5.4 permission vocabulary custom-role rules may
// reference; anything else is a 422 (a typo'd action would silently grant
// nothing but still render).
var validRuleActions = map[string]bool{
	string(rbac.ActionWorkspaceRead):   true,
	string(rbac.ActionWorkspaceCreate): true,
	string(rbac.ActionWorkspaceWrite):  true,
	string(rbac.ActionProjectRead):     true,
	string(rbac.ActionProjectCreate):   true,
	string(rbac.ActionArtifactRead):    true,
	string(rbac.ActionArtifactPublish): true,
	string(rbac.ActionReleaseRead):     true,
	string(rbac.ActionReleaseWrite):    true,
	string(rbac.ActionEventsRead):      true,
	string(rbac.ActionLogsRead):        true,
	string(rbac.ActionApprovalDecide):  true,
	string(rbac.ActionAuditRead):       true,
	string(rbac.ActionAuditVerify):     true,
	string(rbac.ActionIAMWrite):        true,
}

var builtinRoleNames = map[string]bool{
	rbac.RoleAdmin: true, rbac.RolePublisher: true, rbac.RoleDeployer: true,
	rbac.RoleApprover: true, rbac.RoleViewer: true, rbac.RoleAuditor: true,
	rbac.RoleAuthor: true,
}

// resourceKindRe bounds the resource-scope kind segment (release,
// mcpartifact, …) to a lowercase kebab DNS-label shape; the ns/name tail
// is validated by the slash geometry plus the 253-char total cap.
var resourceKindRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// resolveProject fetches the path {project} within the workspace; a
// missing project is the 404 problem.
func (s *Server) resolveProject(w http.ResponseWriter, r *http.Request, ws store.Workspace) (store.Project, bool) {
	p, err := s.st.GetProjectByName(r.Context(), ws.ID, r.PathValue("project"))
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

// resolveServiceAccount fetches the path {serviceAccountId} inside the
// workspace; cross-tenant or malformed ids are 404 (no existence leak).
func (s *Server) resolveServiceAccount(w http.ResponseWriter, r *http.Request, ws store.Workspace) (store.ServiceAccount, bool) {
	id := r.PathValue("serviceAccountId")
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Service account not found", Status: http.StatusNotFound,
		})
		return store.ServiceAccount{}, false
	}
	sa, err := s.st.GetServiceAccount(r.Context(), ws.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Service account not found", Status: http.StatusNotFound,
		})
		return store.ServiceAccount{}, false
	}
	if err != nil {
		internal(w, r)
		return store.ServiceAccount{}, false
	}
	return sa, true
}

// quotaMax reads one numeric knob from the workspace's §5.5 quota jsonb;
// ok is false when unset (no limit enforced). A present-but-non-integer
// value (e.g. a string "5") also reads as unset — accepted posture: a
// typo'd quota widens rather than bricking the workspace.
func quotaMax(quota []byte, field string) (int64, bool) {
	var q map[string]json.Number
	if json.Unmarshal(quota, &q) != nil {
		return 0, false
	}
	v, ok := q[field]
	if !ok {
		return 0, false
	}
	n, err := v.Int64()
	return n, err == nil
}

func quotaProblem(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "quota-exceeded", Title: "Workspace quota exceeded", Status: http.StatusForbidden,
	})
}

// ---- projects ----

type projectJSON struct {
	ID          string `json:"id"`
	WorkspaceID string `json:"workspaceId"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Namespace   string `json:"namespace"`
	Status      string `json:"status"`
	CreatedAt   string `json:"createdAt"`
}

func renderProject(p store.Project) projectJSON {
	dn := p.DisplayName
	if dn == "" {
		dn = p.Name
	}
	return projectJSON{
		ID: p.ID, WorkspaceID: p.WorkspaceID, Name: p.Name, DisplayName: dn,
		Namespace: p.Namespace, Status: p.Status,
		CreatedAt: p.CreatedAt.UTC().Format(timeRFC3339),
	}
}

func (s *Server) handleProjectList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "name", "displayName", "status", "createdAt")
	if !ok {
		return
	}
	if sortField != "" {
		all, _, err := listAllPages(r.Context(), func(ctx context.Context, cur string, lim int) ([]projectJSON, string, int, error) {
			ps, next, total, err := s.st.ListProjects(ctx, ws.ID, cur, lim)
			if err != nil {
				return nil, "", 0, err
			}
			out := make([]projectJSON, 0, len(ps))
			for _, p := range ps {
				out = append(out, renderProject(p))
			}
			return out, next, total, nil
		})
		if err != nil {
			writeListError(w, r, err)
			return
		}
		page, next, total, err := sortAndPageByField(all, cursor, limit, desc, sortField)
		if err != nil {
			if errors.Is(err, store.ErrInvalidCursor) {
				invalidCursorProblem(w, r)
				return
			}
			internal(w, r)
			return
		}
		writeList(w, r, page, next, total)
		return
	}
	items, next, total, err := s.st.ListProjects(r.Context(), ws.ID, cursor, limit)
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			invalidCursorProblem(w, r)
			return
		}
		internal(w, r)
		return
	}
	out := make([]projectJSON, 0, len(items))
	for _, p := range items {
		out = append(out, renderProject(p))
	}
	writeList(w, r, out, next, total)
}

func (s *Server) handleProjectCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectCreate, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	}
	if err := decodeJSON(r, &req); err != nil || !validName(req.Name) || len(req.DisplayName) > 128 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid project", Status: http.StatusBadRequest,
		})
		return
	}
	// §5.5 quota: maxProjects counts live projects. Count-then-insert is
	// TOCTOU-raced under concurrent creates (residual overshoot bounded by
	// the racing requests — accepted posture); a counter error denies
	// closed rather than widening the cap.
	if max, ok := quotaMax(ws.Quota, "maxProjects"); ok {
		n, err := s.st.CountProjects(r.Context(), ws.ID)
		if err != nil {
			internal(w, r)
			return
		}
		if n >= max {
			quotaProblem(w, r)
			return
		}
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	proj, err := s.st.CreateProjectWithDisplayName(r.Context(), ws.ID, ws.Name, req.Name, req.DisplayName, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if isUniqueViolation(err) {
			// A soft-deleted project keeps its name and namespace, so
			// recreate-same-name lands here too.
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Project name already exists", Status: http.StatusConflict,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	s.emitEvent(r.Context(), store.Event{
		Type: store.EventProjectCreated, Subject: proj.ID, WorkspaceID: ws.ID,
		Data: mustJSON(map[string]any{
			"projectId": proj.ID, "workspaceId": ws.ID, "name": proj.Name,
			"displayName": proj.DisplayName, "namespace": proj.Namespace,
		}),
	})
	writeJSON(w, http.StatusCreated, renderProject(proj))
}

func (s *Server) handleProjectGet(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	proj, ok := s.resolveProject(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID}) {
		return
	}
	writeJSON(w, http.StatusOK, renderProject(proj))
}

func (s *Server) handleProjectPatch(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	proj, ok := s.resolveProject(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectCreate, rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		DisplayName *string `json:"displayName"`
		Status      *string `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid project patch", Status: http.StatusBadRequest,
		})
		return
	}
	if req.Status != nil && *req.Status != "active" && *req.Status != "suspended" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "status must be active or suspended",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	if req.DisplayName != nil && (strings.TrimSpace(*req.DisplayName) == "" || len(*req.DisplayName) > 128) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "displayName must be 1..128 characters",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	if req.Status == nil && req.DisplayName == nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "At least one of displayName or status is required",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	updated, err := s.st.PatchProject(r.Context(), ws.ID, proj.Name, req.DisplayName, req.Status, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderProject(updated))
}

func (s *Server) handleProjectDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	proj, ok := s.resolveProject(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectCreate, rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID}) {
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	if err := s.st.SoftDeleteProject(r.Context(), ws.ID, proj.Name, audit); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- role bindings ----

type roleRefJSON struct {
	Name         string `json:"name,omitempty"`
	CustomRoleID string `json:"customRoleId,omitempty"`
}

type subjectJSON struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type roleBindingJSON struct {
	ID          string      `json:"id"`
	Scope       string      `json:"scope"`
	WorkspaceID string      `json:"workspaceId,omitempty"`
	Workspace   string      `json:"workspace,omitempty"`
	Project     string      `json:"project,omitempty"`
	Resource    string      `json:"resource,omitempty"`
	Role        roleRefJSON `json:"role"`
	Subject     subjectJSON `json:"subject"`
	CreatedAt   string      `json:"createdAt"`
}

func renderRoleBinding(b store.RoleBindingRow) roleBindingJSON {
	out := roleBindingJSON{
		ID: b.ID, Scope: b.Scope,
		Subject:   subjectJSON{Type: b.SubjectType, ID: b.SubjectID},
		CreatedAt: b.CreatedAt.UTC().Format(timeRFC3339),
	}
	if b.WorkspaceID != nil {
		out.WorkspaceID = *b.WorkspaceID
	}
	if b.Workspace != nil {
		out.Workspace = *b.Workspace
	}
	if b.Project != nil {
		out.Project = *b.Project
	}
	if b.ResourceType != nil && b.ResourceID != nil {
		out.Resource = *b.ResourceType + "/" + *b.ResourceID
	}
	if b.RoleName != nil {
		out.Role.Name = *b.RoleName
	}
	if b.CustomRoleID != nil {
		out.Role.CustomRoleID = *b.CustomRoleID
	}
	return out
}

// bindingCreateRequest is the §5.2 RoleBindingCreate body.
type bindingCreateRequest struct {
	Scope    string      `json:"scope"`
	Project  string      `json:"project"`
	Resource string      `json:"resource"`
	Role     roleRefJSON `json:"role"`
	Subject  subjectJSON `json:"subject"`
}

// validateBindingCreate checks the shared body invariants: exactly one of
// role.name/role.customRoleId, a known subject type and uuid subject, and
// no SA admin/approver binding (the DB CHECK is the belt; this is the
// clean-422 suspension).
func validateBindingCreate(req bindingCreateRequest) string {
	switch {
	case req.Role.Name != "" && req.Role.CustomRoleID != "":
		return "role: exactly one of name or customRoleId"
	case req.Role.Name == "" && req.Role.CustomRoleID == "":
		return "role: exactly one of name or customRoleId"
	case req.Role.Name != "" && !builtinRoleNames[req.Role.Name]:
		return "role: unknown built-in role"
	case req.Role.CustomRoleID != "" && !isUUID(req.Role.CustomRoleID):
		return "role: customRoleId must be a uuid"
	case req.Subject.Type != rbac.SubjectUser && req.Subject.Type != rbac.SubjectGroup && req.Subject.Type != rbac.SubjectServiceAccount:
		return "subject.type: unknown subject type"
	case !isUUID(req.Subject.ID):
		return "subject.id: must be a uuid"
	case req.Subject.Type == rbac.SubjectServiceAccount && (req.Role.Name == rbac.RoleAdmin || req.Role.Name == rbac.RoleApprover):
		return "subject: service accounts cannot hold admin or approver roles"
	}
	return ""
}

// bindingTarget resolves the custom role (tenancy-checked) and builds the
// store insert. workspaceID/projectID may be "" per the scope geometry.
func (s *Server) bindingTarget(w http.ResponseWriter, r *http.Request, req bindingCreateRequest, wsID, projectID string) (store.BindingCreate, bool) {
	out := store.BindingCreate{
		Scope:        req.Scope,
		WorkspaceID:  wsID,
		ProjectID:    projectID,
		RoleName:     req.Role.Name,
		CustomRoleID: req.Role.CustomRoleID,
		SubjectType:  req.Subject.Type,
		SubjectID:    req.Subject.ID,
	}
	if req.Role.CustomRoleID != "" {
		role, err := s.st.GetCustomRoleByID(r.Context(), req.Role.CustomRoleID)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Custom role not found", Status: http.StatusNotFound,
			})
			return out, false
		}
		if err != nil {
			internal(w, r)
			return out, false
		}
		// Workspace-scope bindings demand the role's workspace; platform-
		// scope bindings demand a workspace_id-null role.
		if wsID != "" && role.WorkspaceID != wsID || wsID == "" && role.WorkspaceID != "" {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Custom role is out of scope for this binding",
				Status: http.StatusUnprocessableEntity,
			})
			return out, false
		}
	}
	if req.Scope == "resource" {
		kind, id, ok := strings.Cut(req.Resource, "/")
		if !ok || kind == "" || !strings.Contains(id, "/") || len(req.Resource) > 253 ||
			!resourceKindRe.MatchString(kind) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "resource must be kind/ns/name",
				Status: http.StatusUnprocessableEntity,
			})
			return out, false
		}
		out.ResourceType, out.ResourceID = kind, id
	}
	return out, true
}

// bindingCreate is the shared core of the three POST role_bindings
// variants: allowedScopes is the calling path's scope set, wsID anchors
// workspace/project/resource geometry ("" for the platform path), and
// pathProjectID is set only on the project-path variant (body project is
// resolved to an id there otherwise).
func (s *Server) bindingCreate(w http.ResponseWriter, r *http.Request, wsID, pathProjectID string, allowedScopes map[string]bool) {
	p, _ := principalOf(r)
	var req bindingCreateRequest
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid role binding", Status: http.StatusBadRequest,
		})
		return
	}
	if !allowedScopes[req.Scope] {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "scope not allowed on this endpoint",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	if msg := validateBindingCreate(req); msg != "" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: msg, Status: http.StatusUnprocessableEntity,
		})
		return
	}
	projectID := pathProjectID
	if req.Scope == "project" || req.Scope == "resource" {
		if pathProjectID == "" {
			if req.Project == "" {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "validation-failed", Title: "project is required for project/resource scope",
					Status: http.StatusUnprocessableEntity,
				})
				return
			}
			proj, err := s.st.GetProjectByName(r.Context(), wsID, req.Project)
			if errors.Is(err, store.ErrNotFound) {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "validation-failed", Title: "Unknown project", Status: http.StatusUnprocessableEntity,
				})
				return
			}
			if err != nil {
				internal(w, r)
				return
			}
			projectID = proj.ID
		}
	}
	bc, ok := s.bindingTarget(w, r, req, wsID, projectID)
	if !ok {
		return
	}
	bc.CreatedBy = p.ID
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: wsID}
	row, err := s.st.CreateBinding(r.Context(), bc, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		// No 409 here: role_bindings carries no unique constraint on the
		// scope geometry (a duplicate POST simply binds again — Evaluate
		// unions, no extra privilege).
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, renderRoleBinding(row))
}

// bindingDelete removes one binding, scope-strict: the geometry must match
// the calling path or the id is simply not found there (404).
func (s *Server) bindingDelete(w http.ResponseWriter, r *http.Request, scope, wsID, projectID string) {
	id := r.PathValue("bindingId")
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Role binding not found", Status: http.StatusNotFound,
		})
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: wsID}
	if err := s.st.DeleteBinding(r.Context(), id, scope, wsID, projectID, audit); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Role binding not found", Status: http.StatusNotFound,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleWorkspaceBindingList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	handleBindingList(s, w, r, "workspace", ws.ID, "")
}

func (s *Server) handleWorkspaceBindingCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	s.bindingCreate(w, r, ws.ID, "", map[string]bool{"workspace": true, "project": true, "resource": true})
}

func (s *Server) handleWorkspaceBindingDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	s.bindingDelete(w, r, "workspace", ws.ID, "")
}

func (s *Server) handleProjectBindingList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	proj, ok := s.resolveProject(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID}) {
		return
	}
	// Project-anchored bindings live under both project and resource scopes.
	handleBindingList(s, w, r, "project-resource", ws.ID, proj.ID)
}

func (s *Server) handleProjectBindingCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	proj, ok := s.resolveProject(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID}) {
		return
	}
	s.bindingCreate(w, r, ws.ID, proj.ID, map[string]bool{"project": true, "resource": true})
}

func (s *Server) handleProjectBindingDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	proj, ok := s.resolveProject(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID, ProjectID: proj.ID}) {
		return
	}
	id := r.PathValue("bindingId")
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Role binding not found", Status: http.StatusNotFound,
		})
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	// Project-anchored bindings are project- or resource-scoped; try both.
	err := s.st.DeleteBinding(r.Context(), id, "project", ws.ID, proj.ID, audit)
	if errors.Is(err, store.ErrNotFound) {
		err = s.st.DeleteBinding(r.Context(), id, "resource", ws.ID, proj.ID, audit)
	}
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Role binding not found", Status: http.StatusNotFound,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePlatformBindingList(w http.ResponseWriter, r *http.Request) {
	handleBindingList(s, w, r, "platform", "", "")
}

func (s *Server) handlePlatformBindingCreate(w http.ResponseWriter, r *http.Request) {
	s.bindingCreate(w, r, "", "", map[string]bool{"platform": true})
}

func (s *Server) handlePlatformBindingDelete(w http.ResponseWriter, r *http.Request) {
	s.bindingDelete(w, r, "platform", "", "")
}

// ---- custom roles ----

type ruleJSON struct {
	Action string `json:"action"`
	Effect string `json:"effect"`
}

type customRoleJSON struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Rules     []ruleJSON `json:"rules"`
	Version   int        `json:"version"`
	CreatedAt string     `json:"createdAt"`
}

func renderCustomRole(cr store.CustomRole) customRoleJSON {
	var rules []ruleJSON
	if err := json.Unmarshal(cr.Rules, &rules); err != nil {
		rules = nil
	}
	if rules == nil {
		rules = []ruleJSON{}
	}
	return customRoleJSON{ID: cr.ID, Name: cr.Name, Rules: rules, Version: cr.Version, CreatedAt: cr.CreatedAt.UTC().Format(timeRFC3339)}
}

// validateRules enforces the §5.4 vocabulary: known actions, allow|deny
// effects, at least one rule.
func validateRules(rules []ruleJSON) string {
	if len(rules) == 0 {
		return "rules: at least one rule required"
	}
	for _, ru := range rules {
		if !validRuleActions[ru.Action] {
			return "rules: unknown action " + ru.Action
		}
		if ru.Effect != "allow" && ru.Effect != "deny" {
			return "rules: effect must be allow or deny"
		}
	}
	return ""
}

// resolveCustomRole fetches the path {roleId} within the workspace.
func (s *Server) resolveCustomRole(w http.ResponseWriter, r *http.Request, ws store.Workspace) (store.CustomRole, bool) {
	id := r.PathValue("roleId")
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Custom role not found", Status: http.StatusNotFound,
		})
		return store.CustomRole{}, false
	}
	cr, err := s.st.GetCustomRole(r.Context(), ws.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Custom role not found", Status: http.StatusNotFound,
		})
		return store.CustomRole{}, false
	}
	if err != nil {
		internal(w, r)
		return store.CustomRole{}, false
	}
	return cr, true
}

func (s *Server) handleCustomRoleList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "name", "version", "createdAt")
	if !ok {
		return
	}
	out, next, total, err := listWithSort(r, cursor, limit, sortField, desc,
		func(ctx context.Context, cur string, lim int) ([]store.CustomRole, string, int, error) {
			return s.st.ListCustomRolesPage(ctx, ws.ID, cur, lim)
		}, renderCustomRole)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, out, next, total)
}

func (s *Server) handleCustomRoleCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Name  string     `json:"name"`
		Rules []ruleJSON `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid custom role", Status: http.StatusBadRequest,
		})
		return
	}
	if !validName(req.Name) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid role name", Status: http.StatusUnprocessableEntity,
		})
		return
	}
	if msg := validateRules(req.Rules); msg != "" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: msg, Status: http.StatusUnprocessableEntity,
		})
		return
	}
	rules, err := json.Marshal(req.Rules)
	if err != nil {
		internal(w, r)
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	cr, err := s.st.CreateCustomRole(r.Context(), ws.ID, req.Name, rules, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if isUniqueViolation(err) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Role name already exists", Status: http.StatusConflict,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, renderCustomRole(cr))
}

func (s *Server) handleCustomRoleGet(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	cr, ok := s.resolveCustomRole(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	writeJSON(w, http.StatusOK, renderCustomRole(cr))
}

func (s *Server) handleCustomRolePatch(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if _, ok := s.resolveCustomRole(w, r, ws); !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Rules []ruleJSON `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid custom role patch", Status: http.StatusBadRequest,
		})
		return
	}
	if msg := validateRules(req.Rules); msg != "" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: msg, Status: http.StatusUnprocessableEntity,
		})
		return
	}
	rules, err := json.Marshal(req.Rules)
	if err != nil {
		internal(w, r)
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	cr, err := s.st.PatchCustomRole(r.Context(), ws.ID, r.PathValue("roleId"), nil, rules, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Custom role not found", Status: http.StatusNotFound,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderCustomRole(cr))
}

func (s *Server) handleCustomRoleDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if _, ok := s.resolveCustomRole(w, r, ws); !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	if err := s.st.DeleteCustomRole(r.Context(), ws.ID, r.PathValue("roleId"), audit); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		switch {
		case errors.Is(err, store.ErrNotFound):
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Custom role not found", Status: http.StatusNotFound,
			})
		case errors.Is(err, store.ErrRoleInUse):
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Role is referenced by existing bindings", Status: http.StatusConflict,
			})
		default:
			internal(w, r)
		}
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- users and groups (platform-admin surface) ----

type userJSON struct {
	ID          string `json:"id"`
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	Status      string `json:"status"`
	LastLoginAt any    `json:"lastLoginAt"`
	CreatedAt   string `json:"createdAt"`
}

func renderUser(u store.User) userJSON {
	out := userJSON{ID: u.ID, Issuer: u.Issuer, Subject: u.Subject, Status: u.Status}
	if u.Email != nil {
		out.Email = *u.Email
	}
	if u.DisplayName != nil {
		out.DisplayName = *u.DisplayName
	}
	if u.LastLoginAt != nil {
		out.LastLoginAt = u.LastLoginAt.UTC().Format(timeRFC3339)
	}
	out.CreatedAt = u.CreatedAt.UTC().Format(timeRFC3339)
	return out
}

func (s *Server) handleUserList(w http.ResponseWriter, r *http.Request) {
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "issuer", "subject", "email", "displayName", "status", "createdAt", "lastLoginAt")
	if !ok {
		return
	}
	out, next, total, err := listWithSort(r, cursor, limit, sortField, desc,
		func(ctx context.Context, cur string, lim int) ([]store.User, string, int, error) {
			return s.st.ListUsers(ctx, cur, lim)
		}, renderUser)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, out, next, total)
}

func (s *Server) handleUserPatch(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("userId")
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "User not found", Status: http.StatusNotFound,
		})
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid user patch", Status: http.StatusBadRequest,
		})
		return
	}
	if req.Status != "active" && req.Status != "disabled" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "status must be active or disabled",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	u, err := s.st.SetUserStatus(r.Context(), id, req.Status, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "User not found", Status: http.StatusNotFound,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderUser(u))
}

type groupJSON struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	ExternalID any    `json:"externalId"`
	Name       string `json:"name"`
	CreatedAt  string `json:"createdAt"`
}

func renderGroup(g store.Group) groupJSON {
	out := groupJSON{ID: g.ID, Source: g.Source, Name: g.Name, CreatedAt: g.CreatedAt.UTC().Format(timeRFC3339)}
	if g.ExternalID != nil {
		out.ExternalID = *g.ExternalID
	}
	return out
}

func (s *Server) handleGroupList(w http.ResponseWriter, r *http.Request) {
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "source", "name", "createdAt")
	if !ok {
		return
	}
	out, next, total, err := listWithSort(r, cursor, limit, sortField, desc,
		func(ctx context.Context, cur string, lim int) ([]store.Group, string, int, error) {
			return s.st.ListGroupsPage(ctx, cur, lim)
		}, renderGroup)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, out, next, total)
}

func (s *Server) handleGroupCreate(w http.ResponseWriter, r *http.Request) {
	p, _ := principalOf(r)
	var req struct {
		Name string `json:"name"`
	}
	// No name pattern: local groups mirror OIDC group naming, which is
	// arbitrary — only blankness and length are refused.
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" || len(req.Name) > 255 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid group", Status: http.StatusBadRequest,
		})
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	g, err := s.st.CreateGroup(r.Context(), req.Name, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if isUniqueViolation(err) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Group name already exists", Status: http.StatusConflict,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, renderGroup(g))
}

func (s *Server) handleGroupMemberAdd(w http.ResponseWriter, r *http.Request) {
	gid := r.PathValue("groupId")
	if !isUUID(gid) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Group not found", Status: http.StatusNotFound,
		})
		return
	}
	p, _ := principalOf(r)
	var req struct {
		UserID string `json:"userId"`
	}
	if err := decodeJSON(r, &req); err != nil || !isUUID(req.UserID) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "userId must be a uuid", Status: http.StatusUnprocessableEntity,
		})
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	if err := s.st.AddGroupMember(r.Context(), gid, req.UserID, audit); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Group or user not found", Status: http.StatusNotFound,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGroupMemberRemove(w http.ResponseWriter, r *http.Request) {
	gid := r.PathValue("groupId")
	if !isUUID(gid) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Group not found", Status: http.StatusNotFound,
		})
		return
	}
	uid := r.URL.Query().Get("userId")
	if !isUUID(uid) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Member not found", Status: http.StatusNotFound,
		})
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	removed, err := s.st.RemoveGroupMember(r.Context(), gid, uid, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	if !removed {
		// No deletion happened; the write-ahead row was discarded by the
		// store, so there is nothing to complete — report not-found.
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Member not found", Status: http.StatusNotFound,
		})
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- service accounts and their tokens ----

type serviceAccountJSON struct {
	ID          string `json:"id"`
	WorkspaceID string `json:"workspaceId"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Status      string `json:"status"`
	LastUsedAt  any    `json:"lastUsedAt"`
	CreatedAt   string `json:"createdAt"`
}

func renderServiceAccount(sa store.ServiceAccount) serviceAccountJSON {
	out := serviceAccountJSON{ID: sa.ID, WorkspaceID: sa.WorkspaceID, Name: sa.Name, Status: sa.Status}
	if sa.Description != nil {
		out.Description = *sa.Description
	}
	if sa.LastUsedAt != nil {
		out.LastUsedAt = sa.LastUsedAt.UTC().Format(timeRFC3339)
	}
	out.CreatedAt = sa.CreatedAt.UTC().Format(timeRFC3339)
	return out
}

func (s *Server) handleServiceAccountList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "name", "status", "createdAt", "lastUsedAt")
	if !ok {
		return
	}
	out, next, total, err := listWithSort(r, cursor, limit, sortField, desc,
		func(ctx context.Context, cur string, lim int) ([]store.ServiceAccount, string, int, error) {
			return s.st.ListServiceAccountsPage(ctx, ws.ID, cur, lim)
		}, renderServiceAccount)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, out, next, total)
}

func (s *Server) handleServiceAccountCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Name        string  `json:"name"`
		Description *string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil || !validName(req.Name) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid service account", Status: http.StatusBadRequest,
		})
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	sa, err := s.st.CreateServiceAccount(r.Context(), ws.ID, req.Name, req.Description, p.ID, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if isUniqueViolation(err) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Service account name already exists", Status: http.StatusConflict,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, renderServiceAccount(sa))
}

func (s *Server) handleServiceAccountGet(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	sa, ok := s.resolveServiceAccount(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionProjectRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	writeJSON(w, http.StatusOK, renderServiceAccount(sa))
}

func (s *Server) handleServiceAccountPatch(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	sa, ok := s.resolveServiceAccount(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Description *string `json:"description"`
		Status      *string `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid service account patch", Status: http.StatusBadRequest,
		})
		return
	}
	if req.Status != nil && *req.Status != "active" && *req.Status != "disabled" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "status must be active or disabled",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	updated, err := s.st.PatchServiceAccount(r.Context(), ws.ID, sa.ID, req.Description, req.Status, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderServiceAccount(updated))
}

func (s *Server) handleServiceAccountDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	sa, ok := s.resolveServiceAccount(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	if err := s.st.DeleteServiceAccount(r.Context(), ws.ID, sa.ID, audit); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	sa, ok := s.resolveServiceAccount(w, r, ws)
	if !ok {
		return
	}
	// Token ops are admin-only (iam.write); the audit trail is written
	// standalone after the token row commits.
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		Name      string     `json:"name"`
		ExpiresAt *time.Time `json:"expiresAt"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid token create", Status: http.StatusBadRequest,
		})
		return
	}
	// §5.5 quota: live tokens across the workspace's service accounts.
	// Same accepted TOCTOU posture as maxProjects; counter errors deny
	// closed.
	if max, ok := quotaMax(ws.Quota, "maxApiTokens"); ok {
		n, err := s.st.CountWorkspaceTokens(r.Context(), ws.ID)
		if err != nil {
			internal(w, r)
			return
		}
		if n >= max {
			quotaProblem(w, r)
			return
		}
	}
	expires := time.Now().Add(90 * 24 * time.Hour)
	if req.ExpiresAt != nil {
		expires = req.ExpiresAt.UTC()
		if !expires.After(time.Now()) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "expiresAt must be in the future",
				Status: http.StatusUnprocessableEntity,
			})
			return
		}
		if time.Until(expires) > 365*24*time.Hour {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "expiresAt exceeds the 365 d maximum",
				Status: http.StatusUnprocessableEntity,
			})
			return
		}
	}
	token, hash, err := auth.NewToken()
	if err != nil {
		internal(w, r)
		return
	}
	tokenID, err := s.st.CreateAPIToken(r.Context(), sa.ID, req.Name, hash, token[:12], expires)
	if err != nil {
		internal(w, r)
		return
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID,
		Action: "token.create", ResourceType: "api_token", ResourceID: tokenID,
		Payload: mustJSON(map[string]any{
			"name": req.Name, "tokenPrefix": token[:12],
			"expiresAt": expires.UTC().Format(timeRFC3339),
		}), // secret never re-emitted
	}
	// Write-ahead before completing: Append assigns the entry ID that
	// Complete's guarded UPDATE needs — without it no token.create row
	// would ever exist (the mint is the most sensitive op in the batch).
	if err := s.st.Append(r.Context(), audit); err != nil && s.log != nil {
		s.log.Warn("audit write-ahead failed", "action", "token.create", "err", err)
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": tokenID, "name": req.Name, "tokenPrefix": token[:12],
		"token": token, "expiresAt": expires.UTC().Format(timeRFC3339),
	})
}

type apiTokenJSON struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	TokenPrefix string `json:"tokenPrefix"`
	ExpiresAt   string `json:"expiresAt"`
	LastUsedAt  any    `json:"lastUsedAt"`
	CreatedAt   string `json:"createdAt"`
}

func (s *Server) handleTokenList(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	sa, ok := s.resolveServiceAccount(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "name", "tokenPrefix", "expiresAt", "createdAt", "lastUsedAt")
	if !ok {
		return
	}
	render := func(tk store.SATokenRow) apiTokenJSON {
		item := apiTokenJSON{
			ID: tk.ID, Name: tk.Name, TokenPrefix: tk.TokenPrefix,
			ExpiresAt: tk.ExpiresAt.UTC().Format(timeRFC3339),
			CreatedAt: tk.CreatedAt.UTC().Format(timeRFC3339),
		}
		if tk.LastUsedAt != nil {
			item.LastUsedAt = tk.LastUsedAt.UTC().Format(timeRFC3339)
		}
		return item
	}
	out, next, total, err := listWithSort(r, cursor, limit, sortField, desc,
		func(ctx context.Context, cur string, lim int) ([]store.SATokenRow, string, int, error) {
			return s.st.ListSATokensPage(ctx, sa.ID, cur, lim)
		}, render)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, out, next, total)
}

func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	sa, ok := s.resolveServiceAccount(w, r, ws)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	id := r.PathValue("tokenId")
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Token not found", Status: http.StatusNotFound,
		})
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID}
	live, err := s.st.RevokeServiceAccountToken(r.Context(), sa.ID, id, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, store.ErrNotFound) {
			// No such token on this account — cross-account revoke attempts
			// land here too (no existence leak).
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Token not found", Status: http.StatusNotFound,
			})
			return
		}
		internal(w, r)
		return
	}
	if !live {
		// Already revoked: DELETE is idempotent; no second audit row.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func handleBindingList(s *Server, w http.ResponseWriter, r *http.Request, scope, wsID, projectID string) {
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "scope", "workspace", "project", "resource", "createdAt")
	if !ok {
		return
	}
	out, next, total, err := listWithSort(r, cursor, limit, sortField, desc,
		func(ctx context.Context, cur string, lim int) ([]store.RoleBindingRow, string, int, error) {
			return s.st.ListBindingsByScope(ctx, scope, wsID, projectID, cur, lim)
		}, renderRoleBinding)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, out, next, total)
}
