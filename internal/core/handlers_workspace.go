package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// mustJSON renders deterministic audit payloads (store.mustJSON is
// unexported there).
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// workspaceRoutes registers the §5.2 workspace surface. GET list is any
// principal; create is PA (platform target); get is ≥viewer on the
// workspace; patch is A on the workspace; delete is PA (platform target).
func (s *Server) workspaceRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/workspaces", s.authenticated(s.handleWorkspaceList))
	mux.HandleFunc("POST /v1/workspaces",
		s.require(rbac.ActionWorkspaceCreate, platformTarget, s.idempotent(s.handleWorkspaceCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}", s.authenticated(s.handleWorkspaceGet))
	mux.HandleFunc("PATCH /v1/workspaces/{workspace}",
		s.authenticated(s.idempotent(s.handleWorkspacePatch)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}",
		s.authenticated(s.handleWorkspaceDelete))
}

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])$`)

func validName(s string) bool {
	return nameRe.MatchString(s)
}

type workspaceJSON struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	DisplayName string          `json:"displayName"`
	Status      string          `json:"status"`
	Quota       json.RawMessage `json:"quota"`
	Settings    json.RawMessage `json:"settings"`
	CreatedAt   string          `json:"createdAt"`
	UpdatedAt   string          `json:"updatedAt"`
}

func renderWorkspace(w store.Workspace) workspaceJSON {
	if len(w.Quota) == 0 {
		w.Quota = json.RawMessage("{}")
	}
	if len(w.Settings) == 0 {
		w.Settings = json.RawMessage("{}")
	}
	return workspaceJSON{
		ID: w.ID, Name: w.Name, DisplayName: w.DisplayName, Status: w.Status,
		Quota: w.Quota, Settings: w.Settings,
		CreatedAt: w.CreatedAt.UTC().Format(timeRFC3339),
		UpdatedAt: w.UpdatedAt.UTC().Format(timeRFC3339),
	}
}

func (s *Server) handleWorkspaceList(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if l := queryInt(r, "limit"); l > 0 {
		limit = min(l, 500)
	}
	ws, err := s.st.ListWorkspaces(r.Context(), limit)
	if err != nil {
		internal(w, r)
		return
	}
	items := make([]workspaceJSON, 0, len(ws))
	for _, x := range ws {
		items = append(items, renderWorkspace(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "nextCursor": nil})
}

func (s *Server) handleWorkspaceCreate(w http.ResponseWriter, r *http.Request) {
	p, _ := principalOf(r)
	var req struct {
		Name        string          `json:"name"`
		DisplayName string          `json:"displayName"`
		Quota       json.RawMessage `json:"quota"`
	}
	if err := decodeJSON(r, &req); err != nil || !validName(req.Name) || len(req.DisplayName) > 128 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid workspace", Status: http.StatusBadRequest,
		})
		return
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r),
	}
	ws, err := s.st.CreateWorkspace(r.Context(), req.Name, req.DisplayName,
		p.Type, p.ID, httpx.RequestID(r), req.Quota, nil, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if isUniqueViolation(err) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Workspace name already exists", Status: http.StatusConflict,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, renderWorkspace(ws))
}

func (s *Server) handleWorkspaceGet(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionWorkspaceRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	writeJSON(w, http.StatusOK, renderWorkspace(ws))
}

func (s *Server) handleWorkspacePatch(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionWorkspaceWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	p, _ := principalOf(r)
	var req struct {
		DisplayName *string         `json:"displayName"`
		Status      *string         `json:"status"`
		Quota       json.RawMessage `json:"quota"`
		Settings    json.RawMessage `json:"settings"`
	}
	if err := decodeJSON(r, &req); err != nil ||
		(req.Status != nil && *req.Status != "active" && *req.Status != "suspended") ||
		(req.DisplayName != nil && len(*req.DisplayName) > 128) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid workspace patch", Status: http.StatusBadRequest,
		})
		return
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID,
	}
	updated, err := s.st.UpdateWorkspace(r.Context(), ws.ID, req.DisplayName, req.Status, req.Quota, req.Settings, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderWorkspace(updated))
}

func (s *Server) handleWorkspaceDelete(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	// §5.2: DELETE is PA — the workspace itself is a platform-level
	// resource, so only platform bindings contain the target.
	if !s.authorize(w, r, rbac.ActionWorkspaceWrite, platformTarget(r)) {
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID,
	}
	if err := s.st.SoftDeleteWorkspace(r.Context(), ws.ID, audit); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderWorkspace(ws))
}

// resolveWorkspace fetches {workspace} (name or uuid), mapping
// ErrNotFound to the 404 problem.
func (s *Server) resolveWorkspace(w http.ResponseWriter, r *http.Request) (store.Workspace, bool) {
	ws, err := s.st.GetWorkspaceByName(r.Context(), r.PathValue("workspace"))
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

// completeAudit records the §6.8 outcome; a completion failure leaves the
// row pending (the guarded update is idempotent) and logs only.
func (s *Server) completeAudit(ctx context.Context, audit *store.AuditEntry, outcome string, cause error) {
	detail := []byte("{}")
	if cause != nil {
		detail = mustJSON(map[string]any{"error": cause.Error()})
	}
	s.completeAuditDetail(ctx, audit, outcome, detail)
}

// completeAuditDetail is completeAudit with a pre-built outcome_detail
// (completion columns are excluded from the chain hash, §4.2). An entry
// with no assigned id was never appended (e.g. an idempotent no-op), so
// there is nothing to settle.
func (s *Server) completeAuditDetail(ctx context.Context, audit *store.AuditEntry, outcome string, detail []byte) {
	if audit == nil || audit.ID == "" {
		return
	}
	if len(detail) == 0 {
		detail = []byte("{}")
	}
	if err := s.st.Complete(ctx, audit.ID, outcome, detail); err != nil && s.log != nil {
		s.log.Warn("audit completion deferred", "audit_id", audit.ID, "err", err)
	}
}

// unpinnedProblem is the F4 422 for references that cannot produce the
// frozen CRD's required digest+repository.
func unpinnedProblem(w http.ResponseWriter, r *http.Request, detail string) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "unpinned", Title: "Unresolved artifact reference",
		Detail: detail, Status: http.StatusUnprocessableEntity,
	})
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func queryInt(r *http.Request, key string) int {
	n, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil {
		return 0
	}
	return n
}
