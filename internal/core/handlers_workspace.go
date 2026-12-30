package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// canonicalObjectJSON validates optional JSON object fields before they reach
// Postgres jsonb, which rejects NUL escapes that encoding/json accepts.
func canonicalObjectJSON(raw json.RawMessage) (json.RawMessage, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, true
	}
	if invalidJSONUnicodeEscapes(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, false
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, false
	}
	if jsonValueHasNUL(v) {
		return nil, false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	return b, true
}

// workspaceQuotaFields mirrors the OpenAPI WorkspaceQuota schema. Values are
// minimums (maxProjects is 1; the rest allow 0 to deny all writes).
var workspaceQuotaFields = map[string]int64{
	"maxProjects":             1,
	"maxReleases":             0,
	"maxApiTokens":            0,
	"maxWebhookSubscriptions": 0,
	"maxClusters":             0,
}

// canonicalQuotaJSON validates a workspace quota document: an object with
// known non-negative integer fields, or null (which clears limits to {}).
func canonicalQuotaJSON(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, true
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage("{}"), true
	}
	norm, ok := canonicalObjectJSON(raw)
	if !ok {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(norm))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	for k, v := range obj {
		min, ok := workspaceQuotaFields[k]
		if !ok {
			return nil, false
		}
		num, ok := v.(json.Number)
		if !ok {
			return nil, false
		}
		n, err := num.Int64()
		if err != nil || n < min {
			return nil, false
		}
	}
	return norm, true
}

func jsonValueHasNUL(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.IndexByte(x, 0) >= 0
	case map[string]any:
		for k, val := range x {
			if strings.IndexByte(k, 0) >= 0 || jsonValueHasNUL(val) {
				return true
			}
		}
	case []any:
		for _, val := range x {
			if jsonValueHasNUL(val) {
				return true
			}
		}
	}
	return false
}

// invalidJSONUnicodeEscapes mirrors the jsonb parser's stricter Unicode rules:
// NUL and unpaired surrogates are rejected before the raw value reaches Postgres.
func invalidJSONUnicodeEscapes(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return true
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		r, ok := parseHex4(raw, i+1)
		if !ok || r == 0 {
			return true
		}
		i += 4
		switch {
		case r >= 0xD800 && r <= 0xDBFF:
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return true
			}
			lo, ok := parseHex4(raw, i+3)
			if !ok || lo < 0xDC00 || lo > 0xDFFF {
				return true
			}
			i += 6
		case r >= 0xDC00 && r <= 0xDFFF:
			return true
		}
	}
	return false
}

func parseHex4(raw []byte, at int) (int, bool) {
	if at+4 > len(raw) {
		return 0, false
	}
	v := 0
	for _, c := range raw[at : at+4] {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= int(c - '0')
		case c >= 'a' && c <= 'f':
			v |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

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
		s.authenticated(s.idempotent(s.handleWorkspaceDelete)))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/dashboard/links",
		s.authenticated(s.handleDashboardLinkMint))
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
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "name", "displayName", "status", "createdAt", "updatedAt")
	if !ok {
		return
	}
	if sortField != "" {
		ws, _, err := listAllPages(r.Context(), s.st.ListWorkspacesPage)
		if err != nil {
			writeListError(w, r, err)
			return
		}
		items := make([]workspaceJSON, 0, len(ws))
		for _, x := range ws {
			items = append(items, renderWorkspace(x))
		}
		page, next, total, err := sortAndPageByField(items, cursor, limit, desc, sortField)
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
	ws, next, total, err := s.st.ListWorkspacesPage(r.Context(), cursor, limit)
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			invalidCursorProblem(w, r)
			return
		}
		internal(w, r)
		return
	}
	items := make([]workspaceJSON, 0, len(ws))
	for _, x := range ws {
		items = append(items, renderWorkspace(x))
	}
	writeList(w, r, items, next, total)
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
	quota, quotaOK := canonicalQuotaJSON(req.Quota)
	if !quotaOK {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid workspace", Status: http.StatusBadRequest,
		})
		return
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r),
	}
	ws, err := s.st.CreateWorkspace(r.Context(), req.Name, req.DisplayName,
		p.Type, p.ID, httpx.RequestID(r), quota, nil, audit)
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
	s.emitEvent(r.Context(), store.Event{
		Type: store.EventWorkspaceCreated, Subject: ws.ID, WorkspaceID: ws.ID,
		Data: mustJSON(map[string]any{
			"workspaceId": ws.ID, "name": ws.Name, "displayName": ws.DisplayName,
			"status": ws.Status,
		}),
	})
	s.syncWorkspaceToRegistry(r.Context(), ws)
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
	quota, quotaOK := canonicalQuotaJSON(req.Quota)
	settings, settingsOK := canonicalObjectJSON(req.Settings)
	if !quotaOK || !settingsOK {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid workspace patch", Status: http.StatusBadRequest,
		})
		return
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r), WorkspaceID: ws.ID,
	}
	updated, err := s.st.UpdateWorkspace(r.Context(), ws.ID, req.DisplayName, req.Status, quota, settings, audit)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	s.emitEvent(r.Context(), store.Event{
		Type: store.EventWorkspaceUpdated, Subject: updated.ID, WorkspaceID: updated.ID,
		Data: mustJSON(map[string]any{
			"workspaceId": updated.ID, "name": updated.Name, "displayName": updated.DisplayName,
			"status": updated.Status,
		}),
	})
	s.syncWorkspaceToRegistry(r.Context(), updated)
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
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Workspace not found", Status: http.StatusNotFound,
			})
			return
		}
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	s.emitEvent(r.Context(), store.Event{
		Type: store.EventWorkspaceDeleted, Subject: ws.ID, WorkspaceID: ws.ID,
		Data: mustJSON(map[string]any{
			"workspaceId": ws.ID, "name": ws.Name, "status": "deleting", "deletedAt": time.Now().UTC(),
		}),
	})
	w.WriteHeader(http.StatusNoContent)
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
