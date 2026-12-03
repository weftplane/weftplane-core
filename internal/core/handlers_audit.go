package core

// The audit read surface (§4.2): the workspace self-serve leg, the
// platform-wide admin leg, and chain verification. Auth posture rides the
// §5.4 matrix via actions — audit.read (admin + auditor), audit.verify
// (admin + auditor, platform scope) — so the openapi x-required-role notes
// are minimums, not the enforcement.

import (
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

func (s *Server) auditRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/workspaces/{workspace}/audit", s.authenticated(s.handleWorkspaceAudit))
	mux.HandleFunc("GET /v1/audit", s.authenticated(s.handlePlatformAudit))
	mux.HandleFunc("GET /v1/audit/verify", s.authenticated(s.handleAuditVerify))
}

// handleWorkspaceAudit is the self-serve leg: a workspace's own hash-chained
// trail, newest-first, cursor-paged.
func (s *Server) handleWorkspaceAudit(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionAuditRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	s.queryAudit(w, r, ws.ID)
}

// handlePlatformAudit is the /v1/audit admin leg — the same store query
// unscoped (platform target). Included per disposition: trivial from the
// workspace leg's query.
func (s *Server) handlePlatformAudit(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, rbac.ActionAuditRead, platformTarget(r)) {
		return
	}
	s.queryAudit(w, r, "")
}

// queryAudit parses the page params and renders the AuditList envelope.
func (s *Server) queryAudit(w http.ResponseWriter, r *http.Request, workspaceID string) {
	f := store.AuditFilter{WorkspaceID: workspaceID}
	if v := r.URL.Query().Get("action"); v != "" {
		f.Action = v
	}
	if v := r.URL.Query().Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid since", Status: http.StatusBadRequest,
				Detail: "since must be an RFC3339 timestamp",
			})
			return
		}
		f.Since = t
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid limit", Status: http.StatusBadRequest,
				Detail: "limit must be a positive integer",
			})
			return
		}
		f.Limit = n
	}
	f.Cursor = r.URL.Query().Get("cursor")

	items, next, total, err := s.st.ListAudit(r.Context(), f)
	if err != nil {
		if err == store.ErrInvalidCursor {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid cursor", Status: http.StatusBadRequest,
			})
			return
		}
		internal(w, r)
		return
	}

	// The workspace leg sets no-store handler-side: audit rows are sensitive
	// and the platform leg's no-store rides the defaultCachePrefixes match.
	if workspaceID != "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	var nextCursor *string
	if next != "" {
		nextCursor = &next
	}
	writeJSON(w, http.StatusOK, struct {
		Items         []auditEntryJSON `json:"items"`
		NextCursor    *string          `json:"nextCursor"`
		TotalEstimate int              `json:"totalEstimate"`
	}{Items: renderAuditEntries(items), NextCursor: nextCursor, TotalEstimate: total})
}

// auditEntryJSON is the openapi AuditEntry wire shape (required: id, time,
// actorType, action, requestId; the rest optional).
type auditEntryJSON struct {
	ID           string    `json:"id"`
	Time         time.Time `json:"time"`
	ActorType    string    `json:"actorType"`
	ActorDisplay string    `json:"actorDisplay,omitempty"`
	Workspace    string    `json:"workspace,omitempty"`
	Action       string    `json:"action"`
	ResourceType string    `json:"resourceType,omitempty"`
	ResourceID   string    `json:"resourceId,omitempty"`
	RequestID    string    `json:"requestId"`
	DecisionID   *string   `json:"decisionId"`
	Outcome      string    `json:"outcome,omitempty"`
}

func renderAuditEntries(items []store.AuditQueryRow) []auditEntryJSON {
	out := make([]auditEntryJSON, 0, len(items))
	for _, it := range items {
		var decision *string
		if it.DecisionID != "" {
			d := it.DecisionID
			decision = &d
		}
		out = append(out, auditEntryJSON{
			ID: it.ID, Time: it.Time, ActorType: it.ActorType,
			ActorDisplay: it.ActorDisplay, Workspace: it.WorkspaceName,
			Action: it.Action, ResourceType: it.ResourceType, ResourceID: it.ResourceID,
			RequestID: it.RequestID, DecisionID: decision, Outcome: it.Outcome,
		})
	}
	return out
}

// handleAuditVerify is GET /v1/audit/verify: the full-chain re-render plus
// the latest §7.7 anchor time. The store's Verify was built for this exact
// surface; the only new store surface is the anchor timestamp.
func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, rbac.ActionAuditVerify, platformTarget(r)) {
		return
	}
	res, err := s.st.Verify(r.Context())
	if err != nil {
		internal(w, r)
		return
	}
	anchored, err := s.st.LastAuditAnchor(r.Context())
	if err != nil {
		internal(w, r)
		return
	}
	var lastAnchored *time.Time
	if !anchored.IsZero() {
		lastAnchored = &anchored
	}
	var headID *string
	if res.HeadID != "" {
		h := res.HeadID
		headID = &h
	}
	writeJSON(w, http.StatusOK, struct {
		Valid          bool       `json:"valid"`
		HeadID         *string    `json:"headId"`
		HeadHash       string     `json:"headHash"`
		VerifiedRows   int        `json:"verifiedRows"`
		LastAnchoredAt *time.Time `json:"lastAnchoredAt"`
	}{
		Valid: res.Valid, HeadID: headID, HeadHash: hex.EncodeToString(res.HeadHash),
		VerifiedRows: res.VerifiedRows, LastAnchoredAt: lastAnchored,
	})
}
