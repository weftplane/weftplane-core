package core

import (
	"encoding/json"
	"net/http"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
)

// handleWhoami renders §5.2's principal + bindings view.
func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	p, _ := principalOf(r)
	var groups []string
	if p.Type == rbac.SubjectUser && p.SessionID != "" {
		// Best-effort: a revoked session fails authn via the denylist; a
		// snapshot read error here must not 500 the whole view.
		groups, _ = s.st.SessionGroups(r.Context(), p.SessionID)
	}
	rows, err := s.st.ListBindings(r.Context(), p.Type, p.ID, groups)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "internal", Title: "Internal error", Status: http.StatusInternalServerError,
		})
		return
	}
	type principalJSON struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	type roleRef struct {
		CustomRoleID string `json:"customRoleId,omitempty"`
	}
	type subjectJSON struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	type bindingJSON struct {
		ID          string      `json:"id"`
		Scope       string      `json:"scope"`
		WorkspaceID *string     `json:"workspaceId,omitempty"`
		Workspace   *string     `json:"workspace,omitempty"`
		Project     *string     `json:"project,omitempty"`
		Resource    *string     `json:"resource,omitempty"`
		Role        any         `json:"role"`
		Subject     subjectJSON `json:"subject"`
		CreatedAt   string      `json:"createdAt"`
	}
	bindings := make([]bindingJSON, 0, len(rows))
	for _, b := range rows {
		bj := bindingJSON{
			ID: b.ID, Scope: b.Scope,
			WorkspaceID: b.WorkspaceID,
			Workspace:   b.Workspace, Project: b.Project,
			Subject:   subjectJSON{Type: subjectWire(b.SubjectType), ID: b.SubjectID},
			CreatedAt: b.CreatedAt.UTC().Format(timeRFC3339),
		}
		if b.RoleName != nil {
			bj.Role = *b.RoleName
		} else if b.CustomRoleID != nil {
			bj.Role = roleRef{CustomRoleID: *b.CustomRoleID}
		}
		if b.ResourceType != nil && b.ResourceID != nil {
			res := *b.ResourceType + "/" + *b.ResourceID
			bj.Resource = &res
		}
		bindings = append(bindings, bj)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"principal": principalJSON{Type: p.Type, ID: p.ID},
		"bindings":  bindings,
	})
}

// subjectWire maps storage names to the wire enum (§5.3).
func subjectWire(t string) string {
	if t == rbac.SubjectServiceAccount {
		return "serviceAccount"
	}
	return t
}

const timeRFC3339 = "2006-01-02T15:04:05.000Z"
