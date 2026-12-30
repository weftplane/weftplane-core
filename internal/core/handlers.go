package core

import (
	"encoding/json"
	"net/http"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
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
		Name         string `json:"name,omitempty"`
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
			bj.Role = roleRef{Name: *b.RoleName}
		} else if b.CustomRoleID != nil {
			bj.Role = roleRef{CustomRoleID: *b.CustomRoleID}
		}
		if b.ResourceType != nil && b.ResourceID != nil {
			res := *b.ResourceType + "/" + *b.ResourceID
			bj.Resource = &res
		}
		bindings = append(bindings, bj)
	}
	quotas := map[string]int64{}
	var quotaWS *store.Workspace
	for _, b := range rows {
		if b.WorkspaceID != nil {
			if wq, err := s.st.GetWorkspaceByName(r.Context(), *b.WorkspaceID); err == nil {
				quotaWS = &wq
				break
			}
		}
	}
	if quotaWS == nil {
		if wq, err := s.workspaceQuotaFor(r); err == nil {
			quotaWS = wq
		}
	}
	if quotaWS != nil {
		var q map[string]int64
		if json.Unmarshal(quotaWS.Quota, &q) == nil {
			if q != nil {
				quotas = q
			}
		}
	}
	flags := map[string]any{
		"oidcConfigured":   s.idp != nil,
		"policyEnforced":   s.policy != nil && s.policy.Enforced(),
		"policyOverride":   s.policy != nil && s.policy.overridden,
		"publish":          true,
		"events":           true,
		"webhooks":         s.webhookCipher != nil,
		"logsStreaming":    s.logSourceMode != "",
		"auditAnchoring":   s.auditSinkURL != "",
		"approvals":        s.approvals != nil,
		"fleetRelay":       s.hub != nil,
		"corsAllowList":    len(s.corsOrigins) > 0,
		"trustedProxyHops": s.proxyHops,
	}
	for k, v := range s.featureFlags {
		flags[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"principal":    principalJSON{Type: p.Type, ID: p.ID},
		"bindings":     bindings,
		"quotas":       quotas,
		"featureFlags": flags,
	})
}

// subjectWire maps storage names to the wire enum (§5.3).
func subjectWire(t string) string {
	if t == "serviceAccount" {
		return rbac.SubjectServiceAccount
	}
	return t
}

const timeRFC3339 = "2006-01-02T15:04:05.000Z"
