package core

// F6 cluster registration (design-core §6.6): platform-admin mints the
// registry row and its one-time bootstrap token — returned exactly once
// and stored only as its SHA-256 hash (§7.1); the agent burns it at §5.2
// Register.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// fleetRoutes registers the §6.6 cluster surface: registry mutation is a
// platform act, so writes gate at platform-scope iam.write.
func (s *Server) fleetRoutes(mux routeRegistrar) {
	mux.HandleFunc("POST /v1/clusters", s.require(rbac.ActionIAMWrite, platformTarget, s.idempotent(s.handleClusterCreate)))
}

const (
	// agentBootstrapTokenPrefix marks the §7.1 agent-bootstrap token
	// family (distinct from the admin wfp_boot_); agentBootstrapTokenTTL
	// is that table's maximum one-time validity.
	agentBootstrapTokenPrefix = "wfp_abt_"
	agentBootstrapTokenTTL    = 30 * 24 * time.Hour
)

type clusterRegistered struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Status         string          `json:"status"`
	Labels         json.RawMessage `json:"labels"`
	BootstrapToken string          `json:"bootstrapToken"`
	CreatedAt      string          `json:"createdAt"`
}

func (s *Server) handleClusterCreate(w http.ResponseWriter, r *http.Request) {
	p, _ := principalOf(r)
	var req struct {
		Name   string          `json:"name"`
		Labels json.RawMessage `json:"labels"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" || len(req.Name) > 255 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid cluster", Status: http.StatusBadRequest,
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
	token, hash, err := auth.NewPrefixedToken(agentBootstrapTokenPrefix)
	if err != nil {
		internal(w, r)
		return
	}
	audit := &store.AuditEntry{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	c, err := s.st.RegisterClusterWithBootstrapToken(r.Context(), req.Name, labels, hash, agentBootstrapTokenPrefix, p.ID, agentBootstrapTokenTTL)
	if err != nil {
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
	writeJSON(w, http.StatusCreated, clusterRegistered{
		ID: c.ID, Name: c.Name, Status: c.Status, Labels: labels,
		BootstrapToken: token, CreatedAt: c.CreatedAt.UTC().Format(timeRFC3339),
	})
}
