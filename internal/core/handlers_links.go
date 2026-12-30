package core

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

const (
	defaultLinkIssuer = "https://core.weftplane.internal"
	deepLinkTTL       = 300 * time.Second
)

var allowedLinkViews = map[string]bool{
	"/lens/traces":         true,
	"/lens/usage":          true,
	"/lens/cost":           true,
	"/lens/reconciliation": true,
	"/lens/deploy-events":  true,
}

type deepLinkClaims struct {
	Iss  string `json:"iss"`
	Aud  string `json:"aud"`
	Sub  string `json:"sub"`
	JTI  string `json:"jti"`
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Ws   string `json:"wfp_ws"`
	View string `json:"wfp_view"`
}

type dashboardLinkResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
	Workspace string `json:"workspace"`
	View      string `json:"view"`
	URL       string `json:"url,omitempty"`
}

func (s *Server) handleDashboardLinkMint(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionWorkspaceRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	body, ok := readBoundedRaw(w, r, maxBodyJSON)
	if !ok {
		return
	}
	var req struct {
		View string `json:"view"`
	}
	if err := strictUnmarshal(body, &req); err != nil || !allowedLinkViews[req.View] {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid dashboard link request",
			Detail: "view must be one of /lens/traces, /lens/usage, /lens/cost, /lens/reconciliation, /lens/deploy-events",
			Status: http.StatusBadRequest,
		})
		return
	}
	if s.signer == nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "signing-unavailable", Title: "Link signing unavailable",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	p, _ := principalOf(r)
	now := time.Now().UTC()
	iat := now.Unix()
	exp := now.Add(deepLinkTTL).Unix()
	jti := store.UUIDv7()
	issuer := s.linkIssuer
	if issuer == "" {
		issuer = defaultLinkIssuer
	}
	claims := deepLinkClaims{
		Iss: issuer, Aud: "weftplane-console", Sub: p.ID, JTI: jti,
		Iat: iat, Exp: exp, Ws: ws.Name, View: req.View,
	}
	expiresAt := time.Unix(exp, 0).UTC().Format(time.RFC3339)
	payload := s.auditPayload(r.Context(), p, rbac.ActionWorkspaceRead, rbac.Target{WorkspaceID: ws.ID},
		mustJSON(map[string]any{"workspace": ws.Name, "view": req.View, "expiresAt": expiresAt, "jti": jti}))
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: ws.ID,
		Action: "dashboard.link", ResourceType: "workspace", ResourceID: ws.ID,
		RequestID: httpx.RequestID(r), Payload: payload,
	}
	if err := s.st.Append(r.Context(), audit); err != nil {
		internal(w, r)
		return
	}
	token, err := s.signer.SignJWS(claims)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	resp := dashboardLinkResponse{
		Token: token, ExpiresAt: expiresAt, Workspace: ws.Name, View: req.View,
	}
	if s.consoleURL != "" {
		resp.URL = strings.TrimRight(s.consoleURL, "/") + "/link?slt=" + url.QueryEscape(token)
	}
	s.completeAuditDetail(r.Context(), audit, "success", mustJSON(map[string]any{
		"workspace": ws.Name, "view": req.View, "expiresAt": expiresAt, "jti": jti,
	}))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}
