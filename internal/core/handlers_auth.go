package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// SessionTTL is the §7.1 refresh-token sliding lifetime; every rotation
// re-extends it.
const SessionTTL = 30 * 24 * time.Hour

// maxBodyJSON bounds request JSON bodies (§613-class caps).
const maxBodyJSON = 1 << 20

// decodeJSON reads a bounded JSON body.
func decodeJSON(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyJSON+1))
	if err != nil {
		return err
	}
	if len(body) > maxBodyJSON {
		return errors.New("payload too large")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return err
	}
	return nil
}

// sessionCreated is the §5.3 SessionCreated shape. Provisioned rides only
// the bootstrap response; every other session response omits it.
type sessionCreated struct {
	AccessToken  string                `json:"accessToken"`
	RefreshToken string                `json:"refreshToken"`
	TokenType    string                `json:"tokenType"`
	ExpiresAt    time.Time             `json:"expiresAt"`
	Principal    principalJSON         `json:"principal"`
	Provisioned  *bootstrapProvisioned `json:"provisioned,omitempty"`
}

// bootstrapProvisioned is the first-run provisioning outcome (§7.5). The
// Console codes to this exact shape: status is "created" on first run and
// "existing" when adopted idempotently; report mirrors the audit messages.
// The whole object is omitted when provision=false.
type bootstrapProvisioned struct {
	Workspace provisionedResource `json:"workspace"`
	Project   provisionedResource `json:"project"`
	Binding   provisionedBinding  `json:"binding"`
	Report    []string            `json:"report"`
}

type provisionedResource struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Status string `json:"status"`
}

type provisionedBinding struct {
	Role   string `json:"role"`
	Scope  string `json:"scope"`
	Status string `json:"status"`
}
type principalJSON struct {
	Type        string  `json:"type"`
	ID          string  `json:"id"`
	DisplayName *string `json:"displayName,omitempty"`
	Email       *string `json:"email,omitempty"`
}

// sessionJSON is one §5.2 Session item (spec components.Session shape).
type sessionJSON struct {
	ID              string    `json:"id"`
	Client          string    `json:"client"`
	DeviceLabel     *string   `json:"deviceLabel,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	LastRefreshedAt time.Time `json:"lastRefreshedAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
}

// handleSessionCreate exchanges an OIDC ID token for a Core session (§6.1):
// verify against the IdP JWKS, JIT-provision the user, sync claim groups,
// mint access + rotating refresh.
func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	if s.idp == nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "oidc-unconfigured", Title: "No OIDC issuer configured",
			Status: http.StatusServiceUnavailable,
			Detail: "Set CORE_IDP_ISSUER (OIDC) or authenticate via POST /v1/auth/bootstrap/session with a bootstrap token.",
		})
		return
	}
	var req struct {
		IDToken     string  `json:"idToken"`
		Client      string  `json:"client"`
		DeviceLabel *string `json:"deviceLabel"`
	}
	if err := decodeJSON(r, &req); err != nil || req.IDToken == "" ||
		(req.Client != "cli" && req.Client != "console") {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid session request",
			Status: http.StatusBadRequest,
		})
		return
	}
	claims, err := s.idp.Verify(r.Context(), req.IDToken)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "invalid-id-token", Title: "ID token rejected", Status: http.StatusUnauthorized,
		})
		return
	}
	u, err := s.st.UpsertUser(r.Context(), claims.Issuer, claims.Subject, claims.Email, claims.Name)
	if errors.Is(err, store.ErrUserDisabled) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "user-disabled", Title: "Account is disabled", Status: http.StatusForbidden,
		})
		return
	}
	if err != nil {
		internal(w, r)
		return
	}
	groupIDs, err := s.st.SyncGroups(r.Context(), u.ID, claims.Groups)
	if err != nil {
		internal(w, r)
		return
	}
	refresh, refreshHash, err := auth.NewPrefixedToken(RefreshPrefix)
	if err != nil {
		internal(w, r)
		return
	}
	sess, err := s.st.CreateSession(r.Context(), u.ID, req.Client, req.DeviceLabel, groupIDs, refreshHash, SessionTTL)
	if err != nil {
		internal(w, r)
		return
	}
	s.writeSession(w, r, http.StatusCreated, u.ID, u.DisplayName, u.Email, sess, refresh)
}

// handleSessionRefresh is the rotating refresh (§7.1): a superseded token
// outside the grace window kills the whole family.
func (s *Server) handleSessionRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refreshToken"`
	}
	if err := decodeJSON(r, &req); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid refresh request", Status: http.StatusBadRequest,
		})
		return
	}
	if !strings.HasPrefix(req.RefreshToken, RefreshPrefix) {
		s.unauthenticated(w, r)
		return
	}
	refresh, newHash, err := auth.NewPrefixedToken(RefreshPrefix)
	if err != nil {
		internal(w, r)
		return
	}
	rot, err := s.st.RotateRefresh(r.Context(), auth.TokenHash(req.RefreshToken), newHash, SessionTTL)
	switch {
	case errors.Is(err, store.ErrReuseDetected):
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "refresh-revoked", Title: "Token family revoked",
			Status: http.StatusUnauthorized,
		})
		return
	case errors.Is(err, store.ErrUnknownToken):
		s.unauthenticated(w, r)
		return
	case err != nil:
		internal(w, r)
		return
	}
	// The refresh response never carries display fields — a DB read for
	// them would buy nothing at rotation time.
	s.writeSession(w, r, http.StatusOK, rot.UserID, nil, nil, store.Session{
		ID: rot.SessionID, UserID: rot.UserID, ExpiresAt: time.Now().Add(SessionTTL),
	}, refresh)
}

// handleSessionRevoke is §5.2 DELETE /v1/auth/sessions/{sessionId}: any
// principal revokes their own sessions; iam.write (platform scope) may
// revoke any — SAs can never match iam.* actions, keeping the
// admin path human-only. Revocation feeds the SidDenylist (10 s staleness
// bound) and is audited (§6.8 write-ahead).
func (s *Server) handleSessionRevoke(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(r)
	if !ok {
		s.unauthenticated(w, r)
		return
	}
	sessionID := r.PathValue("sessionId")
	if !isUUID(sessionID) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Session not found", Status: http.StatusNotFound,
		})
		return
	}
	owner, err := s.st.SessionOwner(r.Context(), sessionID)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Session not found", Status: http.StatusNotFound,
		})
		return
	}
	if err != nil {
		internal(w, r)
		return
	}
	reason := "user_revoked"
	isAdmin := false
	if p.Type != rbac.SubjectUser || p.ID != owner {
		if !s.authorize(w, r, rbac.ActionIAMWrite, platformTarget(r)) {
			return
		}
		reason = "admin_revoked"
		isAdmin = true
	}
	// Write-ahead: the decision row commits before the action. The rule
	// snapshot rides only rows whose decision consulted rules (the admin
	// path); an own-session revoke decided on ownership alone.
	payload := mustJSON(map[string]any{"reason": reason})
	if isAdmin {
		payload = s.auditPayload(r.Context(), p, rbac.ActionIAMWrite, platformTarget(r), payload)
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID,
		Action: "session.revoke", ResourceType: "session", ResourceID: sessionID,
		RequestID: httpx.RequestID(r),
		Payload:   payload,
	}
	if err := s.st.Append(r.Context(), audit); err != nil && s.log != nil {
		s.log.Warn("audit write-ahead failed", "action", "session.revoke", "err", err)
	}
	if _, err := s.st.RevokeSession(r.Context(), sessionID, reason); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// handleSessionList is §5.2 GET /v1/auth/sessions: the calling principal's
// own sessions, newest-first. Service accounts hold no sessions
// (iam.sessions is user-scoped) — the honest answer is an empty list.
func (s *Server) handleSessionList(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(r)
	if !ok {
		s.unauthenticated(w, r)
		return
	}
	cursor, limit := listPageParams(r)
	sortField, desc, ok := parseListSort(w, r, "id", "client", "deviceLabel", "createdAt", "lastRefreshedAt", "expiresAt")
	if !ok {
		return
	}
	render := func(sess store.SessionRow) sessionJSON {
		return sessionJSON{
			ID:              sess.ID,
			Client:          sess.Client,
			DeviceLabel:     sess.Device,
			CreatedAt:       sess.CreatedAt,
			LastRefreshedAt: sess.LastRefreshedAt,
			ExpiresAt:       sess.ExpiresAt,
		}
	}
	if p.Type != rbac.SubjectUser {
		writeList(w, r, []sessionJSON{}, "", 0)
		return
	}
	out, next, total, err := listWithSort(r, cursor, limit, sortField, desc,
		func(ctx context.Context, cur string, lim int) ([]store.SessionRow, string, int, error) {
			return s.st.ListUserSessionsPage(ctx, p.ID, cur, lim)
		}, render)
	if err != nil {
		writeListError(w, r, err)
		return
	}
	writeList(w, r, out, next, total)
}

// isUUID guards the {sessionId} path value before any ::uuid cast — a
// malformed id is a plain miss (404), never a 500.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
	}
	return true
}

// handleBootstrapSession is §7.5: burn the one-time token and open the
// platform-admin's first session, atomically.
func (s *Server) handleBootstrapSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string  `json:"token"`
		Client      string  `json:"client"`
		DeviceLabel *string `json:"deviceLabel"`
		// Provision defaults to true (absent = provision): the first-run
		// convenience is on unless the caller explicitly opts out.
		Provision *bool `json:"provision"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Client != "cli" && req.Client != "console" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid bootstrap request", Status: http.StatusBadRequest,
		})
		return
	}
	// TrimSpace mirrors the CLI's input trim (a pasted token may carry
	// stray whitespace) — the hash below must be of the same value the
	// staging side trimmed to.
	req.Token = strings.TrimSpace(req.Token)
	if !strings.HasPrefix(req.Token, BootstrapPrefix) {
		// Descriptive on purpose: a prefix-less submission (a bare hex
		// token, a truncated copy) is a staging mistake, not a secret to
		// guard — the shape itself names the fix. Still 401, and the
		// pre-authn layer has already billed the auth class (§7.4).
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:   "invalid-bootstrap-token",
			Title:  "Invalid bootstrap token",
			Status: http.StatusUnauthorized,
			Detail: "The bootstrap token must start with " + BootstrapPrefix +
				" — stage the full prefixed token (a bare hex value or a truncated copy will not authenticate).",
		})
		return
	}
	refresh, refreshHash, err := auth.NewPrefixedToken(RefreshPrefix)
	if err != nil {
		internal(w, r)
		return
	}
	provision := req.Provision == nil || *req.Provision
	var (
		u      store.User
		sess   store.Session
		prov   store.BootstrapProvision
		bootAu *store.AuditEntry
	)
	if provision {
		u, sess, prov, err = s.st.BootstrapSessionProvisioned(r.Context(),
			auth.TokenHash(req.Token), req.Client, req.DeviceLabel, refreshHash, SessionTTL, httpx.RequestID(r))
	} else {
		// Explicit opt-out keeps the pre-provisioning behavior: bootstrap
		// user + platform admin binding + session only. The response omits
		// `provisioned` entirely.
		u, sess, bootAu, err = s.st.BootstrapSession(r.Context(),
			auth.TokenHash(req.Token), req.Client, req.DeviceLabel, refreshHash, SessionTTL, httpx.RequestID(r))
	}
	if errors.Is(err, store.ErrUnknownToken) {
		s.unauthenticated(w, r) // unknown, burned, or expired — one shape (§7.1)
		return
	}
	if errors.Is(err, store.ErrUserDisabled) {
		// The token burn rolled back with the refused session; the token
		// stays usable once the account is re-enabled.
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "user-disabled", Title: "Account is disabled", Status: http.StatusForbidden,
		})
		return
	}
	if err != nil {
		internal(w, r)
		return
	}
	var provisioned *bootstrapProvisioned
	if provision {
		// Complete the write-ahead rows the provisioning transaction
		// committed (workspace.create, project.create, binding.create).
		for _, a := range prov.Audits {
			s.completeAudit(r.Context(), a, "success", nil)
		}
		provisioned = &bootstrapProvisioned{
			Workspace: provisionedResource{Name: prov.Workspace.Name, ID: prov.Workspace.ID, Status: prov.Workspace.Status},
			Project:   provisionedResource{Name: prov.Project.Name, ID: prov.Project.ID, Status: prov.Project.Status},
			Binding:   provisionedBinding{Role: prov.Binding.Role, Scope: prov.Binding.Scope, Status: prov.Binding.Status},
			Report:    prov.Report,
		}
	} else if bootAu != nil {
		// The legacy path's platform-admin grant was created in this tx;
		// settle its write-ahead binding.create row.
		s.completeAudit(r.Context(), bootAu, "success", nil)
	}
	s.writeSessionWith(w, r, http.StatusCreated, u.ID, u.DisplayName, u.Email, sess, refresh, provisioned)
}

func (s *Server) writeSession(w http.ResponseWriter, r *http.Request, status int, userID string, displayName, email *string, sess store.Session, refresh string) {
	s.writeSessionWith(w, r, status, userID, displayName, email, sess, refresh, nil)
}

func (s *Server) writeSessionWith(w http.ResponseWriter, r *http.Request, status int, userID string, displayName, email *string, sess store.Session, refresh string, provisioned *bootstrapProvisioned) {
	access, err := s.signer.Mint(userID, "user", sess.ID, time.Now())
	if err != nil {
		internal(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(sessionCreated{ // #nosec G117 -- login response deliberately returns the freshly minted session token
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
		ExpiresAt:    sess.ExpiresAt,
		Principal:    principalJSON{Type: "user", ID: userID, DisplayName: displayName, Email: email},
		Provisioned:  provisioned,
	})
}

func internal(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "internal", Title: "Internal error", Status: http.StatusInternalServerError,
	})
}
