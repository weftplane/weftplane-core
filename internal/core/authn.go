package core

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/metrics"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// Token prefixes (§7.1): refresh tokens never authenticate API requests,
// bootstrap tokens authenticate only their burn endpoint.
const (
	RefreshPrefix   = "wfp_srt_"
	BootstrapPrefix = "wfp_boot_"
	APIPrefix       = "wfp_"

	bootstrapPath = "/v1/auth/bootstrap/session"
)

// publicV1Posts do their own authn from body credentials (§5.2) and are
// exempt from bearer authn — but only for POST; GET /v1/auth/sessions is
// an authenticated session list. The bootstrap endpoint verifies+burns its
// body token in the handler.
var publicV1Posts = map[string]bool{
	"/v1/auth/sessions":         true, // ID token in body (§6.1)
	"/v1/auth/sessions/refresh": true, // refresh token in body
	bootstrapPath:               true, // bootstrap token in body
}

type principalKey struct{}

// Principal is the resolved bearer identity.
type Principal struct {
	Type      string // rbac.SubjectUser | rbac.SubjectServiceAccount
	ID        string
	SessionID string // users: access-JWT sid
	TokenID   string // service accounts: api-token id
}

func principalOf(r *http.Request) (Principal, bool) {
	p, ok := r.Context().Value(principalKey{}).(Principal)
	return p, ok && p.Type != ""
}

type revokedSource interface {
	RevokedSessionIDs(ctx context.Context, window time.Duration) (map[string]struct{}, error)
}

// SidDenylist is the §7.1 access-JWT rejection cache: revoked sids with a
// 10 s staleness bound, checked at authn. A failed refresh keeps the last
// snapshot — the bound degrades, the check never opens.
type SidDenylist struct {
	src     revokedSource
	refresh time.Duration

	mu     sync.Mutex
	denied map[string]struct{}
	stamp  time.Time
}

func NewSidDenylist(src revokedSource, refresh time.Duration) *SidDenylist {
	return &SidDenylist{src: src, refresh: refresh, denied: map[string]struct{}{}}
}

func (d *SidDenylist) Denied(ctx context.Context, sid string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if time.Since(d.stamp) >= d.refresh {
		if sids, err := d.src.RevokedSessionIDs(ctx, 15*time.Minute); err == nil {
			if sids == nil {
				sids = map[string]struct{}{}
			}
			d.denied = sids
			d.stamp = time.Now()
		}
	}
	_, ok := d.denied[sid]
	return ok
}

// authenticate resolves the bearer (§7.1: access JWT, wfp_ api token, or
// bootstrap token on its endpoint only) and attaches the principal.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/v1/") || (r.Method == http.MethodPost && publicV1Posts[p]) {
			next.ServeHTTP(w, r)
			return
		}
		if websocketLogTicketRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			s.unauthenticated(w, r)
			return
		}
		switch {
		case strings.HasPrefix(token, RefreshPrefix), strings.HasPrefix(token, BootstrapPrefix):
			// Refresh tokens authenticate only their body-credential
			// endpoint; bootstrap tokens only theirs.
			s.unauthenticated(w, r)
			return
		case strings.HasPrefix(token, APIPrefix):
			// Sec-sweep MED-2: the probe is DB work — the auth bucket is
			// spent BEFORE it (§7.4: a rejected credential bills the class
			// before further work), so an exhausted bucket never reaches
			// the store; a success refunds the charge. Net effect: valid
			// token traffic pays nothing, garbage pays per attempt.
			if !s.chargeAuth(w, r) {
				return
			}
			t, err := s.st.LookupAPIToken(r.Context(), auth.TokenHash(token))
			if err != nil {
				s.writeUnauthenticated(w, r) // already billed above
				return
			}
			if s.limiter != nil {
				s.limiter.Refund(ratelimit.Auth, s.authKey(r))
			}
			p := Principal{Type: rbac.SubjectServiceAccount, ID: t.ServiceAccountID, TokenID: t.TokenID}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
			return
		default:
			claims, err := auth.Verify(s.keys, token, time.Now())
			if err != nil || claims.Type != "user" {
				s.unauthenticated(w, r)
				return
			}
			if s.deny.Denied(r.Context(), claims.Session) {
				s.unauthenticated(w, r)
				return
			}
			p := Principal{Type: rbac.SubjectUser, ID: claims.Subject, SessionID: claims.Session}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
			return
		}
	})
}

func (s *Server) unauthenticated(w http.ResponseWriter, r *http.Request) {
	// §7.4: a rejected credential attempt bills the auth class (no bearer
	// presented → the pre-authn layer already charged /v1/auth/* paths).
	// Callers that billed the class themselves (the MED-2 pre-probe
	// charge) use writeUnauthenticated to avoid a double spend.
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") && !s.chargeAuth(w, r) {
		return
	}
	s.writeUnauthenticated(w, r)
}

func (s *Server) writeUnauthenticated(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "unauthenticated", Title: "Authentication required",
		Status: http.StatusUnauthorized,
	})
}

// targetFn resolves the §6.2 target for a request.
type targetFn func(*http.Request) rbac.Target

// platformTarget matches only platform-scope bindings (§6.2 step 2) — the
// target of platform-level resources and the PA-only §5.4 rows.
func platformTarget(*http.Request) rbac.Target { return rbac.Target{} }

// authenticated asserts a resolved principal and nothing more — for §5.2
// "any principal" endpoints.
func (s *Server) authenticated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principalOf(r); !ok {
			s.unauthenticated(w, r)
			return
		}
		next(w, r)
	}
}

// authorize evaluates the action against an already-resolved target,
// writing the 403 problem itself; handlers that must resolve a resource
// (name→id) before authorizing call this directly instead of require().
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, action rbac.Action, target rbac.Target) bool {
	p, _ := principalOf(r)
	bindings, err := s.bindings.Bindings(r.Context(), p.Type, p.ID, nil,
		func(ctx context.Context) ([]rbac.Binding, error) {
			return s.collectBindings(ctx, p)
		})
	metrics.AuthzCacheHitRatio.Set(s.bindings.HitRatio())
	if err != nil {
		if errors.Is(err, store.ErrUnknownToken) {
			s.writeUnauthenticated(w, r)
			return false
		}
		internal(w, r)
		return false
	}
	if !rbac.Evaluate(rbac.Subject{Type: p.Type, ID: p.ID}, action, target, bindings) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "forbidden", Title: "Insufficient role", Status: http.StatusForbidden,
		})
		return false
	}
	return true
}

// collectBindings is the shared loader: session-snapshot groups for users
// (§6.1) folded into the §6.2 step-1 collection.
func (s *Server) collectBindings(ctx context.Context, p Principal) ([]rbac.Binding, error) {
	groups, err := s.sessionGroups(ctx, p)
	if err != nil {
		return nil, err
	}
	return s.st.CollectBindings(ctx, p.Type, p.ID, groups)
}

// require authorizes a handler: §6.2 evaluation over the 20 s snapshot
// cache; a collection failure denies closed (fail-closed RBAC).
func (s *Server) require(action rbac.Action, target targetFn, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principalOf(r); !ok {
			s.unauthenticated(w, r)
			return
		}
		if !s.authorize(w, r, action, target(r)) {
			return
		}
		next(w, r)
	}
}

// sessionGroups reads the §6.1 session snapshot (users only; fixed at
// session creation, so IdP-group removal lands at next login).
func (s *Server) sessionGroups(ctx context.Context, p Principal) ([]string, error) {
	if p.Type != rbac.SubjectUser || p.SessionID == "" {
		return nil, nil
	}
	return s.st.SessionGroups(ctx, p.SessionID)
}
