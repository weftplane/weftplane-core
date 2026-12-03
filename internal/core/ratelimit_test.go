package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

func TestRateLimitAuthClass429(t *testing.T) {
	s := &Server{limiter: ratelimit.New(), issuer: "iss"}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	h := s.rateLimitAuth(next)

	var last *httptest.ResponseRecorder
	for i := 0; i < ratelimit.Auth.Burst+1; i++ {
		last = httptest.NewRecorder()
		h.ServeHTTP(last, httptest.NewRequest(http.MethodGet, "/v1/whoami", nil))
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", last.Code)
	}
	if last.Header().Get("Retry-After") == "" || last.Header().Get("RateLimit-Limit") != "10" {
		t.Fatalf("limiter headers missing: %v", last.Header())
	}
	if got := problemType(last); got != "rate-limited" {
		t.Fatalf("problem type %q", got)
	}
	// A bearer request to the same path bypasses the pre-authn charge.
	ok := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/auth/sessions", nil)
	r.Header.Set("Authorization", "Bearer x")
	h.ServeHTTP(ok, r)
	if ok.Code != http.StatusOK {
		t.Fatalf("bearer-charged request: %d", ok.Code)
	}
}

func TestRateLimitRefundOnSessionSuccess(t *testing.T) {
	s := &Server{limiter: ratelimit.New(), issuer: "iss"}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(201) })
	h := s.rateLimitAuth(next)

	for i := 0; i < ratelimit.Auth.Burst; i++ {
		if c := httptest.NewRecorder(); func() int {
			h.ServeHTTP(c, httptest.NewRequest(http.MethodPost, "/v1/auth/sessions", strings.NewReader("{}")))
			return c.Code
		}() != http.StatusCreated {
			t.Fatalf("request %d failed", i)
		}
	}
	// Every success refunded: the bucket is still full.
	if ok, _, _ := s.limiter.Allow(ratelimit.Auth, "192.0.2.1|iss"); !ok {
		t.Fatal("successful session creations consumed the unauth budget")
	}
}

func TestRateLimitRejectedCredentialCharged(t *testing.T) {
	s := &Server{limiter: ratelimit.New(), issuer: "iss"}
	for i := 0; i < ratelimit.Auth.Burst; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
		r.Header.Set("Authorization", "Bearer garbage")
		s.unauthenticated(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: status %d", i, w.Code)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
	r.Header.Set("Authorization", "Bearer garbage")
	s.unauthenticated(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("credential spray not limited: %d", w.Code)
	}
}

func TestRateLimitDefaultClassPerPrincipal(t *testing.T) {
	lim := ratelimit.New()
	for i := 0; i < ratelimit.Default.Burst; i++ {
		lim.Allow(ratelimit.Default, "default|user|u1")
	}
	s := &Server{limiter: lim, issuer: "iss"}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	h := s.rateLimitAPI(next)

	r := httptest.NewRequest(http.MethodGet, "/v1/workspaces", nil)
	r = r.WithContext(contextWithPrincipal(r, Principal{Type: rbac.SubjectUser, ID: "u1"}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("default class not enforced: %d", w.Code)
	}

	lim2 := ratelimit.New()
	s2 := &Server{limiter: lim2, issuer: "iss"}
	r2 := httptest.NewRequest(http.MethodGet, "/v1/workspaces", nil)
	w2 := httptest.NewRecorder()
	s2.rateLimitAPI(next).ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("principal-less request limited: %d", w2.Code)
	}
}

func TestRateLimitWorkspaceWrites(t *testing.T) {
	lim := ratelimit.New()
	for i := 0; i < ratelimit.WorkspaceWrites.Burst; i++ {
		lim.Allow(ratelimit.WorkspaceWrites, "ws1|user|u1")
	}
	s := &Server{limiter: lim, issuer: "iss"}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	h := s.rateLimitAPI(next)

	r := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws1/releases", strings.NewReader("{}"))
	r = r.WithContext(contextWithPrincipal(r, Principal{Type: rbac.SubjectUser, ID: "u1"}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("workspace-writes class not enforced: %d", w.Code)
	}
	// Another workspace is a separate bucket.
	r2 := httptest.NewRequest(http.MethodPost, "/v1/workspaces/ws2/releases", strings.NewReader("{}"))
	r2 = r2.WithContext(contextWithPrincipal(r2, Principal{Type: rbac.SubjectUser, ID: "u1"}))
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("per-workspace bucketing broken: %d", w2.Code)
	}
}

func TestClientIPTrustedProxyHops(t *testing.T) {
	s := &Server{proxyHops: 1}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.9:4444"
	// Honest append chain: exactly one entry per trusted hop, client leftmost.
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := s.clientIP(r); got != "203.0.113.7" {
		t.Fatalf("clientIP = %q", got)
	}
	s0 := &Server{}
	if got := s0.clientIP(r); got != "10.0.0.9" {
		t.Fatalf("no-hops clientIP = %q", got)
	}
}

func TestClientIPRejectsJunkPrefixedXFF(t *testing.T) {
	s := &Server{proxyHops: 1}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.9:4444"
	// Junk prefix + the proxy's appended peer: two entries for one trusted
	// hop — the attacker-chosen entry must never become the bucket key.
	r.Header.Set("X-Forwarded-For", "junk, 203.0.113.7")
	if got := s.clientIP(r); got != "10.0.0.9" {
		t.Fatalf("junk-prefixed XFF selected: %q", got)
	}
	// Over-long honest chain: more entries than hops.
	r.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.7")
	if got := s.clientIP(r); got != "10.0.0.9" {
		t.Fatalf("over-count XFF selected: %q", got)
	}
	// Pass-through misconfig: a single non-IP entry.
	r.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := s.clientIP(r); got != "10.0.0.9" {
		t.Fatalf("non-IP entry selected: %q", got)
	}
	// Absent header falls back to the socket peer.
	r.Header.Del("X-Forwarded-For")
	if got := s.clientIP(r); got != "10.0.0.9" {
		t.Fatalf("absent XFF: %q", got)
	}
	// Two trusted hops: the honest shape is two entries, client leftmost.
	s2 := &Server{proxyHops: 2}
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 198.51.100.1")
	if got := s2.clientIP(r); got != "203.0.113.7" {
		t.Fatalf("two-hop clientIP = %q", got)
	}
}

// contextWithPrincipal mirrors authenticate's context attachment.
func contextWithPrincipal(r *http.Request, p Principal) context.Context {
	return context.WithValue(r.Context(), principalKey{}, p)
}

// problemType extracts the problem slug from a recorded response.
func problemType(w *httptest.ResponseRecorder) string {
	var p struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	return strings.TrimPrefix(p.Type, "https://weftplane.io/problems/")
}

// MED-1a: a bearer header on a body-credential POST is meaningless (the
// endpoint authenticates from the body) and must not bypass the auth-class
// charge — the pre-authn layer bills it like a credential attempt.
func TestRateLimitAuthChargesBodyCredentialWithBearer(t *testing.T) {
	s := &Server{limiter: ratelimit.New(), issuer: "iss"}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	h := s.rateLimitAuth(next)

	var last *httptest.ResponseRecorder
	for i := 0; i < ratelimit.Auth.Burst+1; i++ {
		last = httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/v1/auth/sessions", strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer garbage")
		h.ServeHTTP(last, r)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("POST+bearer on a body-credential path: %d, want 429", last.Code)
	}
	// The refund still applies to a 2xx body-credential POST with a
	// bearer header: success never burns the unauthenticated budget.
	ok := &Server{limiter: ratelimit.New(), issuer: "iss"}
	h2 := ok.rateLimitAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	for i := 0; i < ratelimit.Auth.Burst; i++ {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/v1/auth/sessions", strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer someone")
		h2.ServeHTTP(rec, r)
		if rec.Code != http.StatusCreated {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	if allow, _, _ := ok.limiter.Allow(ratelimit.Auth, "192.0.2.1|iss"); !allow {
		t.Fatal("2xx body-credential POST with a bearer header did not refund")
	}
}

// MED-2: the api-token probe is DB work, so the auth bucket is spent
// before it — an exhausted bucket never reaches the store even for a
// valid token, and a successful probe refunds its charge (net zero for
// legitimate traffic).
func TestAPIProbeChargedBeforeLookup(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()
	var audit store.AuditEntry
	ws, err := st.CreateWorkspace(ctx, uniqueName("med2-ws"), "MED-2", "user", "", "req_med2", nil, nil, &audit)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := st.CreateServiceAccount(ctx, ws.ID, "med2-sa", nil, store.UUIDv7(), &store.AuditEntry{})
	if err != nil {
		t.Fatal(err)
	}
	token, hash, err := auth.NewPrefixedToken(APIPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAPIToken(ctx, sa.ID, "med2", hash, APIPrefix, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	s := &Server{st: st, limiter: ratelimit.New(), issuer: "iss"}
	authed := s.authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := func(srv *Server, tok string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/v1/workspaces", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		srv.authenticate(authed).ServeHTTP(rec, r)
		return rec
	}

	// Garbage wfp_ tokens: each attempt bills the auth class (via the
	// pre-probe charge) and 401s.
	for i := 0; i < ratelimit.Auth.Burst; i++ {
		if rec := req(s, APIPrefix+"garbage"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("garbage token %d: %d, want 401", i, rec.Code)
		}
	}
	// Bucket empty: even a VALID token is refused before its lookup — the
	// old probe-first order would have resolved it and returned 200.
	if rec := req(s, token); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("valid token on an empty bucket: %d, want 429", rec.Code)
	}

	// Valid traffic nets to zero: one valid request leaves the bucket full.
	s2 := &Server{st: st, limiter: ratelimit.New(), issuer: "iss"}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/workspaces", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	s2.authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token: %d, want 200", rec.Code)
	}
	key := s2.clientIP(r) + "|" + s2.issuer
	for i := 0; i < ratelimit.Auth.Burst; i++ {
		if ok, _, _ := s2.limiter.Allow(ratelimit.Auth, key); !ok {
			t.Fatalf("auth bucket drained at %d/%d — the probe charge was not refunded", i+1, ratelimit.Auth.Burst)
		}
	}
}
