package core

import (
	"bufio"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
)

// §7.4 rate limiting. Two layers around authn:
//
//   - rateLimitAuth (outer, pre-authn) charges the auth class for
//     unauthenticated attempts: /v1/auth/* and /v1/whoami requests with no
//     bearer credential, keyed per (client IP, issuer) so shared-NAT offices
//     are not locked out. A 2xx from the body-credential
//     session endpoints refunds its charge — authenticated session creation
//     carries a higher per-token allowance, so success never burns the
//     unauthenticated-attempt budget.
//
//   - rateLimitAPI (inner, post-authn) charges the default class per
//     principal (600/min, burst 1200) and the workspace-writes class per
//     (principal, workspace) for POST/PATCH/DELETE under /v1/workspaces/.
//
// Bearer-credential failures after this layer charge the auth class in
// unauthenticated() — the single choke point for rejected credentials.
// A nil limiter disables limiting (tests); cmd wires the §7.4 defaults on.

// sessionPaths are the body-credential endpoints whose 2xx earns a refund.
var sessionPaths = map[string]bool{
	"/v1/auth/sessions":          true,
	"/v1/auth/sessions/refresh":  true,
	"/v1/auth/bootstrap/session": true,
}

func hasBearer(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// rateLimitAuth wraps the pre-authn auth-class layer. The body-credential
// POSTs are charged even WITH a bearer header (sec-sweep MED-1): a bearer
// is meaningless there — publicV1Posts authenticate from the body — and
// letting a garbage header skip the charge made the auth class evadable
// exactly on the endpoints whose handlers do the expensive work.
func (s *Server) rateLimitAuth(next http.Handler) http.Handler {
	if s.limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		bodyCredential := r.Method == http.MethodPost && sessionPaths[p]
		if (strings.HasPrefix(p, "/v1/auth/") || p == "/v1/whoami") && (!hasBearer(r) || bodyCredential) {
			key := s.authKey(r)
			ok, h, retry := s.limiter.Allow(ratelimit.Auth, key)
			if !ok {
				rateLimitProblem(w, r, h, retry)
				return
			}
			rw := &refundWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rw, r)
			if rw.status >= 200 && rw.status < 300 && bodyCredential {
				s.limiter.Refund(ratelimit.Auth, key)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimitAPI wraps the post-authn layers over the routed mux.
func (s *Server) rateLimitAPI(next http.Handler) http.Handler {
	if s.limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalOf(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		ok, h, retry := s.limiter.Allow(ratelimit.Default, "default|"+p.Type+"|"+p.ID)
		if !ok {
			rateLimitProblem(w, r, h, retry)
			return
		}
		if (r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodDelete) &&
			strings.HasPrefix(r.URL.Path, "/v1/workspaces/") {
			rest := r.URL.Path[len("/v1/workspaces/"):]
			ws := ""
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				ws = rest[:i]
			} else {
				ws = rest
			}
			if ws != "" {
				if ok, h, retry := s.limiter.Allow(ratelimit.WorkspaceWrites, ws+"|"+p.Type+"|"+p.ID); !ok {
					rateLimitProblem(w, r, h, retry)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// chargeAuth bills a rejected bearer credential to the auth class, answering
// 429 when the bucket is empty.
func (s *Server) chargeAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.limiter == nil {
		return true
	}
	ok, h, retry := s.limiter.Allow(ratelimit.Auth, s.authKey(r))
	if !ok {
		rateLimitProblem(w, r, h, retry)
		return false
	}
	return true
}

// authKey is the (IP, issuer) bucket: never a bare IP.
func (s *Server) authKey(r *http.Request) string {
	return s.clientIP(r) + "|" + s.issuer
}

// clientIP honors trusted proxy hops: the client address comes from
// X-Forwarded-For only when the header carries exactly proxyHops entries —
// the de-facto append convention (proxy_add_x_forwarded_for, ALB) leaves
// one entry per appending proxy, the client leftmost, and an overwrite
// edge emits the same single-entry shape. The count is validated strictly:
// a junk-prefixed header (attacker-injected entries shift any positional
// selection onto untrusted data) or a truncated one falls back to the
// socket peer, and the selected entry must parse as an IP — a spoofed or
// pass-through header can never rotate the auth bucket key. Fail-closed.
// chart/values.yaml documents the mandated proxy convention.
func (s *Server) clientIP(r *http.Request) string {
	if s.proxyHops > 0 {
		entries := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if len(entries) == s.proxyHops {
			if ip := strings.TrimSpace(entries[0]); ip != "" && net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func rateLimitProblem(w http.ResponseWriter, r *http.Request, h ratelimit.Headers, retry int) {
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	w.Header().Set("RateLimit-Limit", strconv.Itoa(h.Limit))
	w.Header().Set("RateLimit-Remaining", strconv.Itoa(h.Remaining))
	w.Header().Set("RateLimit-Reset", strconv.Itoa(h.ResetSecs))
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "rate-limited", Title: "Rate limit exceeded",
		Status: http.StatusTooManyRequests,
		Detail: "Per-pod documented limit; global budget = limit x replicas (§7.4)",
	})
}

// refundWriter lets the outer layer observe the final status for the
// session-creation refund.
type refundWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *refundWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader, w.status = true, code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *refundWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

// Flush forwards to the underlying writer so streaming responses survive
// the refund wrapper.
func (w *refundWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *refundWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *refundWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
