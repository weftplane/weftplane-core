// Package core hosts Weftplane Core's C1 REST surface (docs/design-core.md
// §5): httpx conventions, bearer authn (§7.1), §6.2 RBAC enforcement, and
// the endpoint handlers.
package core

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/hub"
	hubv1connect "github.com/weftplane/weftplane-core/internal/hub/hubv1/hubv1connect"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

// Config wires the server's external facts. VerifyPEMs holds additional
// verification-only keys for the §7.2 rotation overlap (new key primary 24 h
// before old retires); the active signer is passed to New directly. When
// IDPIssuer is empty, the ID-token exchange answers 503 oidc-unconfigured.
type Config struct {
	VerifyPEMs map[string][]byte

	// IDPIssuer + IDPAudience configure the §6.1 relying party.
	IDPIssuer   string
	IDPAudience string

	// SecureCachePrefixes get Cache-Control: no-store (§799); nil selects
	// the §799 set.
	SecureCachePrefixes []string

	// Gateway is the C4 CR client; nil degrades CR endpoints to 503
	// kube-unavailable (dev without a cluster).
	Gateway *Gateway

	// Policy is the §7.9 enforcement-presence watcher; nil disables the
	// policy gate (test/dev only — production wires the watcher).
	Policy *PolicyWatch

	// RegistryURL + GateURL configure the spoke clients; an
	// empty (or invalid) URL disables the corresponding surface — the
	// artifact proxy answers 503 registry-unavailable and the F4
	// pre-check records unavailable (advisory per §6.4).
	RegistryURL string
	GateURL     string

	// GateClientCert/GateClientKey/GateCA (PEM bytes) configure the
	// verified-peer mTLS channel to Gate (§5.6): the client cert
	// authenticates Core, the CA pins Gate's served chain. All empty
	// keeps the dev plaintext posture; a partial pair fails startup.
	GateClientCert []byte
	GateClientKey  []byte
	GateCA         []byte

	// RateLimit is the §7.4 limiter; nil disables limiting (tests).
	// cmd wires the documented §7.4 defaults on.
	RateLimit *ratelimit.Limiter

	// TrustedProxyHops is the number of trusted proxies in front of Core
	// (client-IP derivation for the auth-class buckets); 0 uses the socket
	// peer.
	TrustedProxyHops int

	// AdmissionPrincipal is the principal the §6.4 advisory eval simulates:
	// the service account that writes the CR (what Gate's validating
	// webhook will run under — see ServiceAccountPrincipal). Empty skips
	// the eval entirely: running it under a principal admission would never
	// see denies every HTTP-channel deploy once the endpoint is reachable.
	AdmissionPrincipal string

	CORSAllowOrigins []string
	WebhookSecretKey []byte

	WebhookEgressProxyURL       string
	WebhookDestinationAllowlist []string
	WebhookPollInterval         time.Duration
	PublishTimeout              time.Duration

	AuditAnchorSinkURL        string
	AuditAnchorSinkToken      string
	AuditVerifyTailInterval   time.Duration
	AuditVerifyFullInterval   time.Duration
	WorkspaceFinalizeInterval time.Duration

	LogSourceMode string
	LogSource     LogSource
	Streams       *ratelimit.Streams

	// DrainDelay is how long the preStop drain endpoint keeps readiness
	// failed before returning, so endpoint removal propagates ahead of
	// SIGTERM. Zero selects the 5 s default; values above 30 s are clamped.
	DrainDelay time.Duration
	// DrainToken authenticates POST /internal/drain. Empty disables the
	// endpoint (fail closed); the chart wires a stable Secret token.
	DrainToken string

	// FeatureFlags are optional operator overrides merged over the runtime
	// flags /v1/whoami reports.
	FeatureFlags map[string]any

	// FleetNamespace is where AgentFleet CRs live; empty selects
	// weftplane-system.
	FleetNamespace string

	// ConsoleURL, when set, makes deep-link mints return a ready-to-open
	// /link?slt=… URL under that origin. LinkIssuer is the iss claim Console
	// validates; empty selects the documented default.
	ConsoleURL string
	LinkIssuer string
}

func defaultCachePrefixes() []string {
	// /v1/clusters carries one-time bootstrap tokens and registry state —
	// never cache it.
	return []string{"/v1/auth/", "/v1/audit", "/v1/whoami", "/v1/clusters"}
}

// Server assembles the C1 surface.
type Server struct {
	st        *store.Store
	idem      idemStore
	signer    *auth.Signer
	keys      []auth.VerifyKey
	idp       *OIDCVerifier
	deny      *SidDenylist
	bindings  *rbac.SnapshotCache
	gateway   *Gateway
	policy    *PolicyWatch
	registry  *spoke.Registry
	gate      *spoke.Gate
	approvals *spoke.Approvals
	hub       *hub.Server
	cachePfx  []string
	limiter   *ratelimit.Limiter
	issuer    string
	proxyHops int

	admissionPrincipal string
	log                *slog.Logger

	corsOrigins         []string
	webhookCipher       *webhookCipher
	webhookDeliverFn    func(context.Context, *store.WebhookDeliveryJob)
	webhookProxyURL     string
	webhookAllowlist    []string
	webhookPollInterval time.Duration
	publishTimeout      time.Duration
	auditSinkURL        string
	auditSinkToken      string
	auditTailInterval   time.Duration
	auditFullInterval   time.Duration
	finalizeInterval    time.Duration
	logSourceMode       string
	logSource           LogSource
	logHub              *logHub
	streams             *ratelimit.Streams
	draining            atomic.Bool
	drainDelay          time.Duration
	drainToken          string
	featureFlags        map[string]any
	fleetNamespace      string
	consoleURL          string
	linkIssuer          string
}

// New builds the server over an initialized store.
func New(st *store.Store, signer *auth.Signer, cfg Config) (*Server, error) {
	keys := []auth.VerifyKey{{KID: signer.KID, Pub: signer.Pub()}}
	for kid, pem := range cfg.VerifyPEMs {
		k, err := auth.LoadSignerPEM(kid, pem)
		if err != nil {
			return nil, err
		}
		keys = append(keys, auth.VerifyKey{KID: k.KID, Pub: k.Pub()})
	}
	pfx := cfg.SecureCachePrefixes
	if len(pfx) == 0 {
		pfx = defaultCachePrefixes()
	}
	var idp *OIDCVerifier
	if cfg.IDPIssuer != "" {
		idp = NewOIDCVerifier(cfg.IDPIssuer, cfg.IDPAudience, nil)
	}
	registry, err := buildSpoke(func(s string) (*spoke.Registry, error) { return spoke.NewRegistry(s) },
		cfg.RegistryURL, "registry")
	if err != nil {
		return nil, err
	}
	// The Gate channel carries both the C5 eval API and the C6 approval
	// surface; the verified-peer transport (when configured) is shared.
	gateHC, err := spoke.MTLSClient(cfg.GateClientCert, cfg.GateClientKey, cfg.GateCA)
	if err != nil {
		return nil, err
	}
	gate, err := buildSpoke(func(s string) (*spoke.Gate, error) { return spoke.NewGateTransport(s, gateHC) },
		cfg.GateURL, "gate")
	if err != nil {
		return nil, err
	}
	var approvals *spoke.Approvals
	if cfg.GateURL != "" {
		approvals, err = spoke.NewApprovals(cfg.GateURL, gateHC)
		if err != nil {
			return nil, err
		}
	}
	// The internal-service releases counter rides the CR gateway; a nil
	// gateway (dev without a cluster) degrades only that quota dimension.
	var counter hub.ReleaseCounter
	if cfg.Gateway != nil {
		counter = cfg.Gateway
	}
	if len(cfg.WebhookSecretKey) == 0 {
		return nil, errors.New("webhook encryption key is empty: set CORE_WEBHOOK_SECRET_KEY")
	}
	cipher, err := newWebhookCipher(cfg.WebhookSecretKey)
	if err != nil {
		return nil, err
	}
	streams := cfg.Streams
	if streams == nil {
		streams = ratelimit.NewStreams()
	}
	publishTimeout := cfg.PublishTimeout
	if publishTimeout <= 0 {
		publishTimeout = 30 * time.Second
	}
	webhookPoll := cfg.WebhookPollInterval
	if webhookPoll <= 0 {
		webhookPoll = 2 * time.Second
	}
	tailInterval := cfg.AuditVerifyTailInterval
	if tailInterval <= 0 {
		tailInterval = time.Hour
	}
	fullInterval := cfg.AuditVerifyFullInterval
	if fullInterval <= 0 {
		fullInterval = 7 * 24 * time.Hour
	}
	finalizeInterval := cfg.WorkspaceFinalizeInterval
	if finalizeInterval <= 0 {
		finalizeInterval = time.Hour
	}
	logMode := cfg.LogSourceMode
	if logMode == "" {
		logMode = "direct"
	}
	drainDelay := normalizeDrainDelay(cfg.DrainDelay)
	fleetNamespace := cfg.FleetNamespace
	if fleetNamespace == "" {
		fleetNamespace = "weftplane-system"
	}
	linkIssuer := cfg.LinkIssuer
	if linkIssuer == "" {
		linkIssuer = defaultLinkIssuer
	}
	return &Server{
		st:        st,
		idem:      st,
		signer:    signer,
		keys:      keys,
		idp:       idp,
		deny:      NewSidDenylist(st, 10*time.Second),
		bindings:  rbac.NewSnapshotCache(st, 20*time.Second),
		gateway:   cfg.Gateway,
		policy:    cfg.Policy,
		registry:  registry,
		gate:      gate,
		approvals: approvals,
		hub:       hub.New(st, counter),
		cachePfx:  pfx,
		limiter:   cfg.RateLimit,
		issuer:    cfg.IDPIssuer,
		proxyHops: cfg.TrustedProxyHops,

		admissionPrincipal:  cfg.AdmissionPrincipal,
		log:                 slog.Default(),
		corsOrigins:         cfg.CORSAllowOrigins,
		webhookCipher:       cipher,
		webhookProxyURL:     cfg.WebhookEgressProxyURL,
		webhookAllowlist:    cfg.WebhookDestinationAllowlist,
		webhookPollInterval: webhookPoll,
		publishTimeout:      publishTimeout,
		auditSinkURL:        cfg.AuditAnchorSinkURL,
		auditSinkToken:      cfg.AuditAnchorSinkToken,
		auditTailInterval:   tailInterval,
		auditFullInterval:   fullInterval,
		finalizeInterval:    finalizeInterval,
		logSourceMode:       logMode,
		logSource:           cfg.LogSource,
		logHub:              newLogHub(),
		streams:             streams,
		drainDelay:          drainDelay,
		drainToken:          cfg.DrainToken,
		featureFlags:        cfg.FeatureFlags,
		fleetNamespace:      fleetNamespace,
		consoleURL:          cfg.ConsoleURL,
		linkIssuer:          linkIssuer,
	}, nil
}

const serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token" // #nosec G101 -- fixed path to the mounted token, not a credential

// ServiceAccountPrincipal parses the mounted service-account token's sub
// claim — the k8s username ("system:serviceaccount:<ns>:<name>") the
// API server attributes core's CR writes to, which is the only principal
// form Gate's identity mappings resolve. Empty outside a pod.
func ServiceAccountPrincipal() string {
	b, err := os.ReadFile(serviceAccountTokenPath)
	if err != nil {
		return ""
	}
	parts := strings.SplitN(string(b), ".", 3)
	if len(parts) < 2 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Sub
}

// buildSpoke constructs a spoke client from a URL; empty disables the
// surface (nil), a parse failure degrades to nil with a warning (dev
// without spokes — prod config errors surface at the proxy's 503).
func buildSpoke[T *spoke.Registry | *spoke.Gate](build func(string) (T, error), url, name string) (T, error) {
	if url == "" {
		return nil, nil
	}
	c, err := build(url)
	if err != nil {
		slog.Default().Warn("spoke client disabled", "spoke", name, "err", err)
		return nil, nil
	}
	return c, nil
}

// Handler returns the full HTTP surface: httpx conventions outermost,
// bearer authn over every /v1 route (public paths exempt, §5.2), then the
// route mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleOK)
	mux.HandleFunc("GET /readyz", handleReady(s))
	mux.HandleFunc("POST /internal/drain", s.handleDrain)
	mux.Handle("GET /metrics", promhttp.Handler())
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)

	v1 := &routeTable{mux: http.NewServeMux()}
	s.routes(v1)
	chain := s.rateLimitAuth(s.authenticate(s.rateLimitAPI(validateCommonQuery(v1.mux))))
	mux.Handle("/v1/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			allow := v1.allowed(r.URL.Path)
			if allow == "" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Allow", allow)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		h, pattern := v1.mux.Handler(r)
		if pattern == "" {
			h.ServeHTTP(w, r)
			return
		}
		chain.ServeHTTP(w, r)
	}))

	var h http.Handler = mux
	h = s.instrument(h)
	h = httpx.Recover(nil)(h)
	h = s.cors(h)
	h = httpx.Middleware(s.cachePfx...)(h)
	return h
}

// InternalHandler serves the weftplane.core.v1 internal service (§3.3)
// plus the §4.2 gate-event ingest: a dedicated listener on the mTLS
// channel (:9443), peer identity IS the caller — no bearer authn, no
// forwarded-context headers, never mounted on the public surface.
func (s *Server) InternalHandler() http.Handler {
	hubPath, hubHandler := hubv1connect.NewInternalServiceHandler(s.hub)
	mux := http.NewServeMux()
	mux.Handle(hubPath, hubHandler)
	mux.HandleFunc("POST /v1/events", s.handleGateEvent)
	var h http.Handler = mux
	return httpx.Recover(nil)(h)
}

// routeRegistrar is the mux surface routes() needs; *http.ServeMux is the
// production implementation, tests record patterns.
type routeRegistrar interface {
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

type routePattern struct {
	method string
	path   string
	segs   []string
}

// routeTable records registered method+path patterns so OPTIONS can report a
// spec-accurate Allow header even when wildcard patterns overlap literals.
type routeTable struct {
	mux    *http.ServeMux
	routes []routePattern
}

func (t *routeTable) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	t.mux.HandleFunc(pattern, handler)
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		method, path = "", pattern
	}
	t.routes = append(t.routes, routePattern{method: method, path: path, segs: splitRoutePath(path)})
}

func splitRoutePath(path string) []string {
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

func (t *routeTable) allowed(requestPath string) string {
	segs := splitRoutePath(requestPath)
	methods := map[string]bool{}
	for _, rt := range t.routes {
		if len(rt.segs) != len(segs) {
			continue
		}
		matched := true
		for i, seg := range rt.segs {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
				if segs[i] == "" {
					matched = false
					break
				}
				continue
			}
			if seg != segs[i] {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		switch {
		case rt.method == http.MethodDelete && rt.path == "/v1/auth/sessions/{sessionId}" && segs[len(segs)-1] == "refresh":
			continue
		case rt.path == "/v1/clusters/{clusterAction}" && !strings.HasSuffix(segs[len(segs)-1], ":rotate-token"):
			continue
		case (rt.path == "/v1/clusters/{name}" || rt.path == "/v1/clusters/{name}/identity_mappings/{principal}") &&
			strings.Contains(segs[2], ":"):
			continue
		case rt.path == "/v1/workspaces/{workspace}/fleets/{name}" &&
			strings.Contains(segs[len(segs)-1], ":"):
			continue
		case rt.path == "/v1/workspaces/{workspace}/fleets/{fleetAction}" &&
			!strings.HasSuffix(segs[len(segs)-1], ":abort"):
			continue
		}
		if rt.method == "" {
			methods[http.MethodGet] = true
			methods[http.MethodHead] = true
			methods[http.MethodPost] = true
			methods[http.MethodPut] = true
			methods[http.MethodPatch] = true
			methods[http.MethodDelete] = true
			continue
		}
		methods[rt.method] = true
		if rt.method == http.MethodGet {
			methods[http.MethodHead] = true
		}
	}
	if len(methods) == 0 {
		return ""
	}
	out := make([]string, 0, len(methods))
	for m := range methods {
		out = append(out, m)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// validateCommonQuery rejects query values that violate the shared OpenAPI
// parameter schemas (limit, since, tail) before handlers clamp or ignore them.
func validateCommonQuery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		for _, v := range q["limit"] {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 500 {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "validation-failed", Title: "Invalid limit",
					Detail: "limit must be an integer between 1 and 500",
					Status: http.StatusBadRequest,
				})
				return
			}
		}
		for _, v := range q["tail"] {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "validation-failed", Title: "Invalid tail",
					Detail: "tail must be a positive integer",
					Status: http.StatusBadRequest,
				})
				return
			}
		}
		for _, v := range q["since"] {
			if v == "" {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "validation-failed", Title: "Invalid since",
					Detail: "since must be an RFC3339 timestamp",
					Status: http.StatusBadRequest,
				})
				return
			}
			if _, err := time.Parse(time.RFC3339Nano, v); err != nil {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "validation-failed", Title: "Invalid since",
					Detail: "since must be an RFC3339 timestamp",
					Status: http.StatusBadRequest,
				})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// routes registers the /v1 surface. Body-credential auth endpoints are
// exempt from bearer authn (publicV1Posts) but live on the same mux;
// everything else passes through authenticate first.
func (s *Server) routes(mux routeRegistrar) {
	mux.HandleFunc("POST /v1/auth/sessions", s.idempotent(s.handleSessionCreate))
	mux.HandleFunc("POST /v1/auth/sessions/refresh", s.handleSessionRefresh)
	mux.HandleFunc("POST /v1/auth/bootstrap/session", s.handleBootstrapSession)
	mux.HandleFunc("GET /v1/auth/sessions", s.authenticated(s.handleSessionList))
	mux.HandleFunc("DELETE /v1/auth/sessions/{sessionId}", s.authenticated(s.idempotent(s.handleSessionRevoke)))
	mux.HandleFunc("GET /v1/whoami", s.authenticated(s.handleWhoami))
	s.workspaceRoutes(mux)
	s.releaseRoutes(mux)
	s.publishRoutes(mux)
	s.artifactRoutes(mux)
	s.approvalRoutes(mux)
	s.auditRoutes(mux)
	s.iamRoutes(mux)
	s.sandboxRoutes(mux)
	s.fleetRoutes(mux)
	s.eventRoutes(mux)
	s.webhookRoutes(mux)
	s.logRoutes(mux)
}

func handleOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}

const drainTokenHeader = "X-Weftplane-Drain-Token" // #nosec G101 -- HTTP header name, not a credential

// normalizeDrainDelay bounds drain waits to 1-30s, defaulting unset values to 5s.
func normalizeDrainDelay(d time.Duration) time.Duration {
	if d <= 0 {
		return 5 * time.Second
	}
	if d < time.Second {
		return time.Second
	}
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func (s *Server) handleDrain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.drainToken == "" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "unavailable", Title: "Draining disabled", Status: http.StatusServiceUnavailable,
		})
		return
	}
	got := r.Header.Get(drainTokenHeader)
	if len(got) != len(s.drainToken) ||
		subtle.ConstantTimeCompare([]byte(got), []byte(s.drainToken)) != 1 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "unauthenticated", Title: "Invalid drain token", Status: http.StatusUnauthorized,
		})
		return
	}
	// Single-flight: only the first caller blocks for the drain delay;
	// subsequent calls return immediately once draining is set.
	if !s.draining.CompareAndSwap(false, true) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("draining\n"))
		return
	}
	delay := normalizeDrainDelay(s.drainDelay)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.Context().Done():
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("draining\n"))
}

func handleReady(s *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.draining.Load() {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "unavailable", Title: "Draining",
				Status: http.StatusServiceUnavailable,
			})
			return
		}
		if err := s.st.Ping(r.Context()); err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "unavailable", Title: "Dependencies unavailable",
				Status: http.StatusServiceUnavailable,
			})
			return
		}
		// §7.9: the PolicyEnforced condition rides the readiness surface.
		checks := map[string]any{}
		if s.policy != nil {
			checks["policyEnforced"] = s.policy.Enforced()
			checks["policyLastProbe"] = s.policy.LastProbe()
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "checks": checks})
	}
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	doc, err := auth.JWKS(s.keys)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "internal", Title: "Internal error", Status: http.StatusInternalServerError,
		})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}
