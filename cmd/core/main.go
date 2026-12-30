// Command core is Weftplane Core's entry point (docs/design-core.md §3.1,
// §9). PORT is the public surface (ops endpoints + REST); :9443 is the
// internal ConnectRPC+hub listener (weftplane.core.v1, mTLS with the
// caller pinned to sa/gate).
//
// Environment: DATABASE_URL (required), CORE_SIGNING_KID + CORE_SIGNING_PEM
// (access-JWT ES256 key; generated ephemerally when absent — dev only),
// CORE_VERIFY_PEM_<KID> additional verification keys for §7.2 overlap,
// CORE_INTERNAL_PORT internal listener (default 9443), CORE_TLS_CERT +
// CORE_TLS_KEY + CORE_CLIENT_CA mTLS materials for the internal listener
// (all unset = plaintext dev posture; required in-cluster — fails fast),
// CORE_CLIENT_IDENTITY the sa/gate subject pin — expected peer CommonName;
// the chart-issued sa/gate cert uses CN sa/gate. CORE_FLEET_URL +
// CORE_FLEET_CLIENT_CERT/KEY/CA arm the Fleet relay (desired-state
// projection + status fan-in; unset = disabled — dev has
// no Fleet). CORE_WEBHOOK_SECRET_KEY (required; chart-generated stable
// Secret) keys webhook secret encryption at rest; empty fails startup.
// WEFT_BOOTSTRAP_TOKEN (chart secretKeyRef) stages
// the §7.5 first-run admin token in place of auto-mint; POD_NAMESPACE is
// the fieldRef'd target namespace for the auto-mint delivery Secret.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"syscall"
	"time"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/controlstream"
	"github.com/weftplane/weftplane-core/internal/core"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

const defaultPort = "8081"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if len(os.Args) > 1 && os.Args[1] == "drain" {
		if err := runDrainClient(); err != nil {
			log.Error("drain failed", "err", err)
			os.Exit(1)
		}
		return
	}
	if err := run(log); err != nil {
		log.Error("core failed", "err", err)
		os.Exit(1)
	}
}

// runDrainClient is the preStop exec hook: POST the shared drain token to
// the local ops listener and wait out the bounded drain delay.
func runDrainClient() error {
	token := os.Getenv("CORE_DRAIN_TOKEN")
	if token == "" {
		return errors.New("CORE_DRAIN_TOKEN is required for the drain hook")
	}
	port := envOr("PORT", defaultPort)
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+port+"/internal/drain", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Weftplane-Drain-Token", token)
	client := &http.Client{Timeout: 35 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("drain endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	applyRateLimitOverrides()

	// In-cluster runs (the chart is the only production
	// vehicle) fail fast without CORE_REGISTRY_URL — a nil registry would
	// silently defer every release to admission with no resolver in the
	// loop. Laptop/dev (no KUBERNETES_SERVICE_HOST) stays lenient.
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" && os.Getenv("CORE_REGISTRY_URL") == "" {
		return errors.New("CORE_REGISTRY_URL is required when running in-cluster: F4 has no resolver to defer to")
	}
	webhookKey := []byte(os.Getenv("CORE_WEBHOOK_SECRET_KEY"))
	if len(webhookKey) == 0 {
		return errors.New("CORE_WEBHOOK_SECRET_KEY is required: webhook secrets must be encrypted with a stable key (the chart provides weftplane-core-webhook)")
	}

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return errors.New("DATABASE_URL is required")
	}
	st, err := store.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}

	signer, verify, err := loadKeys()
	if err != nil {
		return err
	}

	// C4 gateway + §7.9 policy watch share one cluster client; without a
	// cluster the CR endpoints degrade to explicit 503s (dev without a
	// cluster) and the policy gate fails closed.
	cl := kubeClient(log)

	// §7.5.1 first-run bootstrap staging: WEFT_BOOTSTRAP_TOKEN
	// first, else auto-mint into the delivery Secret —
	// in-cluster only, and a failed secret write refuses to boot
	// (fail-closed): a fresh install that cannot
	// deliver its only credential must not come up silent.
	if err := stageBootstrap(ctx, st, cl, os.Getenv("KUBERNETES_SERVICE_HOST") != "", log); err != nil {
		return err
	}

	gw := core.NewGateway(cl)
	var policy *core.PolicyWatch
	if cl != nil {
		policy = core.NewPolicyWatch(cl, gateProbe(), os.Getenv("POLICY_ENFORCED") == "false")
		go policy.Run(ctx)
		log.Info("policy enforcement watch started", "enforced", policy.Enforced())
	}

	gateCert, gateKey, gateCA, err := loadGateTLS()
	if err != nil {
		return err
	}
	if err := validateGateChannel(gateCert, gateKey, gateCA); err != nil {
		return err
	}

	server, err := core.New(st, signer, core.Config{
		VerifyPEMs: verify, Gateway: gw, Policy: policy,
		RegistryURL:                 os.Getenv("CORE_REGISTRY_URL"),
		GateURL:                     os.Getenv("CORE_GATE_URL"),
		GateClientCert:              gateCert,
		GateClientKey:               gateKey,
		GateCA:                      gateCA,
		IDPIssuer:                   os.Getenv("CORE_IDP_ISSUER"),
		IDPAudience:                 os.Getenv("CORE_IDP_AUDIENCE"),
		AdmissionPrincipal:          core.ServiceAccountPrincipal(),
		RateLimit:                   ratelimit.New(),
		TrustedProxyHops:            envInt("WEFT_TRUSTED_PROXY_HOPS"),
		CORSAllowOrigins:            envList("CORE_CORS_ALLOW_ORIGINS"),
		WebhookSecretKey:            webhookKey,
		WebhookEgressProxyURL:       os.Getenv("CORE_WEBHOOK_EGRESS_PROXY_URL"),
		WebhookDestinationAllowlist: envList("CORE_WEBHOOK_DESTINATION_ALLOWLIST"),
		WebhookPollInterval:         envDuration("CORE_WEBHOOK_POLL_INTERVAL"),
		PublishTimeout:              envDuration("CORE_PUBLISH_TIMEOUT"),
		AuditAnchorSinkURL:          os.Getenv("CORE_AUDIT_ANCHOR_SINK_URL"),
		AuditAnchorSinkToken:        os.Getenv("CORE_AUDIT_ANCHOR_SINK_TOKEN"),
		AuditVerifyTailInterval:     envDuration("CORE_AUDIT_VERIFY_TAIL_INTERVAL"),
		AuditVerifyFullInterval:     envDuration("CORE_AUDIT_VERIFY_FULL_INTERVAL"),
		WorkspaceFinalizeInterval:   envDuration("CORE_WORKSPACE_FINALIZE_INTERVAL"),
		LogSourceMode:               os.Getenv("CORE_LOG_SOURCE_MODE"),
		DrainDelay:                  envDuration("CORE_DRAIN_DELAY"),
		DrainToken:                  os.Getenv("CORE_DRAIN_TOKEN"),
		FeatureFlags:                envFeatureFlags("CORE_FEATURE_FLAGS"),
		FleetNamespace:              os.Getenv("CORE_FLEET_NAMESPACE"),
		ConsoleURL:                  os.Getenv("CORE_CONSOLE_URL"),
		LinkIssuer:                  os.Getenv("CORE_LINK_ISSUER"),
	})
	if err != nil {
		return err
	}

	server.StartBackground(ctx)
	// Lease refresh + hourly GC + workspace finalize (§3.3, §5.5, §5.6
	// rule 6) ride one background goroutine that dies with the process
	// context. Workspace finalize runs on its own interval.
	go runMaintenance(ctx, st, log, server.FinalizeWorkspacesOnce,
		envDurationOr("CORE_WORKSPACE_FINALIZE_INTERVAL", time.Hour))

	// C7 hub (design-fleet.md §5): agent cert issuance from the platform
	// intermediate; dev without one gets an ephemeral CA (registers die
	// with the process — re-bootstrap on restart) and in-cluster absence
	// leaves Register refusing at the method while existing-agent Connect
	// streams keep working.
	agentCA, err := loadAgentCA(log)
	if err != nil {
		return err
	}
	// Fleet relay: the projector pulls rendered sets on
	// AgentFleet events; the hub's status frames fan in to Fleet's
	// StatusIngest. Nil fleet keeps both disabled (dev, §3.1).
	fleet, err := loadFleet(log)
	if err != nil {
		return err
	}
	var hub *controlstream.Hub
	if fleet != nil {
		hub = controlstream.NewHub(st, agentCA, log, os.Getenv("CORE_HUB_ENDPOINT"),
			controlstream.NewFleetStatusSink(st, fleet.StatusIngest, log))
		proj := controlstream.NewProjector(st, fleet.DesiredState, log)
		go func() {
			if err := proj.Run(ctx); err != nil {
				log.Error("fleet projector stopped", "err", err)
			}
		}()
		log.Info("fleet relay enabled")
	} else {
		hub = controlstream.NewHub(st, agentCA, log, os.Getenv("CORE_HUB_ENDPOINT"), nil)
	}
	hub.SetAuditForwardVerifier(core.NewGateDecisionFrameVerifier())

	addr := ":" + envOr("PORT", defaultPort)
	srv := &http.Server{
		Addr:              addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	internalAddr := ":" + envOr("CORE_INTERNAL_PORT", "9443")
	internalTLS, err := internalTLSConfig(log, agentCA)
	if err != nil {
		return err
	}
	// Identity classes share the internal listener: the hub
	// path authenticates agent/{cluster-id} client certs; everything else
	// keeps the sa/* CN pin. Register is cert-less by contract (§5.1
	// authn mode 1) — so the listener verifies client certs when given,
	// and each class's middleware is the enforcement point.
	var internalHandler http.Handler = server.InternalHandler()
	if identity := os.Getenv("CORE_CLIENT_IDENTITY"); identity != "" {
		internalHandler = core.RequireClientIdentity(identity, internalHandler)
	}
	internalMux := http.NewServeMux()
	internalMux.Handle("/weftplane.controlstream.v1.ControlStream/", hub.Handler())
	internalMux.Handle("/", internalHandler)
	internalSrv := &http.Server{
		Addr:    internalAddr,
		Handler: internalMux,
		// The internal channel is unary RPCs from one pinned caller; the
		// header read dominates. Timeouts match the public server.
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         internalTLS,
	}
	go func() {
		var err error
		if internalTLS != nil {
			err = internalSrv.ListenAndServeTLS("", "")
		} else {
			err = internalSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	log.Info("weftplane-core internal listener", "addr", internalAddr,
		"tls", internalTLS != nil, "identity", os.Getenv("CORE_CLIENT_IDENTITY"),
		"hub", agentCA != nil)

	log.Info("weftplane-core listening", "addr", addr, "kid", signer.KID)

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		if err := internalSrv.Shutdown(shutdownCtx); err != nil {
			return err
		}
	}
	return nil
}

// internalTLSConfig builds the internal listener's TLS config from
// CORE_TLS_CERT/CORE_TLS_KEY/CORE_CLIENT_CA. All unset = nil (plaintext
// dev posture) — except in-cluster, which fails fast like the
// CORE_REGISTRY_URL check. Cert+key must arrive together; a client CA
// upgrades the channel to required-and-verified client certificates.
// CORE_CLIENT_IDENTITY pins the caller to the sa/gate subject (checked
// post-handshake by RequireClientIdentity) and demands the full mTLS
// trio, since the pin's proof is a verified chain.
//
// With an agent CA mounted (the C7 hub) the channel verifies-when-given
// instead: §5.2 Register is cert-less by contract, and the agent-class
// pin is the hub middleware's job. The agent CA joins the client pool so
// agent/{cluster-id} chains verify — and CORE_CLIENT_IDENTITY becomes
// mandatory, since cert-less connections must stay refused on the
// internal service.
func internalTLSConfig(log *slog.Logger, agentCA *controlstream.AgentCA) (*tls.Config, error) {
	certFile, keyFile, caFile := os.Getenv("CORE_TLS_CERT"), os.Getenv("CORE_TLS_KEY"), os.Getenv("CORE_CLIENT_CA")
	identity := os.Getenv("CORE_CLIENT_IDENTITY")
	// The agent CA downgrades the listener to verify-when-given (Register
	// is cert-less by contract). Without CORE_CLIENT_IDENTITY the internal
	// weftplane.core.v1 API has no post-handshake pin — its only authn is
	// the verified peer (server.go) — so cert-less would be unauthenticated
	// access: fail fast in-cluster, warn loud in dev.
	if agentCA != nil && identity == "" {
		if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
			return nil, errors.New("CORE_AGENT_CA_CERT/KEY mounted without CORE_CLIENT_IDENTITY: the internal API would accept cert-less connections; set CORE_CLIENT_IDENTITY to the sa/gate subject")
		}
		log.Warn("agent CA mounted without CORE_CLIENT_IDENTITY: the internal weftplane.core.v1 API accepts cert-less connections (dev posture only)")
	}
	if certFile == "" && keyFile == "" && caFile == "" {
		if identity != "" {
			return nil, errors.New("CORE_CLIENT_IDENTITY requires the mTLS materials (CORE_TLS_CERT, CORE_TLS_KEY, CORE_CLIENT_CA)")
		}
		if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
			return nil, errors.New("internal listener would be plaintext in-cluster: set CORE_TLS_CERT/CORE_TLS_KEY/CORE_CLIENT_CA for the sa/gate pin")
		}
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("CORE_TLS_CERT and CORE_TLS_KEY must be set together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile) // #nosec G304, G703 -- caFile is operator-configured CORE_CLIENT_CA
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("client CA bundle %s carries no PEM certificates", caFile)
		}
		if agentCA != nil {
			pool.AddCert(agentCA.Certificate())
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
		} else {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		cfg.ClientCAs = pool
	} else if identity != "" {
		return nil, errors.New("CORE_CLIENT_IDENTITY requires CORE_CLIENT_CA: the pin checks the verified peer's CommonName")
	} else if agentCA != nil {
		// Agent CA without CORE_CLIENT_CA: verify-when-given against the
		// agent intermediate — §5.2 Register stays cert-less, every other
		// caller presents a chain this CA issued.
		pool := x509.NewCertPool()
		pool.AddCert(agentCA.Certificate())
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	} else {
		return nil, errors.New("internal listener TLS without a client trust anchor: caller certificates would not be verified; set CORE_CLIENT_CA (or mount CORE_AGENT_CA_CERT/KEY for verify-when-given)")
	}
	return cfg, nil
}

// loadAgentCA resolves the agent-cert issuer (C7 §5.2): the platform
// intermediate from CORE_AGENT_CA_CERT/CORE_AGENT_CA_KEY. Dev without one
// gets an ephemeral CA (registrations die with the process);
// in-cluster absence leaves the hub running with Register refusing at
// the method.
func loadAgentCA(log *slog.Logger) (*controlstream.AgentCA, error) {
	certPEM, keyPEM := os.Getenv("CORE_AGENT_CA_CERT"), os.Getenv("CORE_AGENT_CA_KEY")
	switch {
	case certPEM != "" && keyPEM != "":
		ca, err := controlstream.LoadAgentCA([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			return nil, err
		}
		log.Info("agent CA loaded; C7 hub registration enabled")
		return ca, nil
	case certPEM != "" || keyPEM != "":
		return nil, errors.New("CORE_AGENT_CA_CERT and CORE_AGENT_CA_KEY must be set together")
	case os.Getenv("KUBERNETES_SERVICE_HOST") != "":
		log.Warn("no agent CA in-cluster: C7 Register will refuse until CORE_AGENT_CA_CERT/CORE_AGENT_CA_KEY are set")
		return nil, nil
	default:
		ca, err := controlstream.NewEphemeralAgentCA()
		if err != nil {
			return nil, err
		}
		log.Warn("dev mode: ephemeral agent CA — agent registrations do not survive restart")
		return ca, nil
	}
}

// kubeClient builds the shared cluster client; nil (logged) disables the
// CR endpoints and the policy gate (dev without a cluster).
func kubeClient(log *slog.Logger) client.Client {
	cl, err := kube.NewClient()
	if err != nil {
		log.Warn("no cluster client; CR endpoints disabled", "err", err)
		return nil
	}
	return cl
}

// gateProbe honors CORE_GATE_URL (an explicit §7.9 endpoint probe — GET
// healthz); empty leaves the probe to the VWC service dial. Gate's served
// chain is pinned by CORE_GATE_CA (the same PEM the decide channel verifies
// with), not a system root: a default client cannot verify it, so §7.9
// would report enforcement absent while Gate is enforced and Core would
// refuse new AgentRelease writes.
func gateProbe() func() error {
	url := os.Getenv("CORE_GATE_URL")
	if url == "" {
		return nil
	}
	tr := &http.Transport{}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = t.Clone()
	}
	// CORE_GATE_CA takes the same two shapes as the decide channel — a PEM
	// body (envFrom) or a mounted-Secret file path — so resolve it through
	// loadTLSBytes after the same trim. A missing/unparsable value leaves
	// the system-root client: the probe then fails verification
	// (fail-closed), never an insecure skip.
	if ca := strings.TrimSpace(os.Getenv("CORE_GATE_CA")); ca != "" {
		if b, err := loadTLSBytes("CORE_GATE_CA", ca); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(b) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	c := &http.Client{Timeout: 3 * time.Second, Transport: tr}
	return func() error {
		resp, err := c.Get(strings.TrimRight(url, "/") + "/healthz") // #nosec G704 -- operator-configured gate URL
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New("gate healthz status " + resp.Status)
		}
		return nil
	}
}

// loadKeys resolves the §7.2 key set: the active signer from
// CORE_SIGNING_PEM (+ optional CORE_SIGNING_KID), plus
// CORE_VERIFY_PEM_<KID> verification-only keys. Without CORE_SIGNING_PEM an
// ephemeral key is generated (dev/test only — production keys live in a
// K8s Secret via ESO).
func loadKeys() (*auth.Signer, map[string][]byte, error) {
	verify := map[string][]byte{}
	for _, kv := range os.Environ() {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, "CORE_VERIFY_PEM_") {
			continue
		}
		kid := strings.ToLower(strings.TrimPrefix(name, "CORE_VERIFY_PEM_"))
		verify[kid] = []byte(val)
	}
	pem := os.Getenv("CORE_SIGNING_PEM")
	if pem == "" {
		s, err := auth.NewSigner()
		if err != nil {
			return nil, nil, err
		}
		return s, verify, nil
	}
	kid := os.Getenv("CORE_SIGNING_KID")
	if kid == "" {
		return nil, nil, errors.New("CORE_SIGNING_KID is required with CORE_SIGNING_PEM")
	}
	s, err := auth.LoadSignerPEM(kid, []byte(pem))
	if err != nil {
		return nil, nil, err
	}
	return s, verify, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// loadGateTLS reads the verified-peer mTLS material for the Gate channel
// (§5.6): CORE_GATE_CLIENT_CERT/KEY authenticate Core, CORE_GATE_CA pins
// Gate's served chain. All unset → nil bytes (dev plaintext posture); a
// partial pair is a startup error, never a silent downgrade.
func loadGateTLS() (cert, key, ca []byte, err error) {
	return loadTLSFiles("CORE_GATE_CLIENT_CERT", "CORE_GATE_CLIENT_KEY", "CORE_GATE_CA")
}

// loadFleetTLS reads the Core→Fleet channel material:
// CORE_FLEET_CLIENT_CERT/KEY authenticate Core (the sa/core identity Fleet
// pins), CORE_FLEET_CA pins Fleet's served chain. Same posture as the
// gate channel: partial pairs are startup errors.
func loadFleetTLS() (cert, key, ca []byte, err error) {
	return loadTLSFiles("CORE_FLEET_CLIENT_CERT", "CORE_FLEET_CLIENT_KEY", "CORE_FLEET_CA")
}

// loadTLSFiles loads channel TLS legs by env-var name — names ride the
// error path so a failure never echoes the value, which may be the
// private key itself (QUICKSTART §2 envFrom secrets).
func loadTLSFiles(certName, keyName, caName string) (cert, key, ca []byte, err error) {
	names := []string{certName, keyName, caName}
	values := []string{
		strings.TrimSpace(os.Getenv(certName)),
		strings.TrimSpace(os.Getenv(keyName)),
		strings.TrimSpace(os.Getenv(caName)),
	}
	if values[0] == "" && values[1] == "" && values[2] == "" {
		return nil, nil, nil, nil
	}
	if (values[0] == "") != (values[1] == "") {
		return nil, nil, nil, errors.New("client cert and key must be set together")
	}
	for i, v := range values {
		if v == "" {
			continue
		}
		b, err := loadTLSBytes(names[i], v)
		if err != nil {
			return nil, nil, nil, err
		}
		switch i {
		case 0:
			cert = b
		case 1:
			key = b
		case 2:
			ca = b
		}
	}
	return cert, key, ca, nil
}

// loadTLSBytes accepts both documented shapes for channel TLS env vars:
// a PEM body (the QUICKSTART §2 secret carries the material itself via
// envFrom) or a file path (mounted-Secret posture). A value is PEM
// content iff it opens with a PEM armor header; anything else stays a
// path so existing path-shaped deployments boot unchanged. The trim
// upstream of the check keeps an echo/YAML-block-scalar slip from
// demoting a PEM body to a path lookup. On a failed read the error
// carries the leg name and the OS reason only — os.ReadFile's own error
// embeds the "path", which here would be the secret value.
func loadTLSBytes(name, v string) ([]byte, error) {
	if strings.HasPrefix(v, "-----BEGIN") {
		return []byte(v), nil
	}
	b, err := os.ReadFile(v) // #nosec G304, G703 -- v is operator-configured TLS material (path or PEM body)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("channel TLS material %s: %w", name, pe.Err)
		}
		return nil, fmt.Errorf("channel TLS material %s: %w", name, err)
	}
	return b, nil
}

// loadFleet builds the Core→Fleet clients when CORE_FLEET_URL is set;
// nil (with nil error) keeps the relay disabled — dev has no Fleet
// (design-fleet §3.1). The channel posture mirrors the gate dial
// (validateGateChannel): TLS material is only ever spent on https, and
// in-cluster plaintext is a hard error.
func loadFleet(log *slog.Logger) (*controlstream.FleetClient, error) {
	raw := os.Getenv("CORE_FLEET_URL")
	if raw == "" {
		if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
			log.Warn("no CORE_FLEET_URL in-cluster: the fleet relay is disabled (no desired-state projection, no status fan-in)")
		}
		return nil, nil
	}
	cert, key, ca, err := loadFleetTLS()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("CORE_FLEET_URL: %w", err)
	}
	if len(cert) > 0 || len(key) > 0 || len(ca) > 0 {
		if u.Scheme != "https" {
			return nil, errors.New("CORE_FLEET_URL must be https when fleet TLS material is configured: the client cert would be spent on plaintext")
		}
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" && len(cert) == 0 && len(key) == 0 && len(ca) == 0 {
		return nil, errors.New("fleet TLS material is required in-cluster (CORE_FLEET_CLIENT_CERT/KEY + CORE_FLEET_CA): the relay would dial Fleet plaintext")
	}
	hc, err := spoke.MTLSClient(cert, key, ca)
	if err != nil {
		return nil, err
	}
	return controlstream.DialFleet(raw, hc), nil
}

// validateGateChannel enforces the C6 transport posture (sec-review #1):
// the decide channel carries minted identities, decisions, and snapshots —
// in-cluster it must never dial Gate plaintext (the same rule the internal
// listener applies to itself), and configured material is only ever spent
// on an https dial.
func validateGateChannel(cert, key, ca []byte) error {
	raw := os.Getenv("CORE_GATE_URL")
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("CORE_GATE_URL: %w", err)
	}
	if len(cert) > 0 || len(key) > 0 || len(ca) > 0 {
		if u.Scheme != "https" {
			return errors.New("CORE_GATE_URL must be https when gate TLS material is configured: the client cert would be spent on plaintext")
		}
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" && len(cert) == 0 && len(key) == 0 && len(ca) == 0 {
		return errors.New("gate TLS material is required in-cluster (CORE_GATE_CLIENT_CERT/KEY + CORE_GATE_CA): the decide channel would dial Gate plaintext")
	}
	return nil
}

// envInt reads a non-negative int env (0 on absent/invalid) — trusted-proxy
// hops only; the §7.4 class defaults are fixed in the limiter package.
func envInt(key string) int {
	n, err := strconv.Atoi(os.Getenv(key))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// envList splits a comma-separated env value, trimming blanks.
func envList(key string) []string {
	raw := os.Getenv(key)
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// applyRateLimitOverrides mutates the §7.4 class defaults from the optional
// CORE_RATE_LIMIT_* env knobs before serving starts. Both values must be
// positive; a partial pair leaves the built-in class unchanged.
func applyRateLimitOverrides() {
	override := func(class *ratelimit.Class, prefix string) {
		perMinute := envPositiveInt(prefix + "_PER_MINUTE")
		burst := envPositiveInt(prefix + "_BURST")
		if perMinute == 0 || burst == 0 {
			return
		}
		class.PerMinute, class.Burst = perMinute, burst
	}
	override(&ratelimit.Auth, "CORE_RATE_LIMIT_AUTH")
	override(&ratelimit.Default, "CORE_RATE_LIMIT_DEFAULT")
	override(&ratelimit.WorkspaceWrites, "CORE_RATE_LIMIT_WORKSPACE_WRITES")
	override(&ratelimit.Webhooks, "CORE_RATE_LIMIT_WEBHOOKS")
}

func envPositiveInt(key string) int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key)))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func envFeatureFlags(key string) map[string]any {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	out := map[string]any{}
	for _, part := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || k == "" {
			continue
		}
		if b, err := strconv.ParseBool(v); err == nil {
			out[k] = b
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// envDuration parses a Go duration env value; unset/invalid yields 0 (the
// server applies its documented default).
func envDuration(key string) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0
	}
	return d
}

func envDurationOr(key string, fallback time.Duration) time.Duration {
	if d := envDuration(key); d > 0 {
		return d
	}
	return fallback
}
