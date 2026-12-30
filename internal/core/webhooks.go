package core

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/metrics"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// webhookRoutes registers the §5.6 webhook subscription CRUD, rotation and
// test surfaces, plus their platform-scope counterparts.
func (s *Server) webhookRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/workspaces/{workspace}/webhook_subscriptions",
		s.authenticated(s.handleWebhookList))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/webhook_subscriptions",
		s.authenticated(s.idempotent(s.handleWebhookCreate)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/webhook_subscriptions/{id}",
		s.authenticated(s.handleWebhookGet))
	mux.HandleFunc("PATCH /v1/workspaces/{workspace}/webhook_subscriptions/{id}",
		s.authenticated(s.idempotent(s.handleWebhookPatch)))
	mux.HandleFunc("DELETE /v1/workspaces/{workspace}/webhook_subscriptions/{id}",
		s.authenticated(s.idempotent(s.handleWebhookDelete)))
	// Go ServeMux wildcards occupy a whole segment; `{id}:rotate` / `{id}:test`
	// arrive as one segment and the handler splits the action suffix.
	mux.HandleFunc("POST /v1/workspaces/{workspace}/webhook_subscriptions/{id}",
		s.authenticated(s.idempotent(s.handleWebhookAction)))

	mux.HandleFunc("GET /v1/platform/webhook_subscriptions",
		s.authenticated(s.handlePlatformWebhookList))
	mux.HandleFunc("POST /v1/platform/webhook_subscriptions",
		s.authenticated(s.idempotent(s.handlePlatformWebhookCreate)))
	mux.HandleFunc("GET /v1/platform/webhook_subscriptions/{id}",
		s.authenticated(s.handlePlatformWebhookGet))
	mux.HandleFunc("PATCH /v1/platform/webhook_subscriptions/{id}",
		s.authenticated(s.idempotent(s.handlePlatformWebhookPatch)))
	mux.HandleFunc("DELETE /v1/platform/webhook_subscriptions/{id}",
		s.authenticated(s.idempotent(s.handlePlatformWebhookDelete)))
	mux.HandleFunc("POST /v1/platform/webhook_subscriptions/{id}",
		s.authenticated(s.idempotent(s.handlePlatformWebhookAction)))
}

type webhookJSON struct {
	ID                 string   `json:"id"`
	WorkspaceID        string   `json:"workspaceId,omitempty"`
	EndpointURL        string   `json:"endpointUrl"`
	Description        string   `json:"description,omitempty"`
	EventTypes         []string `json:"eventTypes"`
	EventTypesPrefix   []string `json:"eventTypesPrefix"`
	SchemaVersions     []int    `json:"schemaVersions"`
	Status             string   `json:"status"`
	DisabledReason     string   `json:"disabledReason,omitempty"`
	SecondaryExpiresAt *string  `json:"secondaryExpiresAt,omitempty"`
	CreatedAt          string   `json:"createdAt"`
	UpdatedAt          string   `json:"updatedAt"`
	Secret             string   `json:"secret,omitempty"`
}

func renderWebhook(w store.WebhookSubscription) webhookJSON {
	et := w.EventTypes
	if et == nil {
		et = []string{}
	}
	ep := w.EventTypesPrefix
	if ep == nil {
		ep = []string{}
	}
	sv := w.SchemaVersions
	if len(sv) == 0 {
		sv = []int{1}
	}
	out := webhookJSON{
		ID: w.ID, WorkspaceID: w.WorkspaceID, EndpointURL: w.EndpointURL,
		Description: w.Description, EventTypes: et, EventTypesPrefix: ep,
		SchemaVersions: sv, Status: w.Status, DisabledReason: w.DisabledReason,
		CreatedAt: w.CreatedAt.UTC().Format(timeRFC3339),
		UpdatedAt: w.UpdatedAt.UTC().Format(timeRFC3339),
	}
	if w.SecondaryExpiresAt != nil {
		s := w.SecondaryExpiresAt.UTC().Format(timeRFC3339)
		out.SecondaryExpiresAt = &s
	}
	return out
}

type webhookCreateRequest struct {
	EndpointURL      string    `json:"endpointUrl"`
	Description      string    `json:"description"`
	EventTypes       *[]string `json:"eventTypes"`
	EventTypesPrefix []string  `json:"eventTypesPrefix"`
	SchemaVersions   []int     `json:"schemaVersions"`
}

type webhookPatchRequest struct {
	EndpointURL      *string   `json:"endpointUrl"`
	Description      *string   `json:"description"`
	EventTypes       *[]string `json:"eventTypes"`
	EventTypesPrefix *[]string `json:"eventTypesPrefix"`
	SchemaVersions   *[]int    `json:"schemaVersions"`
	Status           *string   `json:"status"`
}

func validateWebhookFilters(types, prefixes []string, schemaVersions []int, schemaProvided bool) ([]string, []string, []int, error) {
	if types == nil {
		types = []string{}
	}
	if prefixes == nil {
		prefixes = []string{}
	}
	if len(types) > 100 || len(prefixes) > 100 {
		return nil, nil, nil, errors.New("too many event filter entries")
	}
	for _, t := range types {
		if t == "" || len(t) > 256 || strings.HasPrefix(t, ".") || strings.ContainsAny(t, " \t\r\n") {
			return nil, nil, nil, errors.New("invalid eventTypes entry")
		}
	}
	for _, p := range prefixes {
		if p == "" || len(p) > 256 || strings.HasPrefix(p, ".") || strings.ContainsAny(p, " \t\r\n") {
			return nil, nil, nil, errors.New("invalid eventTypesPrefix entry")
		}
	}
	if len(schemaVersions) == 0 {
		if schemaProvided {
			return nil, nil, nil, errors.New("schemaVersions must not be empty")
		}
		schemaVersions = []int{1}
	}
	for _, v := range schemaVersions {
		if v != 1 {
			return nil, nil, nil, fmt.Errorf("unsupported schemaVersions value %d (v0.x supports version 1)", v)
		}
	}
	return types, prefixes, schemaVersions, nil
}

// webhookCipher encrypts subscription HMAC secrets at rest with AES-256-GCM.
type webhookCipher struct {
	aead cipher.AEAD
}

func newWebhookCipher(key []byte) (*webhookCipher, error) {
	if len(key) == 0 {
		return nil, errors.New("webhook encryption key is empty: CORE_WEBHOOK_SECRET_KEY is required")
	}
	sum := sha256.Sum256(key)
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &webhookCipher{aead: aead}, nil
}

func (c *webhookCipher) encrypt(plain []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, plain, nil), nil
}

func (c *webhookCipher) decrypt(ct []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	if len(ct) < ns {
		return nil, errors.New("webhook secret ciphertext too short")
	}
	return c.aead.Open(nil, ct[:ns], ct[ns:], nil)
}

func (s *Server) sealer() *webhookCipher {
	return s.webhookCipher
}

func newWebhookSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// --- SSRF validation -------------------------------------------------------

var webhookDisallowedIPv6Prefixes = func() []*net.IPNet {
	out := make([]*net.IPNet, 0, 4)
	for _, cidr := range []string{"64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func disallowedWebhookIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 || v4[0] == 10 || v4[0] == 127 || v4[0] == 169 && v4[1] == 254 ||
			v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 ||
			v4[0] == 192 && v4[1] == 168 ||
			v4[0] >= 224 {
			return true
		}
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	// IPv6: reject loopback, ULA, link-local, unspecified, multicast, and
	// IPv4-mapped private addresses (handled above via To4).
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, n := range webhookDisallowedIPv6Prefixes {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func destinationAllowed(host, port string, ips []net.IP, allowlist []string) bool {
	if len(allowlist) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, raw := range allowlist {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			for _, ip := range ips {
				if network.Contains(ip) {
					return true
				}
			}
			continue
		}
		entryHost, entryPort := entry, ""
		if strings.Contains(entry, "://") {
			if u, err := url.Parse(entry); err == nil {
				entryHost, entryPort = u.Hostname(), u.Port()
			}
		} else if h, p, err := net.SplitHostPort(entry); err == nil {
			entryHost, entryPort = h, p
		}
		entryHost = strings.ToLower(strings.TrimSuffix(entryHost, "."))
		if entryPort != "" && entryPort != port {
			continue
		}
		if entryHost == host {
			return true
		}
		if strings.HasPrefix(entryHost, "*.") {
			suffix := entryHost[1:]
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
		if strings.HasPrefix(entryHost, ".") && strings.HasSuffix(host, entryHost) && len(host) > len(entryHost) {
			return true
		}
	}
	return false
}

type validatedEndpoint struct {
	host string
	port string
	ips  []net.IP
}

// validateWebhookEndpoint enforces §5.6: https only, no userinfo, and every
// resolved address outside the private/link-local/loopback/ULA/metadata
// denylist. The returned IP set is pinned by the delivery dialer.
func validateWebhookEndpoint(ctx context.Context, raw string, allowlist []string) (validatedEndpoint, error) {
	if raw == "" || len(raw) > 2048 {
		return validatedEndpoint{}, errors.New("endpointUrl is empty or too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return validatedEndpoint{}, errors.New("endpointUrl must be an https URL")
	}
	if u.User != nil {
		return validatedEndpoint{}, errors.New("endpointUrl must not contain userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return validatedEndpoint{}, errors.New("endpointUrl host is required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return validatedEndpoint{}, errors.New("endpointUrl port is invalid")
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") ||
		lowerHost == "metadata.google.internal" {
		return validatedEndpoint{}, errors.New("endpointUrl host is disallowed")
	}
	var ips []net.IP
	if literal := net.ParseIP(host); literal != nil {
		if disallowedWebhookIP(literal) {
			return validatedEndpoint{}, errors.New("endpointUrl resolves to a disallowed address")
		}
		ips = []net.IP{literal}
	} else {
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(lctx, host)
		if err != nil || len(addrs) == 0 {
			return validatedEndpoint{}, errors.New("endpointUrl host did not resolve")
		}
		for _, a := range addrs {
			if disallowedWebhookIP(a.IP) {
				return validatedEndpoint{}, errors.New("endpointUrl resolves to a disallowed address")
			}
			ips = append(ips, a.IP)
		}
	}
	if !destinationAllowed(host, port, ips, allowlist) {
		return validatedEndpoint{}, errors.New("endpointUrl is not in the configured destination allowlist")
	}
	return validatedEndpoint{host: host, port: port, ips: ips}, nil
}

func webhookHTTPClient(proxyURL string, ep validatedEndpoint) (*http.Client, error) {
	tr := &http.Transport{
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		TLSClientConfig:       &tls.Config{ServerName: ep.host, MinVersion: tls.VersionTLS12},
	}
	if proxyURL != "" {
		pu, err := url.Parse(proxyURL)
		if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
			return nil, errors.New("webhook egress proxy URL must be an absolute http(s) URL")
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// webhookPinnedRequest rewrites the request authority to the validated IP.
// That keeps SSRF pinning effective in both direct and proxy (CONNECT) mode,
// while Host and TLS verification still name the original endpoint host.
func webhookPinnedRequest(ctx context.Context, method, rawURL string, ep validatedEndpoint, body io.Reader) (*http.Request, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	origHost := u.Host
	if len(ep.ips) > 0 {
		u.Host = net.JoinHostPort(ep.ips[0].String(), ep.port)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Host = origHost
	return req, nil
}

// --- Subscription handlers -------------------------------------------------

func (s *Server) webhookScope(w http.ResponseWriter, r *http.Request, platform bool) (store.Workspace, bool) {
	if platform {
		if !s.authorize(w, r, rbac.ActionIAMWrite, platformTarget(r)) {
			return store.Workspace{}, false
		}
		return store.Workspace{}, true
	}
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return store.Workspace{}, false
	}
	if !s.authorize(w, r, rbac.ActionIAMWrite, rbac.Target{WorkspaceID: ws.ID}) {
		return store.Workspace{}, false
	}
	return ws, true
}

func (s *Server) loadWebhook(w http.ResponseWriter, r *http.Request, ws store.Workspace, platform bool) (store.WebhookSubscription, bool) {
	id := r.PathValue("id")
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Webhook subscription not found", Status: http.StatusNotFound,
		})
		return store.WebhookSubscription{}, false
	}
	sub, err := s.st.GetWebhookSubscriptionInWorkspace(r.Context(), ws.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Webhook subscription not found", Status: http.StatusNotFound,
		})
		return store.WebhookSubscription{}, false
	}
	if err != nil {
		internal(w, r)
		return store.WebhookSubscription{}, false
	}
	return sub, true
}

func (s *Server) handleWebhookList(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookListScope(w, r, false)
}
func (s *Server) handlePlatformWebhookList(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookListScope(w, r, true)
}

func (s *Server) handleWebhookListScope(w http.ResponseWriter, r *http.Request, platform bool) {
	ws, ok := s.webhookScope(w, r, platform)
	if !ok {
		return
	}
	var (
		subs  []store.WebhookSubscription
		next  string
		total int
		err   error
	)
	if platform {
		subs, next, total, err = s.st.ListPlatformWebhookSubscriptions(r.Context(), r.URL.Query().Get("cursor"), queryInt(r, "limit"))
	} else {
		subs, next, total, err = s.st.ListWorkspaceWebhookSubscriptions(r.Context(), ws.ID, r.URL.Query().Get("cursor"), queryInt(r, "limit"))
	}
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			invalidCursorProblem(w, r)
			return
		}
		internal(w, r)
		return
	}
	items := make([]webhookJSON, 0, len(subs))
	for _, sub := range subs {
		items = append(items, renderWebhook(sub))
	}
	writeList(w, r, items, next, total)
}

func (s *Server) handleWebhookGet(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookGetScope(w, r, false)
}
func (s *Server) handlePlatformWebhookGet(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookGetScope(w, r, true)
}

func (s *Server) handleWebhookGetScope(w http.ResponseWriter, r *http.Request, platform bool) {
	ws, ok := s.webhookScope(w, r, platform)
	if !ok {
		return
	}
	sub, ok := s.loadWebhook(w, r, ws, platform)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, renderWebhook(sub))
}

func (s *Server) handleWebhookCreate(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookCreateScope(w, r, false)
}
func (s *Server) handlePlatformWebhookCreate(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookCreateScope(w, r, true)
}

func (s *Server) handleWebhookCreateScope(w http.ResponseWriter, r *http.Request, platform bool) {
	ws, ok := s.webhookScope(w, r, platform)
	if !ok {
		return
	}
	var req webhookCreateRequest
	if err := decodeJSON(r, &req); err != nil || req.EventTypes == nil || len(req.Description) > 1024 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid webhook subscription",
			Status: http.StatusBadRequest,
		})
		return
	}
	types, prefixes, versions, err := validateWebhookFilters(*req.EventTypes, req.EventTypesPrefix, req.SchemaVersions, req.SchemaVersions != nil)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid webhook subscription",
			Detail: err.Error(), Status: http.StatusBadRequest,
		})
		return
	}
	vctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	ep, err := validateWebhookEndpoint(vctx, req.EndpointURL, s.webhookAllowlist)
	cancel()
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid webhook endpoint",
			Detail: err.Error(), Status: http.StatusUnprocessableEntity,
		})
		return
	}
	_ = ep
	if !platform {
		current, err := s.st.CountWebhookSubscriptions(r.Context(), ws.ID)
		if err != nil {
			internal(w, r)
			return
		}
		if !s.checkQuota(w, r, &ws, int64(current), "maxWebhookSubscriptions", "max_webhook_subscriptions") {
			return
		}
	}
	if s.sealer() == nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "webhooks-unavailable", Title: "Webhook encryption unavailable",
			Detail: "CORE_WEBHOOK_SECRET_KEY is not configured", Status: http.StatusServiceUnavailable,
		})
		return
	}
	secret, err := newWebhookSecret()
	if err != nil {
		internal(w, r)
		return
	}
	ciphertext, err := s.sealer().encrypt([]byte(secret))
	if err != nil {
		internal(w, r)
		return
	}
	wsID := ""
	if !platform {
		wsID = ws.ID
	}
	id := store.UUIDv7()
	p, _ := principalOf(r)
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: wsID,
		Action: "webhook.create", ResourceType: "webhook_subscription", ResourceID: id,
		RequestID: httpx.RequestID(r),
		Payload: mustJSON(map[string]any{
			"endpointUrl": req.EndpointURL, "eventTypes": types,
			"eventTypesPrefix": prefixes, "schemaVersions": versions,
		}),
	}
	if err := s.st.Append(r.Context(), audit); err != nil {
		internal(w, r)
		return
	}
	sub, err := s.st.CreateWebhookSubscription(r.Context(), store.WebhookSubscription{
		ID: id, WorkspaceID: wsID, EndpointURL: req.EndpointURL, Description: req.Description,
		EventTypes: types, EventTypesPrefix: prefixes, SchemaVersions: versions,
		Status: "pending_handshake", SecretCiphertext: ciphertext,
		PrimarySecretCiphertext: ciphertext,
	})
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	out := renderWebhook(sub)
	out.Secret = secret
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleWebhookPatch(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookPatchScope(w, r, false)
}
func (s *Server) handlePlatformWebhookPatch(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookPatchScope(w, r, true)
}

func (s *Server) handleWebhookPatchScope(w http.ResponseWriter, r *http.Request, platform bool) {
	ws, ok := s.webhookScope(w, r, platform)
	if !ok {
		return
	}
	sub, ok := s.loadWebhook(w, r, ws, platform)
	if !ok {
		return
	}
	var req webhookPatchRequest
	if err := decodeJSON(r, &req); err != nil ||
		(req.EndpointURL == nil && req.Description == nil && req.EventTypes == nil &&
			req.EventTypesPrefix == nil && req.SchemaVersions == nil && req.Status == nil) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid webhook patch", Status: http.StatusBadRequest,
		})
		return
	}
	var newTypes, newPrefixes []string
	var newVersions []int
	if req.EventTypes != nil || req.EventTypesPrefix != nil || req.SchemaVersions != nil {
		t := sub.EventTypes
		p := sub.EventTypesPrefix
		v := sub.SchemaVersions
		if req.EventTypes != nil {
			t = *req.EventTypes
		}
		if req.EventTypesPrefix != nil {
			p = *req.EventTypesPrefix
		}
		if req.SchemaVersions != nil {
			v = *req.SchemaVersions
		}
		var err error
		newTypes, newPrefixes, newVersions, err = validateWebhookFilters(t, p, v, req.SchemaVersions != nil)
		if err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid webhook subscription",
				Detail: err.Error(), Status: http.StatusBadRequest,
			})
			return
		}
	}
	if req.Description != nil && len(*req.Description) > 1024 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid webhook patch", Status: http.StatusBadRequest,
		})
		return
	}
	urlChanged := false
	if req.EndpointURL != nil {
		vctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		_, err := validateWebhookEndpoint(vctx, *req.EndpointURL, s.webhookAllowlist)
		cancel()
		if err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid webhook endpoint",
				Detail: err.Error(), Status: http.StatusUnprocessableEntity,
			})
			return
		}
		urlChanged = *req.EndpointURL != sub.EndpointURL
	}
	finalStatus := sub.Status
	reason := sub.DisabledReason
	statusProvided := false
	if urlChanged {
		finalStatus = "pending_handshake"
		reason = ""
		statusProvided = true
	}
	if req.Status != nil {
		switch *req.Status {
		case "paused":
			finalStatus = "paused"
			reason = "paused by administrator"
			statusProvided = true
		case "active":
			if urlChanged || sub.Status == "pending_handshake" {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "validation-failed", Title: "Endpoint ownership handshake required",
					Detail: "a subscription can only become active after a successful endpoint handshake",
					Status: http.StatusConflict,
				})
				return
			}
			if sub.Status == "active" && sub.HandshakeCompletedAt != nil && sub.HandshakeEndpointURL == sub.EndpointURL {
				finalStatus = "active"
				statusProvided = true
				break
			}
			// paused/auto_paused resume (and legacy active rows without
			// proof) re-enter the pending state; the worker completes
			// activation only after a fresh signed ownership proof.
			finalStatus = "pending_handshake"
			reason = ""
			statusProvided = true
		default:
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid webhook status",
				Status: http.StatusBadRequest,
			})
			return
		}
	}
	var statusPtr, reasonPtr *string
	if statusProvided {
		statusPtr = &finalStatus
		reasonPtr = &reason
	}
	var etArg, epArg []string
	if req.EventTypes != nil || req.EventTypesPrefix != nil || req.SchemaVersions != nil {
		etArg, epArg = newTypes, newPrefixes
		if req.EventTypes == nil {
			etArg = nil
		}
		if req.EventTypesPrefix == nil {
			epArg = nil
		}
	}
	var svArg []int
	if req.SchemaVersions != nil {
		svArg = newVersions
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: sub.WorkspaceID,
		Action: "webhook.update", ResourceType: "webhook_subscription", ResourceID: sub.ID,
		RequestID: httpx.RequestID(r),
		Payload: mustJSON(map[string]any{
			"endpointUrl": req.EndpointURL, "status": statusPtr, "urlChanged": urlChanged,
		}),
	}
	if err := s.st.Append(r.Context(), audit); err != nil {
		internal(w, r)
		return
	}
	updated, err := s.st.UpdateWebhookSubscription(r.Context(), sub.ID, req.EndpointURL, req.Description,
		etArg, epArg, svArg, statusPtr, reasonPtr)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusOK, renderWebhook(updated))
}

func (s *Server) handleWebhookDelete(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookDeleteScope(w, r, false)
}
func (s *Server) handlePlatformWebhookDelete(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookDeleteScope(w, r, true)
}

func (s *Server) handleWebhookDeleteScope(w http.ResponseWriter, r *http.Request, platform bool) {
	ws, ok := s.webhookScope(w, r, platform)
	if !ok {
		return
	}
	sub, ok := s.loadWebhook(w, r, ws, platform)
	if !ok {
		return
	}
	p, _ := principalOf(r)
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: sub.WorkspaceID,
		Action: "webhook.delete", ResourceType: "webhook_subscription", ResourceID: sub.ID,
		RequestID: httpx.RequestID(r), Payload: []byte("{}"),
	}
	if err := s.st.Append(r.Context(), audit); err != nil {
		internal(w, r)
		return
	}
	if err := s.st.DeleteWebhookSubscription(r.Context(), sub.ID); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Webhook subscription not found", Status: http.StatusNotFound,
			})
			return
		}
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleWebhookAction(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookActionScope(w, r, false)
}
func (s *Server) handlePlatformWebhookAction(w http.ResponseWriter, r *http.Request) {
	s.handleWebhookActionScope(w, r, true)
}

func (s *Server) handleWebhookActionScope(w http.ResponseWriter, r *http.Request, platform bool) {
	action := r.PathValue("id")
	id, op, found := strings.Cut(action, ":")
	if !found || id == "" || (op != "rotate" && op != "test") {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Webhook subscription action not found",
			Status: http.StatusNotFound,
		})
		return
	}
	if !isUUID(id) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Webhook subscription not found",
			Status: http.StatusNotFound,
		})
		return
	}
	ws, ok := s.webhookScope(w, r, platform)
	if !ok {
		return
	}
	sub, err := s.st.GetWebhookSubscriptionInWorkspace(r.Context(), ws.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "not-found", Title: "Webhook subscription not found", Status: http.StatusNotFound,
		})
		return
	}
	if err != nil {
		internal(w, r)
		return
	}
	p, _ := principalOf(r)
	switch op {
	case "rotate":
		if s.sealer() == nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "webhooks-unavailable", Title: "Webhook encryption unavailable",
				Detail: "CORE_WEBHOOK_SECRET_KEY is not configured", Status: http.StatusServiceUnavailable,
			})
			return
		}
		secret, err := newWebhookSecret()
		if err != nil {
			internal(w, r)
			return
		}
		ciphertext, err := s.sealer().encrypt([]byte(secret))
		if err != nil {
			internal(w, r)
			return
		}
		audit := &store.AuditEntry{
			ActorType: p.Type, ActorID: p.ID, WorkspaceID: sub.WorkspaceID,
			Action: "webhook.rotate", ResourceType: "webhook_subscription", ResourceID: sub.ID,
			RequestID: httpx.RequestID(r), Payload: []byte("{}"),
		}
		if err := s.st.Append(r.Context(), audit); err != nil {
			internal(w, r)
			return
		}
		updated, err := s.st.RotateWebhookSecrets(r.Context(), sub.ID, ciphertext)
		if err != nil {
			s.completeAudit(r.Context(), audit, "failure", err)
			internal(w, r)
			return
		}
		s.completeAudit(r.Context(), audit, "success", nil)
		out := renderWebhook(updated)
		out.Secret = secret
		writeJSON(w, http.StatusOK, out)
	case "test":
		if s.sealer() == nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "webhooks-unavailable", Title: "Webhook encryption unavailable",
				Detail: "CORE_WEBHOOK_SECRET_KEY is not configured", Status: http.StatusServiceUnavailable,
			})
			return
		}
		if s.limiter != nil {
			ok, h, retry := s.limiter.Allow(ratelimit.Webhooks, sub.ID)
			w.Header().Set("RateLimit-Limit", strconv.Itoa(h.Limit))
			w.Header().Set("RateLimit-Remaining", strconv.Itoa(h.Remaining))
			w.Header().Set("RateLimit-Reset", strconv.Itoa(h.ResetSecs))
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(retry))
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "rate-limited", Title: "Rate limit exceeded",
					Status: http.StatusTooManyRequests,
				})
				return
			}
		}
		if sub.Status != "active" {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Subscription is not active",
				Detail: "complete the endpoint handshake before sending a test delivery",
				Status: http.StatusConflict,
			})
			return
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		eventID := store.UUIDv7()
		ev := store.Event{
			ID: eventID, Source: "weftplane://core", Type: "io.weftplane.webhook.test",
			WefEventVersion: 1, Time: now, WorkspaceID: sub.WorkspaceID,
			DataSchema: "https://weftplane.io/schemas/events/io.weftplane.webhook.test/1.json",
			Data:       mustJSON(map[string]any{"subscriptionId": sub.ID, "message": "test delivery"}),
		}
		payload, err := ev.Envelope()
		if err != nil {
			internal(w, r)
			return
		}
		audit := &store.AuditEntry{
			ActorType: p.Type, ActorID: p.ID, WorkspaceID: sub.WorkspaceID,
			Action: "webhook.test", ResourceType: "webhook_subscription", ResourceID: sub.ID,
			RequestID: httpx.RequestID(r), Payload: mustJSON(map[string]any{"eventId": eventID}),
		}
		if err := s.st.Append(r.Context(), audit); err != nil {
			internal(w, r)
			return
		}
		if err := s.st.EnqueueDelivery(r.Context(), sub.ID, eventID, ev.Source, ev.Type, sub.WorkspaceID, payload); err != nil {
			s.completeAudit(r.Context(), audit, "failure", err)
			internal(w, r)
			return
		}
		s.completeAudit(r.Context(), audit, "success", nil)
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "queued", "eventId": eventID})
	}
}

// --- Worker ----------------------------------------------------------------

var errWebhookEndpointUnsafe = errors.New("endpoint resolves to a disallowed address")

// RunWebhookWorker runs the handshake/delivery/retention loop until ctx ends.
func (s *Server) RunWebhookWorker(ctx context.Context) {
	interval := s.webhookPollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	s.ProcessWebhooksOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.ProcessWebhooksOnce(ctx)
		}
	}
}

// ProcessWebhooksOnce performs one handshake/delivery/retention sweep.
func (s *Server) ProcessWebhooksOnce(ctx context.Context) {
	if s.st == nil {
		return
	}
	if err := s.st.PurgeExpiredWebhookSecrets(ctx); err != nil && s.log != nil {
		s.log.Warn("webhook secret purge failed", "err", err)
	}
	if err := s.st.PurgeLogTickets(ctx); err != nil && s.log != nil {
		s.log.Warn("log ticket purge failed", "err", err)
	}
	if n, err := s.st.DeadLetterExhausted(ctx); err == nil && n > 0 {
		if s.log != nil {
			s.log.Warn("webhook deliveries dead-lettered after 24h", "count", n)
		}
	}
	if pending, err := s.st.PendingHandshakeSubscriptions(ctx, 20); err == nil && len(pending) > 0 {
		hctx, hcancel := context.WithTimeout(ctx, 20*time.Second)
		defer hcancel()
		s.sendWebhookHandshakes(hctx, pending, webhookHandshakeConcurrency)
	}
	deliver := s.deliverWebhook
	if s.webhookDeliverFn != nil {
		deliver = s.webhookDeliverFn
	}
	runWebhookDeliveryWorkers(ctx, webhookDeliveryConcurrency, webhookDeliveryBatchSize,
		s.st.ClaimDueDelivery, deliver, s.log)
	if n, err := s.st.PendingDeliveryCount(ctx); err == nil {
		metrics.WebhookDeliveryBacklog.Set(float64(n))
	}
}

const (
	webhookDeliveryConcurrency = 5
	webhookDeliveryBatchSize   = 25
)

// runWebhookDeliveryWorkers claims and delivers due deliveries through a
// bounded worker pool so one stalled endpoint cannot serialize the sweep.
// Each worker claims atomically; shared budget caps total claims per sweep.
func runWebhookDeliveryWorkers(ctx context.Context, concurrency, maxJobs int,
	claim func(context.Context) (*store.WebhookDeliveryJob, error),
	deliver func(context.Context, *store.WebhookDeliveryJob), log *slog.Logger) {
	if concurrency <= 0 {
		concurrency = 1
	}
	if maxJobs <= 0 {
		return
	}
	var claimed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				if claimed.Add(1) > int64(maxJobs) {
					return
				}
				job, err := claim(ctx)
				if err != nil {
					if ctx.Err() == nil && log != nil {
						log.Warn("webhook claim failed", "err", err)
					}
					return
				}
				if job == nil {
					return
				}
				func() {
					defer func() {
						if rec := recover(); rec != nil && log != nil {
							log.Error("webhook delivery panic", "delivery", job.ID, "panic", rec)
						}
					}()
					deliver(ctx, job)
				}()
			}
		}()
	}
	wg.Wait()
}

const webhookHandshakeConcurrency = 5

// sendWebhookHandshakes bounds concurrent endpoint handshakes; one stalled
// endpoint no longer serializes the whole pending queue behind it.
func (s *Server) sendWebhookHandshakes(ctx context.Context, pending []store.WebhookSubscription, concurrency int) {
	runBoundedWebhookHandshakes(ctx, pending, concurrency, s.sendWebhookHandshake)
}

func runBoundedWebhookHandshakes(ctx context.Context, pending []store.WebhookSubscription, concurrency int, fn func(context.Context, store.WebhookSubscription)) {
	if concurrency <= 0 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := range pending {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(sub store.WebhookSubscription) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(ctx, sub)
		}(pending[i])
	}
	wg.Wait()
}

func webhookHMAC(secret []byte, msg string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) sendWebhookHandshake(ctx context.Context, sub store.WebhookSubscription) {
	sealer := s.sealer()
	if sealer == nil {
		if s.log != nil {
			s.log.Warn("webhook handshake skipped: encryption unavailable", "subscription", sub.ID)
		}
		return
	}
	secret, err := sealer.decrypt(sub.PrimarySecretCiphertext)
	if err != nil {
		if s.log != nil {
			s.log.Warn("webhook handshake decrypt failed", "subscription", sub.ID, "err", err)
		}
		return
	}
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ep, err := validateWebhookEndpoint(hctx, sub.EndpointURL, s.webhookAllowlist)
	if err != nil {
		if s.log != nil {
			s.log.Warn("webhook handshake endpoint rejected", "subscription", sub.ID, "err", err)
		}
		return
	}
	nonceRaw := make([]byte, 16)
	if _, err := rand.Read(nonceRaw); err != nil {
		return
	}
	nonce := hex.EncodeToString(nonceRaw)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	body, _ := json.Marshal(map[string]any{
		"type": "io.weftplane.webhook.handshake", "subscriptionId": sub.ID,
		"nonce": nonce, "timestamp": ts, "endpointUrl": sub.EndpointURL,
	})
	req, err := webhookPinnedRequest(hctx, http.MethodPost, sub.EndpointURL, ep, bytes.NewReader(body))
	if err != nil {
		if s.log != nil {
			s.log.Warn("webhook handshake request build failed", "subscription", sub.ID, "err", err)
		}
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "weftplane-core-webhooks/1")
	req.Header.Set("X-Weft-Handshake-Nonce", nonce)
	req.Header.Set("X-Weft-Handshake-Timestamp", ts)
	req.Header.Set("X-Weft-Signature", "t="+ts+", v1="+webhookHMAC(secret, ts+"."+string(body)))
	client, err := webhookHTTPClient(s.webhookProxyURL, ep)
	if err != nil {
		if s.log != nil {
			s.log.Warn("webhook handshake transport rejected", "subscription", sub.ID, "err", err)
		}
		return
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if s.log != nil {
			s.log.Warn("webhook handshake request failed", "subscription", sub.ID, "err", err)
		}
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if s.log != nil {
			s.log.Warn("webhook handshake rejected", "subscription", sub.ID, "status", resp.StatusCode)
		}
		return
	}
	got := strings.TrimSpace(resp.Header.Get("X-Weft-Handshake-Signature"))
	if got == "" {
		if sig := resp.Header.Get("X-Weft-Signature"); sig != "" {
			got = parseSignatureV1(sig)
		}
	}
	if got == "" {
		var bodyDoc struct {
			Signature string `json:"signature"`
			HMAC      string `json:"hmac"`
		}
		if json.Unmarshal(respBody, &bodyDoc) == nil {
			if bodyDoc.Signature != "" {
				got = bodyDoc.Signature
			} else {
				got = bodyDoc.HMAC
			}
		}
	}
	got = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(got), "v1="))
	wantA := webhookHMAC(secret, nonce+"."+ts)
	wantB := webhookHMAC(secret, ts+"."+nonce)
	if subtle.ConstantTimeCompare([]byte(got), []byte(wantA)) != 1 &&
		subtle.ConstantTimeCompare([]byte(got), []byte(wantB)) != 1 {
		if s.log != nil {
			s.log.Warn("webhook handshake signature mismatch", "subscription", sub.ID)
		}
		return
	}
	active, err := s.st.CompleteWebhookHandshake(ctx, sub.ID, sub.EndpointURL)
	if err != nil && s.log != nil {
		s.log.Warn("webhook activation failed", "subscription", sub.ID, "err", err)
	} else if !active && s.log != nil {
		s.log.Info("webhook handshake discarded (state or endpoint changed)", "subscription", sub.ID)
	}
}

func parseSignatureV1(header string) string {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "v1=") {
			return strings.TrimPrefix(part, "v1=")
		}
	}
	return ""
}

func (s *Server) deliverWebhook(ctx context.Context, job *store.WebhookDeliveryJob) {
	sealer := s.sealer()
	if sealer == nil {
		if s.log != nil {
			s.log.Warn("webhook delivery dead-lettered: encryption unavailable", "delivery", job.ID)
		}
		_ = s.st.MarkDeliveryDead(ctx, job.ID, 0, "webhook encryption unavailable")
		return
	}
	primary, err := sealer.decrypt(job.PrimarySecret)
	if err != nil {
		_ = s.st.MarkDeliveryDead(ctx, job.ID, 0, "webhook secret decrypt failed")
		return
	}
	var secondary []byte
	if len(job.SecondarySecret) > 0 && (job.SecondaryExpiresAt == nil || time.Now().Before(*job.SecondaryExpiresAt)) {
		if s, derr := sealer.decrypt(job.SecondarySecret); derr == nil {
			secondary = s
		}
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ep, err := validateWebhookEndpoint(dctx, job.EndpointURL, s.webhookAllowlist)
	if err != nil {
		_ = s.st.MarkDeliveryDead(ctx, job.ID, 0, err.Error())
		_ = s.st.SetWebhookStatus(ctx, job.SubscriptionID, "auto_paused", "endpoint validation failed: "+err.Error())
		s.auditSystem(ctx, job.WorkspaceID, "webhook.endpoint_rejected", job.SubscriptionID, mustJSON(map[string]any{
			"deliveryId": job.ID, "reason": err.Error(),
		}))
		return
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sigParts := []string{"t=" + ts, "v1=" + webhookHMAC(primary, ts+"."+string(job.Payload))}
	if len(secondary) > 0 {
		sigParts = append(sigParts, "v1="+webhookHMAC(secondary, ts+"."+string(job.Payload)))
	}
	req, err := webhookPinnedRequest(dctx, http.MethodPost, job.EndpointURL, ep, bytes.NewReader(job.Payload))
	if err != nil {
		_ = s.st.MarkDeliveryDead(ctx, job.ID, 0, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("User-Agent", "weftplane-core-webhooks/1")
	req.Header.Set("X-Weft-Signature", strings.Join(sigParts, ", "))
	req.Header.Set("X-Weft-Delivery", job.ID)
	req.Header.Set("X-Weft-Event-Id", job.EventID)
	client, err := webhookHTTPClient(s.webhookProxyURL, ep)
	if err != nil {
		_ = s.st.MarkDeliveryDead(ctx, job.ID, 0, "webhook client configuration: "+err.Error())
		s.auditSystem(ctx, job.WorkspaceID, "webhook.transport_rejected", job.SubscriptionID, mustJSON(map[string]any{
			"deliveryId": job.ID, "reason": err.Error(),
		}))
		return
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		s.scheduleWebhookRetry(ctx, job, 0, err.Error())
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	code := resp.StatusCode
	switch {
	case code >= 200 && code <= 299:
		if err := s.st.MarkDeliveryDelivered(ctx, job.ID, code); err != nil && s.log != nil {
			s.log.Warn("webhook mark delivered failed", "delivery", job.ID, "err", err)
		}
	case code == http.StatusGone:
		_ = s.st.MarkDeliveryDead(ctx, job.ID, code, "endpoint returned 410 Gone")
		_ = s.st.SetWebhookStatus(ctx, job.SubscriptionID, "auto_paused", "endpoint returned 410 Gone")
		s.auditSystem(ctx, job.WorkspaceID, "webhook.auto_paused", job.SubscriptionID, mustJSON(map[string]any{
			"deliveryId": job.ID, "status": code,
		}))
	case code == http.StatusTooManyRequests:
		delay := parseRetryAfter(resp.Header.Get("Retry-After"))
		if delay <= 0 {
			delay = webhookBackoff(job.AttemptCount)
		}
		if time.Since(job.EventCreatedAt) >= 24*time.Hour {
			s.deadLetter(ctx, job, code, "retry window exhausted (24h)")
			return
		}
		_ = s.st.MarkDeliveryRetry(ctx, job.ID, code, "429 Too Many Requests", time.Now().Add(delay))
	default:
		if time.Since(job.EventCreatedAt) >= 24*time.Hour {
			s.deadLetter(ctx, job, code, fmt.Sprintf("HTTP %d after 24h retry window", code))
			return
		}
		s.scheduleWebhookRetry(ctx, job, code, fmt.Sprintf("HTTP %d", code))
	}
}

func (s *Server) scheduleWebhookRetry(ctx context.Context, job *store.WebhookDeliveryJob, status int, msg string) {
	if time.Since(job.EventCreatedAt) >= 24*time.Hour {
		s.deadLetter(ctx, job, status, msg+"; retry window exhausted (24h)")
		return
	}
	next := time.Now().Add(webhookBackoff(job.AttemptCount))
	if err := s.st.MarkDeliveryRetry(ctx, job.ID, status, msg, next); err != nil && s.log != nil {
		s.log.Warn("webhook retry schedule failed", "delivery", job.ID, "err", err)
	}
}

func (s *Server) deadLetter(ctx context.Context, job *store.WebhookDeliveryJob, status int, msg string) {
	_ = s.st.MarkDeliveryDead(ctx, job.ID, status, msg)
	s.auditSystem(ctx, job.WorkspaceID, "webhook.dead_letter", job.SubscriptionID, mustJSON(map[string]any{
		"deliveryId": job.ID, "eventId": job.EventID, "status": status, "error": msg,
	}))
}

func (s *Server) auditSystem(ctx context.Context, wsID, action, resourceID string, payload []byte) {
	entry := &store.AuditEntry{
		ActorType: "system", ActorDisplay: "core-webhook-worker", WorkspaceID: wsID,
		Action: action, ResourceType: "webhook_subscription", ResourceID: resourceID,
		Payload: payload,
	}
	if err := s.st.Append(ctx, entry); err != nil {
		if s.log != nil {
			s.log.Warn("webhook audit append failed", "action", action, "err", err)
		}
		return
	}
	_ = s.st.Complete(ctx, entry.ID, "success", []byte("{}"))
}

func webhookBackoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	base := time.Second * time.Duration(math.Pow(2.5, float64(attempt)))
	if base > 5*time.Minute || base <= 0 {
		base = 5 * time.Minute
	}
	factor := 0.8 + 0.4*webhookRand()
	d := time.Duration(float64(base) * factor)
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	if d < time.Second {
		d = time.Second
	}
	return d
}

func webhookRand() float64 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	return float64(uint16(b[0])<<8|uint16(b[1])) / 65535.0
}

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = time.Until(t)
		if d <= 0 {
			return 0
		}
	} else {
		return 0
	}
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	return d
}
