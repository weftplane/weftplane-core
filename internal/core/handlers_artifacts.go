package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

// §5.2 artifact surface: search + resolve proxied to Registry C2 over the
// Core edge (design-registry §161 — CLI reaches C2 read paths via Core,
// which forwards the resolved context). Responses pass
// through with the Registry's status; failures degrade to 503
// registry-unavailable.

func (s *Server) artifactRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/artifacts", s.authenticated(s.handleArtifactSearch))
	mux.HandleFunc("GET /v1/resolve", s.authenticated(s.handleArtifactResolve))
	mux.HandleFunc("GET /v1/artifacts/{artifactId}", s.authenticated(s.handleArtifactDetail))
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/versions", s.authenticated(s.handleArtifactVersions))
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/versions/{version}", s.authenticated(s.handleArtifactVersion))
	mux.HandleFunc("GET /v1/artifacts/{artifactId}/versions/{version}/verification", s.authenticated(s.handleArtifactVersionVerification))
	mux.HandleFunc("POST /v1/pull-credentials", s.authenticated(s.handlePullCredentials))
}

// resolveProxyWorkspace picks the workspace the forwarded context names:
// explicit ?workspace= (the Registry scopes visibility per forwarded
// workspace), else the single workspace when exactly one exists.
func (s *Server) resolveProxyWorkspace(w http.ResponseWriter, r *http.Request) (store.Workspace, bool) {
	if name := r.URL.Query().Get("workspace"); name != "" {
		ws, err := s.st.GetWorkspaceByName(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Workspace not found", Status: http.StatusNotFound,
			})
			return store.Workspace{}, false
		}
		if err != nil {
			internal(w, r)
			return store.Workspace{}, false
		}
		return ws, true
	}
	wss, err := s.st.ListWorkspaces(r.Context(), 2)
	if err != nil {
		internal(w, r)
		return store.Workspace{}, false
	}
	if len(wss) != 1 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:   "workspace-required",
			Title:  "Ambiguous workspace context; specify ?workspace=",
			Status: http.StatusUnprocessableEntity,
		})
		return store.Workspace{}, false
	}
	return wss[0], true
}

func (s *Server) handleArtifactSearch(w http.ResponseWriter, r *http.Request) {
	s.proxyArtifactRead(w, r, "/v1/search")
}

func (s *Server) handleArtifactResolve(w http.ResponseWriter, r *http.Request) {
	s.proxyArtifactRead(w, r, "/v1/resolve")
}

// The spoke client sets u.Path raw, so path parameters are validated
// before splicing into the registry request path (traversal guard):
// artifactId is the spec's UUID shape, version a single conservative
// segment (no separators, no dot-leading).

var (
	uuidSegmentRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	versionSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*$`)
)

func invalidPathParameter(w http.ResponseWriter, r *http.Request, name string) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "validation-failed", Title: "Invalid " + name, Status: http.StatusBadRequest,
	})
}

func (s *Server) handleArtifactDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("artifactId")
	if !uuidSegmentRe.MatchString(id) {
		invalidPathParameter(w, r, "artifactId")
		return
	}
	s.proxyArtifactRead(w, r, "/v1/artifacts/"+id)
}

func (s *Server) handleArtifactVersions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("artifactId")
	if !uuidSegmentRe.MatchString(id) {
		invalidPathParameter(w, r, "artifactId")
		return
	}
	s.proxyArtifactRead(w, r, "/v1/artifacts/"+id+"/versions")
}

func (s *Server) handleArtifactVersion(w http.ResponseWriter, r *http.Request) {
	id, version := r.PathValue("artifactId"), r.PathValue("version")
	if !uuidSegmentRe.MatchString(id) {
		invalidPathParameter(w, r, "artifactId")
		return
	}
	if !versionSegmentRe.MatchString(version) {
		invalidPathParameter(w, r, "version")
		return
	}
	s.proxyArtifactRead(w, r, "/v1/artifacts/"+id+"/versions/"+version)
}

func (s *Server) handleArtifactVersionVerification(w http.ResponseWriter, r *http.Request) {
	id, version := r.PathValue("artifactId"), r.PathValue("version")
	if !uuidSegmentRe.MatchString(id) {
		invalidPathParameter(w, r, "artifactId")
		return
	}
	if !versionSegmentRe.MatchString(version) {
		invalidPathParameter(w, r, "version")
		return
	}
	s.proxyArtifactRead(w, r, "/v1/artifacts/"+id+"/versions/"+version+"/verification")
}

// registryUnavailable answers the shared 503 when the Registry client is
// nil (endpoints degrade to explicit 503s), reporting whether
// the caller already handled the response.
func (s *Server) registryUnavailable(w http.ResponseWriter, r *http.Request) bool {
	if s.registry != nil {
		return false
	}
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "registry-unavailable", Title: "Registry client unavailable",
		Status: http.StatusServiceUnavailable,
	})
	return true
}

// writeSpokeResponse relays the Registry's status and body. The degraded
// banner rides every status — the SPA reads it on 2xx — while the
// header passthrough (Retry-After, RateLimit-*) applies to spoke
// problems; the spoke's content type survives (defaulting to
// application/json).
func writeSpokeResponse(w http.ResponseWriter, status int, hdr http.Header, body []byte) {
	if v := hdr.Get(spoke.HeaderDegraded); v != "" {
		w.Header().Set(spoke.HeaderDegraded, v)
	}
	if status < 200 || status > 299 {
		for _, k := range []string{"Retry-After", "RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"} {
			if v := hdr.Get(k); v != "" {
				w.Header().Set(k, v)
			}
		}
	}
	ct := hdr.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(status)
	_, _ = w.Write(body) // #nosec G705 -- proxied upstream response body, not attacker-controlled markup
}

// proxyArtifactRead authorizes artifact.read in the resolved workspace and
// forwards the query string to the Registry unmodified.
func (s *Server) proxyArtifactRead(w http.ResponseWriter, r *http.Request, path string) {
	if s.registryUnavailable(w, r) {
		return
	}
	ws, ok := s.resolveProxyWorkspace(w, r)
	if !ok {
		return
	}
	target := rbac.Target{WorkspaceID: ws.ID, Kind: "artifact"}
	if !s.authorize(w, r, rbac.ActionArtifactRead, target) {
		return
	}
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	status, hdr, body, err := s.registry.Get(r.Context(), cx, path, stripWorkspace(r.URL.Query()))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry did not answer",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	writeSpokeResponse(w, status, hdr, body)
}

// handlePullCredentials proxies C2 #12 (§5.2): the selector body
// forwards to the Registry unmodified — the Registry owns strict-schema
// validation, and its response carries a host-ful repo (backend external
// host + path) that must reach the consumer exactly as served, so
// Core never decodes or re-shapes either side. The forwarded role
// context names the resolved workspace; the caller needs
// artifact.read, the Registry's own role gate on the endpoint.
func (s *Server) handlePullCredentials(w http.ResponseWriter, r *http.Request) {
	if s.registryUnavailable(w, r) {
		return
	}
	ws, ok := s.resolveProxyWorkspace(w, r)
	if !ok {
		return
	}
	target := rbac.Target{WorkspaceID: ws.ID, Kind: "artifact"}
	if !s.authorize(w, r, rbac.ActionArtifactRead, target) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyJSON+1))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Unreadable request body",
			Status: http.StatusBadRequest,
		})
		return
	}
	if len(body) > maxBodyJSON {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "payload-too-large", Title: "Request body exceeds the cap",
			Status: http.StatusRequestEntityTooLarge,
		})
		return
	}
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	status, hdr, respBody, err := s.registry.Post(r.Context(), cx, "/v1/pull-credentials",
		r.Header.Get("Content-Type"), body)
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry did not answer",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	writeSpokeResponse(w, status, hdr, respBody)
}

// spokeContext assembles the forwarded-context for an outbound call.
func (s *Server) spokeContext(r *http.Request, workspaceID, role string) spoke.Context {
	p, _ := principalOf(r)
	return spoke.Context{
		ActorType:   p.Type,
		ActorID:     p.ID,
		WorkspaceID: workspaceID,
		Role:        role,
		RequestID:   httpx.RequestID(r),
	}
}

// forwardedRole derives the forwarded role from the same cached bindings
// authorize evaluated (fail closed to viewer on collection errors).
func (s *Server) forwardedRole(r *http.Request, target rbac.Target) string {
	p, _ := principalOf(r)
	bindings, err := s.bindings.Bindings(r.Context(), p.Type, p.ID, nil,
		func(ctx context.Context) ([]rbac.Binding, error) {
			return s.collectBindings(ctx, p)
		})
	if err != nil {
		return rbac.RoleViewer
	}
	return rbac.EffectiveRole(rbac.Subject{Type: p.Type, ID: p.ID}, target, bindings)
}

// stripWorkspace removes the C1-side workspace selector before forwarding;
// the Registry never accepts a workspace parameter that contradicts the
// forwarded context (S-reg-2.8).
func stripWorkspace(q url.Values) url.Values {
	out := url.Values{}
	for k, vs := range q {
		if k == "workspace" {
			continue
		}
		out[k] = vs
	}
	return out
}
