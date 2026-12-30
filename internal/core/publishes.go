package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

// publishRoutes registers the §6.3 publish orchestration endpoint and the
// Core-proxied Registry publish-session routes used by the Console and CLI
// two-phase push flow.
func (s *Server) publishRoutes(mux routeRegistrar) {
	mux.HandleFunc("POST /v1/workspaces/{workspace}/publishes",
		s.authenticated(s.idempotentWithLimit(maxInlinePublishBody, s.handlePublish)))
	mux.HandleFunc("POST /v1/workspaces/{workspace}/publish/sessions",
		s.authenticated(s.handlePublishSessionCreate))
	mux.HandleFunc("GET /v1/publish/sessions/{id}", s.authenticated(s.handlePublishSessionGet))
	mux.HandleFunc("PUT /v1/publish/sessions/{id}/manifest", s.authenticated(s.handlePublishSessionManifest))
	mux.HandleFunc("DELETE /v1/publish/sessions/{id}", s.authenticated(s.handlePublishSessionCancel))
}

const maxInlinePublishBody = 32 << 20
const maxPublishSessionBody = 2 << 20

type inlinePublishArtifact struct {
	Name       string               `json:"name"`
	Version    string               `json:"version"`
	Descriptor json.RawMessage      `json:"descriptor"`
	Layers     []inlinePublishLayer `json:"layers"`
}

type inlinePublishLayer struct {
	MediaType     string `json:"mediaType"`
	ContentBase64 string `json:"contentBase64"`
}

type publishRequest struct {
	Type            string                 `json:"type"`
	StagingRef      string                 `json:"stagingRef,omitempty"`
	Artifact        *inlinePublishArtifact `json:"artifact,omitempty"`
	Channels        []string               `json:"channels,omitempty"`
	ExpectedVersion string                 `json:"expectedVersion,omitempty"`
	Labels          map[string]string      `json:"labels,omitempty"`
}

type publishResponse struct {
	SessionID     string          `json:"sessionId"`
	ArtifactID    string          `json:"artifactId"`
	VersionID     string          `json:"versionId"`
	Version       string          `json:"version"`
	Digest        string          `json:"digest"`
	ReleaseDigest string          `json:"releaseDigest"`
	PolicyState   string          `json:"policyState"`
	PolicyPending bool            `json:"policyPending"`
	DecisionID    string          `json:"decisionId,omitempty"`
	Verification  json.RawMessage `json:"verification,omitempty"`
	Validation    json.RawMessage `json:"validation,omitempty"`
}

// parseStagingRef resolves the Core PublishRequest stagingRef to a Registry
// publish session id and an optional pushed manifest digest. Accepted forms:
// "<session-id>", "<session-id>#<manifestDigest>", or a Registry session URL
// with an optional manifestDigest query parameter.
func parseStagingRef(ref string) (sessionID, manifestDigest string, ok bool) {
	raw := strings.TrimSpace(ref)
	if raw == "" || len(raw) > 1024 {
		return "", "", false
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) > 0 {
			sessionID = parts[len(parts)-1]
		}
		manifestDigest = u.Query().Get("manifestDigest")
	} else if i := strings.IndexAny(raw, "#@"); i >= 0 {
		sessionID, manifestDigest = raw[:i], raw[i+1:]
	} else {
		sessionID = raw
	}
	if i := strings.LastIndex(sessionID, "/"); i >= 0 {
		sessionID = sessionID[i+1:]
	}
	if i := strings.IndexAny(sessionID, "#@"); i >= 0 {
		if manifestDigest == "" {
			manifestDigest = sessionID[i+1:]
		}
		sessionID = sessionID[:i]
	}
	if !isUUID(sessionID) {
		return "", "", false
	}
	if manifestDigest != "" && !mcpDigestRE.MatchString(manifestDigest) {
		return "", "", false
	}
	return sessionID, manifestDigest, true
}

func publishFailClosed(ws store.Workspace) bool {
	var doc map[string]any
	if len(ws.Settings) == 0 || json.Unmarshal(ws.Settings, &doc) != nil {
		return false
	}
	if nested, ok := doc["publish"].(map[string]any); ok {
		if v, ok := nested["fail-closed"].(bool); ok && v {
			return true
		}
		if v, ok := nested["failClosed"].(bool); ok && v {
			return true
		}
	}
	if v, ok := doc["publish.fail-closed"].(bool); ok && v {
		return true
	}
	return false
}

func (s *Server) publishRequestTimeout() time.Duration {
	if s.publishTimeout > 0 {
		return s.publishTimeout
	}
	return 30 * time.Second
}

var errPublishTooLarge = errors.New("payload too large")

func decodePublishRequest(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxInlinePublishBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxInlinePublishBody {
		return errPublishTooLarge
	}
	return json.Unmarshal(body, v)
}

func writeJSONString(buf *bytes.Buffer, s string) {
	b, _ := json.Marshal(s)
	buf.Write(b)
}

// buildInlineStageBody serializes the Registry /publish/stage request without
// re-encoding the descriptor, preserving the exact bytes its config digest
// is computed over.
func buildInlineStageBody(req publishRequest) []byte {
	a := req.Artifact
	var b bytes.Buffer
	b.WriteString(`{"type":`)
	writeJSONString(&b, req.Type)
	b.WriteString(`,"name":`)
	writeJSONString(&b, a.Name)
	b.WriteString(`,"version":`)
	writeJSONString(&b, a.Version)
	b.WriteString(`,"descriptor":`)
	b.Write(a.Descriptor)
	b.WriteString(`,"layers":`)
	if a.Layers == nil {
		b.WriteString(`[]`)
	} else {
		layers, _ := json.Marshal(a.Layers)
		b.Write(layers)
	}
	if len(req.Channels) > 0 {
		b.WriteString(`,"channels":`)
		channels, _ := json.Marshal(req.Channels)
		b.Write(channels)
	}
	b.WriteByte('}')
	return b.Bytes()
}

func validInlineArtifact(req publishRequest) (string, bool) {
	a := req.Artifact
	if a == nil || strings.TrimSpace(a.Name) == "" || len(a.Name) > 255 {
		return "artifact.name must be non-empty and at most 255 bytes", false
	}
	if strings.TrimSpace(a.Version) == "" || len(a.Version) > maxArtifactVersion {
		return "artifact.version must be non-empty and within bounds", false
	}
	descriptor := bytes.TrimSpace(a.Descriptor)
	if len(descriptor) == 0 || descriptor[0] != '{' || !json.Valid(descriptor) {
		return "artifact.descriptor must be a non-empty JSON object", false
	}
	if len(a.Layers) > 8 {
		return "artifact.layers exceeds the maximum count of 8", false
	}
	for _, layer := range a.Layers {
		if strings.TrimSpace(layer.MediaType) == "" || strings.TrimSpace(layer.ContentBase64) == "" {
			return "artifact.layers entries require non-empty mediaType and contentBase64", false
		}
	}
	if len(req.Channels) > 32 {
		return "channels exceeds the maximum count", false
	}
	for _, ch := range req.Channels {
		if strings.TrimSpace(ch) == "" || len(ch) > 128 {
			return "channels must be non-empty and within bounds", false
		}
	}
	return "", true
}

func writeRegistryError(w http.ResponseWriter, r *http.Request, err error) {
	var se *spoke.StatusError
	switch {
	case errors.As(err, &se):
		switch se.StatusCode {
		case http.StatusNotFound:
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "not-found", Title: "Staging session not found", Status: http.StatusNotFound,
			})
		case http.StatusConflict:
			detail := strings.TrimSpace(string(se.Body))
			if len(detail) > 1024 {
				detail = detail[:1024]
			}
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Publish conflict", Detail: detail, Status: http.StatusConflict,
			})
		case http.StatusUnprocessableEntity:
			detail := strings.TrimSpace(string(se.Body))
			if len(detail) > 4096 {
				detail = detail[:4096]
			}
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Registry validation failed",
				Detail: detail, Status: http.StatusUnprocessableEntity,
			})
		case http.StatusTooManyRequests:
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "quota-exceeded", Title: "Registry publish quota exceeded",
				Status: http.StatusTooManyRequests,
			})
		case http.StatusForbidden, http.StatusUnauthorized:
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "forbidden", Title: "Registry refused the forwarded principal",
				Status: http.StatusForbidden,
			})
		default:
			if se.Unavailable() {
				httpx.WriteProblem(w, r, httpx.Problem{
					Type: "registry-unavailable", Title: "Registry unavailable",
					Status: http.StatusServiceUnavailable,
				})
				return
			}
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "registry-error", Title: "Registry rejected the publish",
				Detail: se.Error(), Status: http.StatusBadGateway,
			})
		}
	case errors.Is(err, spoke.ErrUnavailable):
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry unavailable",
			Status: http.StatusServiceUnavailable,
		})
	default:
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry did not answer",
			Status: http.StatusServiceUnavailable,
		})
	}
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	p, _ := principalOf(r)
	var req publishRequest
	if err := decodePublishRequest(r, &req); err != nil {
		status := http.StatusBadRequest
		title := "Invalid publish request"
		if errors.Is(err, errPublishTooLarge) {
			status, title = http.StatusRequestEntityTooLarge, "Request body exceeds the cap"
		}
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: title, Status: status,
		})
		return
	}
	hasStaging := req.StagingRef != ""
	if !artifactTypes[req.Type] || hasStaging == (req.Artifact != nil) ||
		len(req.StagingRef) > 1024 ||
		len(req.ExpectedVersion) > maxArtifactVersion ||
		len(req.Labels) > 64 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid publish request", Status: http.StatusBadRequest,
		})
		return
	}
	for k, v := range req.Labels {
		if k == "" || len(k) > 128 || len(v) > 256 {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid publish request",
				Detail: "labels: key/value bounds exceeded", Status: http.StatusBadRequest,
			})
			return
		}
	}

	var (
		inlineBody     []byte
		sessionID      string
		manifestDigest string
	)
	if req.Artifact != nil {
		if detail, valid := validInlineArtifact(req); !valid {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid inline artifact",
				Detail: detail, Status: http.StatusBadRequest,
			})
			return
		}
		inlineBody = buildInlineStageBody(req)
	} else {
		var parsed bool
		sessionID, manifestDigest, parsed = parseStagingRef(req.StagingRef)
		if !parsed {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid stagingRef",
				Detail: "stagingRef must name a registry publish session (optionally #<manifestDigest>)",
				Status: http.StatusUnprocessableEntity,
			})
			return
		}
	}
	target := rbac.Target{WorkspaceID: ws.ID}
	if !s.authorize(w, r, rbac.ActionArtifactPublish, target) {
		return
	}

	resourceID := sessionID
	auditData := map[string]any{
		"type": req.Type, "stagingRef": req.StagingRef,
		"expectedVersion": req.ExpectedVersion, "labels": req.Labels,
	}
	if req.Artifact != nil {
		resourceID = req.Artifact.Name + "@" + req.Artifact.Version
		sum := sha256.Sum256(req.Artifact.Descriptor)
		auditData = map[string]any{
			"type": req.Type, "artifactName": req.Artifact.Name,
			"artifactVersion":  req.Artifact.Version,
			"descriptorDigest": "sha256:" + hex.EncodeToString(sum[:]),
			"expectedVersion":  req.ExpectedVersion, "labels": req.Labels,
			"channels": req.Channels,
		}
	}
	audit := &store.AuditEntry{
		ActorType: p.Type, ActorID: p.ID, WorkspaceID: ws.ID,
		Action: "artifact.publish", ResourceType: "artifact", ResourceID: resourceID,
		RequestID: httpx.RequestID(r),
		Payload: s.auditPayload(r.Context(), p, rbac.ActionArtifactPublish, target,
			mustJSON(auditData)),
	}
	if err := s.st.Append(r.Context(), audit); err != nil {
		internal(w, r)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.publishRequestTimeout())
	defer cancel()
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	idemKey := r.Header.Get("Idempotency-Key")

	if req.Artifact != nil {
		if s.registry == nil {
			s.completeAudit(r.Context(), audit, "failure", fmtRegistryDisabled())
			writeRegistryError(w, r, fmtRegistryDisabled())
			return
		}
		// Validate everything knowable before staging: a 409/422/deny must
		// not leave an orphan staged artifact in Registry.
		if req.ExpectedVersion != "" && req.Artifact.Version != req.ExpectedVersion {
			detail := "expected version " + req.ExpectedVersion + " does not match artifact version " + req.Artifact.Version
			s.completeAudit(r.Context(), audit, "failure", errors.New(detail))
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Version conflict", Detail: detail, Status: http.StatusConflict,
			})
			return
		}
		descSum := sha256.Sum256(req.Artifact.Descriptor)
		descDigest := "sha256:" + hex.EncodeToString(descSum[:])
		evalRes, policyPending, proceed := s.runPublishPrecheck(w, r, ws, p, audit, ctx, cx, spoke.EvalRequest{
			EvalPoint:  spoke.EvalPublish,
			RequestID:  httpx.RequestID(r),
			Username:   p.ID,
			Kind:       "Artifact",
			Name:       req.Artifact.Name,
			Workspace:  ws.Name,
			SpecDigest: descDigest,
			Digest:     descDigest,
			Object: mustJSON(map[string]any{
				"type": req.Type, "name": req.Artifact.Name,
				"version": req.Artifact.Version, "descriptorDigest": descDigest,
				"labels": req.Labels, "channels": req.Channels,
			}),
		})
		if !proceed {
			return
		}
		stage, err := s.registry.StageInline(ctx, cx, ws.ID, inlineBody, idemKey)
		if err != nil {
			s.completeAudit(r.Context(), audit, "failure", err)
			writeRegistryError(w, r, err)
			return
		}
		session := stage.Session
		if session.State != "validated" && session.State != "committed" {
			s.cancelStagedSession(ctx, cx, session.ID)
			detail := "registry publish session is not validated (state=" + session.State + ")"
			s.completeAudit(r.Context(), audit, "failure", errors.New(detail))
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Publish session not validated",
				Detail: detail, Status: http.StatusUnprocessableEntity,
			})
			return
		}
		if req.ExpectedVersion != "" && session.Version != req.ExpectedVersion {
			s.cancelStagedSession(ctx, cx, session.ID)
			detail := "expected version " + req.ExpectedVersion + " does not match staged artifact version " + session.Version
			s.completeAudit(r.Context(), audit, "failure", errors.New(detail))
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "conflict", Title: "Version conflict", Detail: detail, Status: http.StatusConflict,
			})
			return
		}
		s.finishPublish(w, r, ws, p, audit, ctx, cx, session, stage.Report, evalRes, policyPending, idemKey)
		return
	}

	if s.registry == nil {
		s.completeAudit(r.Context(), audit, "failure", fmtRegistryDisabled())
		writeRegistryError(w, r, fmtRegistryDisabled())
		return
	}
	prep, err := s.registry.PreparePublish(ctx, cx, sessionID, manifestDigest)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		writeRegistryError(w, r, err)
		return
	}
	session := prep.Session
	if session.State != "validated" && session.State != "committed" {
		detail := "registry publish session is not validated (state=" + session.State + ")"
		s.completeAudit(r.Context(), audit, "failure", errors.New(detail))
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Publish session not validated",
			Detail: detail, Status: http.StatusUnprocessableEntity,
		})
		return
	}
	if req.ExpectedVersion != "" && session.Version != req.ExpectedVersion {
		detail := "expected version " + req.ExpectedVersion + " does not match staging session version " + session.Version
		s.completeAudit(r.Context(), audit, "failure", errors.New(detail))
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "conflict", Title: "Version conflict", Detail: detail, Status: http.StatusConflict,
		})
		return
	}
	if manifestDigest == "" {
		manifestDigest = session.ManifestDigest
	}
	specDigest := session.SpecDigest
	if specDigest == "" {
		specDigest = manifestDigest
	}
	digest := manifestDigest
	if digest == "" {
		digest = specDigest
	}
	artifactName := artifactNameFromKey(session.ArtifactKey, session.ID)
	evalRes, policyPending, proceed := s.runPublishPrecheck(w, r, ws, p, audit, ctx, cx, spoke.EvalRequest{
		EvalPoint:  spoke.EvalPublish,
		RequestID:  httpx.RequestID(r),
		Username:   p.ID,
		Kind:       "Artifact",
		Name:       artifactName,
		Workspace:  ws.Name,
		SpecDigest: specDigest,
		Digest:     digest,
		Object: mustJSON(map[string]any{
			"type": req.Type, "name": artifactName, "version": session.Version,
			"artifactKey": session.ArtifactKey, "sessionId": session.ID,
			"descriptorDigest": specDigest, "manifestDigest": digest,
			"stagingRef": req.StagingRef, "expectedVersion": req.ExpectedVersion,
			"labels": req.Labels,
		}),
	})
	if !proceed {
		return
	}
	s.finishPublish(w, r, ws, p, audit, ctx, cx, session, prep.Report, evalRes, policyPending, idemKey)
}

func artifactNameFromKey(artifactKey, fallback string) string {
	_, name, found := strings.Cut(artifactKey, "/")
	if !found || name == "" {
		return fallback
	}
	return name
}

func (s *Server) runPublishPrecheck(
	w http.ResponseWriter, r *http.Request, ws store.Workspace, p Principal,
	audit *store.AuditEntry, ctx context.Context, cx spoke.Context, req spoke.EvalRequest,
) (*spoke.EvalResult, bool, bool) {
	var res *spoke.EvalResult
	var err error
	if s.gate == nil {
		err = spoke.ErrUnavailable
	} else {
		res, err = s.gate.Eval(ctx, cx, req)
		if err == nil && res == nil {
			err = errors.New("empty policy pre-check response")
		}
	}
	if err == nil && res.Decision != "allow" {
		detail := mustJSON(map[string]any{
			"precheck": "deny", "decisionId": res.DecisionID,
			"ruleIds": res.RuleIDs, "policySetHash": res.PolicySetHash,
		})
		s.completeAuditDetail(r.Context(), audit, "failure", detail)
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "policy-denied", Title: "Publish policy pre-check denied",
			Status: http.StatusUnprocessableEntity, Detail: res.Message, RuleIDs: res.RuleIDs,
		})
		return nil, false, false
	}
	policyPending := err != nil
	if policyPending && publishFailClosed(ws) {
		s.completeAuditDetail(r.Context(), audit, "failure",
			mustJSON(map[string]any{"precheck": "unavailable", "failClosed": true, "error": err.Error()}))
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "policy-precheck-unavailable", Title: "Policy pre-check unavailable",
			Detail: "publish.fail-closed is enabled for this workspace", Status: http.StatusServiceUnavailable,
		})
		return nil, true, false
	}
	return res, policyPending, true
}

func (s *Server) cancelStagedSession(ctx context.Context, cx spoke.Context, sessionID string) {
	if s.registry == nil || sessionID == "" {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _, _, _ = s.registry.CancelPublishSessionRaw(cctx, cx, sessionID, nil)
}

func (s *Server) finishPublish(
	w http.ResponseWriter, r *http.Request, ws store.Workspace, p Principal,
	audit *store.AuditEntry, ctx context.Context, cx spoke.Context,
	session spoke.PublishSession, report json.RawMessage, er *spoke.EvalResult,
	policyPending bool, idemKey string,
) {
	if s.registry == nil {
		s.completeAudit(r.Context(), audit, "failure", fmtRegistryDisabled())
		writeRegistryError(w, r, fmtRegistryDisabled())
		return
	}
	ver, err := s.registry.CommitPublish(ctx, cx, session.ID, policyPending, idemKey)
	if err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		writeRegistryError(w, r, err)
		return
	}
	publishedAt, _ := time.Parse(time.RFC3339Nano, ver.PublishedAt)
	state := ver.PolicyState
	if state == "" {
		if policyPending {
			state = "pending"
		} else {
			state = "clear"
		}
	}
	releaseDigest := ver.Digest
	data := mustJSON(map[string]any{
		"workspaceId": ws.ID, "artifactId": ver.ArtifactID, "versionId": ver.ID,
		"version": ver.Version, "digest": ver.Digest, "releaseDigest": releaseDigest,
		"policyState": state, "policyPending": policyPending, "publishedBy": p.ID,
	})
	s.emitEvent(r.Context(), store.Event{
		Type:        store.EventArtifactPublished,
		Subject:     ver.ArtifactID + "/" + ver.Version,
		WorkspaceID: ws.ID,
		Data:        data, Time: publishedAt,
	})
	s.completeAuditDetail(r.Context(), audit, "success", mustJSON(map[string]any{
		"sessionId": session.ID, "artifactId": ver.ArtifactID, "versionId": ver.ID,
		"version": ver.Version, "digest": ver.Digest, "releaseDigest": releaseDigest,
		"specDigest": session.SpecDigest, "manifestDigest": session.ManifestDigest,
		"policyState": state, "policyPending": policyPending, "decisionId": decisionID(er),
	}))

	resp := publishResponse{
		SessionID: session.ID, ArtifactID: ver.ArtifactID, VersionID: ver.ID,
		Version: ver.Version, Digest: ver.Digest, ReleaseDigest: releaseDigest,
		PolicyState: state, PolicyPending: policyPending, DecisionID: decisionID(er),
		Validation: report,
	}
	if ver.ArtifactID != "" && ver.Version != "" {
		vctx, vcancel := context.WithTimeout(r.Context(), 5*time.Second)
		if v, verr := s.registry.Verification(vctx, cx, ver.ArtifactID, ver.Version); verr == nil {
			if raw, merr := json.Marshal(v); merr == nil {
				resp.Verification = raw
			}
		}
		vcancel()
	}
	writeJSON(w, http.StatusCreated, resp)
}

func decisionID(ev *spoke.EvalResult) string {
	if ev == nil {
		return ""
	}
	return ev.DecisionID
}

func readBoundedRaw(w http.ResponseWriter, r *http.Request, max int64) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Unreadable request body",
			Status: http.StatusBadRequest,
		})
		return nil, false
	}
	if int64(len(body)) > max {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "payload-too-large", Title: "Request body exceeds the cap",
			Status: http.StatusRequestEntityTooLarge,
		})
		return nil, false
	}
	return body, true
}

func publishSessionIdemHeaders(r *http.Request) http.Header {
	headers := http.Header{}
	if k := r.Header.Get("Idempotency-Key"); k != "" {
		headers.Set("Idempotency-Key", k)
	}
	return headers
}

func (s *Server) handlePublishSessionCreate(w http.ResponseWriter, r *http.Request) {
	if s.registryUnavailable(w, r) {
		return
	}
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	target := rbac.Target{WorkspaceID: ws.ID}
	if !s.authorize(w, r, rbac.ActionArtifactPublish, target) {
		return
	}
	body, ok := readBoundedRaw(w, r, maxPublishSessionBody)
	if !ok {
		return
	}
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	status, hdr, respBody, err := s.registry.CreatePublishSessionRaw(
		r.Context(), cx, ws.ID, body, r.Header.Get("Content-Type"), publishSessionIdemHeaders(r))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry did not answer",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	writeSpokeResponse(w, status, hdr, respBody)
}

func (s *Server) preparePublishSessionProxy(w http.ResponseWriter, r *http.Request) (store.Workspace, rbac.Target, bool) {
	if s.registryUnavailable(w, r) {
		return store.Workspace{}, rbac.Target{}, false
	}
	id := r.PathValue("id")
	if !uuidSegmentRe.MatchString(id) {
		invalidPathParameter(w, r, "id")
		return store.Workspace{}, rbac.Target{}, false
	}
	ws, ok := s.resolveProxyWorkspace(w, r)
	if !ok {
		return store.Workspace{}, rbac.Target{}, false
	}
	target := rbac.Target{WorkspaceID: ws.ID}
	if !s.authorize(w, r, rbac.ActionArtifactPublish, target) {
		return store.Workspace{}, rbac.Target{}, false
	}
	return ws, target, true
}

func (s *Server) handlePublishSessionGet(w http.ResponseWriter, r *http.Request) {
	ws, target, ok := s.preparePublishSessionProxy(w, r)
	if !ok {
		return
	}
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	status, hdr, body, err := s.registry.GetPublishSessionRaw(r.Context(), cx, r.PathValue("id"))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry did not answer",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	writeSpokeResponse(w, status, hdr, body)
}

func (s *Server) handlePublishSessionManifest(w http.ResponseWriter, r *http.Request) {
	ws, target, ok := s.preparePublishSessionProxy(w, r)
	if !ok {
		return
	}
	body, ok := readBoundedRaw(w, r, maxBodyJSON)
	if !ok {
		return
	}
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	status, hdr, respBody, err := s.registry.PutPublishSessionManifestRaw(
		r.Context(), cx, r.PathValue("id"), body, r.Header.Get("Content-Type"), publishSessionIdemHeaders(r))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry did not answer",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	writeSpokeResponse(w, status, hdr, respBody)
}

func (s *Server) handlePublishSessionCancel(w http.ResponseWriter, r *http.Request) {
	ws, target, ok := s.preparePublishSessionProxy(w, r)
	if !ok {
		return
	}
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	status, hdr, body, err := s.registry.CancelPublishSessionRaw(
		r.Context(), cx, r.PathValue("id"), publishSessionIdemHeaders(r))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "registry-unavailable", Title: "Registry did not answer",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	writeSpokeResponse(w, status, hdr, body)
}

type registryDisabledError struct{}

func (registryDisabledError) Error() string { return "registry client is not configured" }
func (registryDisabledError) Unwrap() error { return spoke.ErrUnavailable }

func fmtRegistryDisabled() error { return registryDisabledError{} }
