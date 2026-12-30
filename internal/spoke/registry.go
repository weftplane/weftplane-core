package spoke

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// Registry is the C2 client (design-registry §5.2): resolve (§7.1 release
// writes), verification metadata, and the search passthrough for the C1
// artifact surface.
type Registry struct {
	c *client
}

// NewRegistry builds the client over the C2 base URL.
func NewRegistry(base string) (*Registry, error) {
	c, err := newClient(base)
	if err != nil {
		return nil, err
	}
	return &Registry{c: c}, nil
}

// ResolveResult is GET /v1/resolve (design-registry §5.2 #11): one ref →
// digest + repo + media type, carrying the S-reg-1.1 policy_state.
type ResolveResult struct {
	ArtifactID        string `json:"artifactId"`
	VersionID         string `json:"versionId"`
	Version           string `json:"version"`
	Digest            string `json:"digest"`
	Repo              string `json:"repo"`
	ManifestMediaType string `json:"manifestMediaType"`
	PolicyState       string `json:"policyState"`
	ResolvedTag       string `json:"resolvedTag,omitempty"`
}

// Resolve resolves one ref. Exactly one of version/digest/channel must be
// set (the Registry rejects ambiguous selectors).
func (r *Registry) Resolve(ctx context.Context, cx Context, typ, name, version, digest, channel string) (*ResolveResult, error) {
	q := url.Values{"type": {typ}, "name": {name}}
	switch {
	case version != "":
		q.Set("version", version)
	case digest != "":
		q.Set("digest", digest)
	default:
		q.Set("channel", channel)
	}
	var out ResolveResult
	if err := r.c.typedJSON(ctx, cx, "/v1/resolve", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Verification is the per-version verification record (§5.2 #4) — Core
// reads cosign status for the F4 verification report; it never decides
// policy with it.
type Verification struct {
	Cosign struct {
		Status string `json:"status"`
	} `json:"cosign"`
}

// Verification fetches the cosign status for a resolved version.
func (r *Registry) Verification(ctx context.Context, cx Context, artifactID, version string) (*Verification, error) {
	var out Verification
	path := "/v1/artifacts/" + artifactID + "/versions/" + version + "/verification"
	if err := r.c.typedJSON(ctx, cx, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Get performs a passthrough read (C1 artifact proxy): the Registry's
// response status, headers, and body travel to the caller unmodified — the
// header set rides along so §7.4 rate-limit guidance (Retry-After,
// RateLimit-*) survives the proxy hop.
func (r *Registry) Get(ctx context.Context, cx Context, path string, query url.Values) (int, http.Header, []byte, error) {
	return r.c.get(ctx, cx, path, query)
}

// Post performs a passthrough call (C1 pull-credentials proxy): the
// request body forwards unmodified — the Registry owns strict-schema
// validation, and its response's host-ful repo (S2 H-1) must reach the
// consumer exactly as served — with status/headers/body returned raw for
// the same reason relay Get uses.
func (r *Registry) Post(ctx context.Context, cx Context, path, contentType string, body []byte) (int, http.Header, []byte, error) {
	return r.c.postRaw(ctx, cx, path, contentType, body)
}

// PublishSession is Registry's two-phase publish session row (C2 §5.2 #5-#8).
type PublishSession struct {
	ID             string `json:"id"`
	WorkspaceID    string `json:"workspaceId"`
	ArtifactKey    string `json:"artifactKey"`
	Version        string `json:"version"`
	State          string `json:"state"`
	SpecDigest     string `json:"specDigest"`
	ManifestDigest string `json:"manifestDigest,omitempty"`
	RequestedBy    string `json:"requestedBy"`
	CreatedAt      string `json:"createdAt"`
	ExpiresAt      string `json:"expiresAt"`
	CommittedAt    string `json:"committedAt,omitempty"`
}

// PublishVersion is the committed artifact version returned by Registry.
type PublishVersion struct {
	ID                string   `json:"id"`
	ArtifactID        string   `json:"artifactId"`
	Version           string   `json:"version"`
	Digest            string   `json:"digest"`
	ManifestMediaType string   `json:"manifestMediaType"`
	ConfigDigest      string   `json:"configDigest"`
	SizeBytes         int64    `json:"sizeBytes"`
	LayerCount        int      `json:"layerCount"`
	PublishedBy       string   `json:"publishedBy"`
	PublishedAt       string   `json:"publishedAt"`
	PolicyState       string   `json:"policyState"`
	Channels          []string `json:"channels,omitempty"`
}

// PublishPrepareResult carries the validation session plus the raw Registry
// validation report and envelope for the C1 response.
type PublishPrepareResult struct {
	Session PublishSession
	Report  json.RawMessage
	Raw     json.RawMessage
}

func decodeRegistryResponse(status int, path string, body []byte, out any) error {
	if status < 200 || status > 299 {
		return &StatusError{StatusCode: status, Path: path, Body: body}
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("spoke: decode %s: %w", path, err)
	}
	return nil
}

// mergePublishSession overlays a manifest-attach response onto the session
// fetched by GET. Registry may answer with a partial session (id/version/
// state/digests); identity fields such as artifactKey and specDigest must be
// preserved for Gate identity.
func mergePublishSession(dst *PublishSession, src PublishSession) {
	if src.ID != "" {
		dst.ID = src.ID
	}
	if src.WorkspaceID != "" {
		dst.WorkspaceID = src.WorkspaceID
	}
	if src.ArtifactKey != "" {
		dst.ArtifactKey = src.ArtifactKey
	}
	if src.Version != "" {
		dst.Version = src.Version
	}
	if src.State != "" {
		dst.State = src.State
	}
	if src.SpecDigest != "" {
		dst.SpecDigest = src.SpecDigest
	}
	if src.ManifestDigest != "" {
		dst.ManifestDigest = src.ManifestDigest
	}
	if src.RequestedBy != "" {
		dst.RequestedBy = src.RequestedBy
	}
	if src.CreatedAt != "" {
		dst.CreatedAt = src.CreatedAt
	}
	if src.ExpiresAt != "" {
		dst.ExpiresAt = src.ExpiresAt
	}
	if src.CommittedAt != "" {
		dst.CommittedAt = src.CommittedAt
	}
}

// PreparePublish validates/prepares a Registry staging session. The staging
// ref resolves to a Registry publish session id; when the publisher also
// reports the pushed manifest digest, Core attaches it to finish the
// validate leg. Otherwise the session must already be validated.
func (r *Registry) PreparePublish(ctx context.Context, cx Context, sessionID, manifestDigest string) (PublishPrepareResult, error) {
	sid := url.PathEscape(sessionID)
	getPath := "/v1/publish/sessions/" + sid
	var envelope struct {
		Session PublishSession  `json:"session"`
		Report  json.RawMessage `json:"report"`
	}
	status, _, body, err := r.c.do(ctx, cx, http.MethodGet, getPath, nil, nil)
	if err != nil {
		return PublishPrepareResult{}, err
	}
	if err := decodeRegistryResponse(status, getPath, body, &envelope); err != nil {
		return PublishPrepareResult{}, err
	}
	if manifestDigest != "" && envelope.Session.ManifestDigest == "" && envelope.Session.State == "validating" {
		putPath := getPath + "/manifest"
		status, _, body, err = r.c.do(ctx, cx, http.MethodPut, putPath,
			map[string]any{"manifestDigest": manifestDigest}, nil)
		if err != nil {
			return PublishPrepareResult{}, err
		}
		var attached struct {
			Session PublishSession  `json:"session"`
			Report  json.RawMessage `json:"report"`
		}
		if err := decodeRegistryResponse(status, putPath, body, &attached); err != nil {
			return PublishPrepareResult{}, err
		}
		mergePublishSession(&envelope.Session, attached.Session)
		if len(attached.Report) > 0 {
			envelope.Report = attached.Report
		}
	}
	return PublishPrepareResult{
		Session: envelope.Session,
		Report:  envelope.Report,
		Raw:     append(json.RawMessage(nil), body...),
	}, nil
}

// StageInline stages an inline C3 artifact (Registry POST
// /v1/workspaces/{ws}/publish/stage), returning the validated session and
// its report. The body is forwarded verbatim so the descriptor's raw bytes
// keep their config digest.
func (r *Registry) StageInline(ctx context.Context, cx Context, workspaceID string, body []byte, idempotencyKey string) (PublishPrepareResult, error) {
	path := "/v1/workspaces/" + url.PathEscape(workspaceID) + "/publish/stage"
	headers := http.Header{}
	if idempotencyKey != "" {
		headers.Set("Idempotency-Key", idempotencyKey)
	}
	status, _, raw, err := r.c.doRaw(ctx, cx, http.MethodPost, path, nil, body, "application/json", headers)
	if err != nil {
		return PublishPrepareResult{}, err
	}
	var envelope struct {
		Session PublishSession  `json:"session"`
		Report  json.RawMessage `json:"report"`
	}
	if err := decodeRegistryResponse(status, path, raw, &envelope); err != nil {
		return PublishPrepareResult{}, err
	}
	return PublishPrepareResult{Session: envelope.Session, Report: envelope.Report, Raw: append(json.RawMessage(nil), raw...)}, nil
}

// CreatePublishSessionRaw forwards POST /v1/publish/sessions for the
// Console/CLI two-phase publish flow, preserving the caller's raw JSON
// bytes (the descriptor digest is computed over them).
func (r *Registry) CreatePublishSessionRaw(ctx context.Context, cx Context, workspaceID string, body []byte, contentType string, headers http.Header) (int, http.Header, []byte, error) {
	path := "/v1/workspaces/" + url.PathEscape(workspaceID) + "/publish/sessions"
	return r.c.doRaw(ctx, cx, http.MethodPost, path, nil, body, contentType, headers)
}

// GetPublishSessionRaw forwards GET /v1/publish/sessions/{id}.
func (r *Registry) GetPublishSessionRaw(ctx context.Context, cx Context, id string) (int, http.Header, []byte, error) {
	return r.c.doRaw(ctx, cx, http.MethodGet, "/v1/publish/sessions/"+url.PathEscape(id), nil, nil, "", nil)
}

// PutPublishSessionManifestRaw forwards PUT /v1/publish/sessions/{id}/manifest.
func (r *Registry) PutPublishSessionManifestRaw(ctx context.Context, cx Context, id string, body []byte, contentType string, headers http.Header) (int, http.Header, []byte, error) {
	return r.c.doRaw(ctx, cx, http.MethodPut, "/v1/publish/sessions/"+url.PathEscape(id)+"/manifest", nil, body, contentType, headers)
}

// CancelPublishSessionRaw forwards DELETE /v1/publish/sessions/{id}.
func (r *Registry) CancelPublishSessionRaw(ctx context.Context, cx Context, id string, headers http.Header) (int, http.Header, []byte, error) {
	return r.c.doRaw(ctx, cx, http.MethodDelete, "/v1/publish/sessions/"+url.PathEscape(id), nil, nil, "", headers)
}

// CommitPublish commits a validated Registry publish session. policyPending
// marks the version policy_state=pending when Gate's pre-check was
// unavailable (§6.3, S-reg-1.1).
func (r *Registry) CommitPublish(ctx context.Context, cx Context, sessionID string, policyPending bool, idempotencyKey string) (PublishVersion, error) {
	path := "/v1/publish/sessions/" + url.PathEscape(sessionID) + "/commit"
	headers := http.Header{}
	if idempotencyKey != "" {
		headers.Set("Idempotency-Key", idempotencyKey)
	}
	status, _, body, err := r.c.do(ctx, cx, http.MethodPost, path,
		map[string]any{"policyPending": policyPending}, headers)
	if err != nil {
		return PublishVersion{}, err
	}
	var envelope struct {
		Version PublishVersion `json:"version"`
	}
	if err := decodeRegistryResponse(status, path, body, &envelope); err != nil {
		return PublishVersion{}, err
	}
	return envelope.Version, nil
}

// Tombstone requests Registry tombstones for an artifact/version. Workspace
// finalize invokes it to make the workspace's artifacts unresolvable (§5.5).
func (r *Registry) Tombstone(ctx context.Context, cx Context, artifactID, versionID, reason, detail string) error {
	body := map[string]any{"artifactId": artifactID, "reason": reason, "detail": detail}
	if versionID != "" {
		body["versionId"] = versionID
	}
	const path = "/v1/admin/tombstones"
	status, _, raw, err := r.c.do(ctx, cx, http.MethodPost, path, body, nil)
	if err != nil {
		return err
	}
	return decodeRegistryResponse(status, path, raw, nil)
}

// UpsertWorkspace mirrors a Core workspace mapping into Registry
// (PUT /v1/admin/workspaces/{workspaceId}); displayName falls back to name.
func (r *Registry) UpsertWorkspace(ctx context.Context, cx Context, workspaceID, name, displayName string) error {
	if displayName == "" {
		displayName = name
	}
	path := "/v1/admin/workspaces/" + url.PathEscape(workspaceID)
	return r.c.put(ctx, cx, path, map[string]any{"name": name, "displayName": displayName}, nil)
}

// SetPolicyState sets or clears a version's policy_state (C2 #15); Core uses
// it when a retrospective publish caveat is evaluated.
func (r *Registry) SetPolicyState(ctx context.Context, cx Context, artifactID, versionID, state, detail string) (json.RawMessage, error) {
	const path = "/v1/admin/policy-state"
	body := map[string]any{"artifactId": artifactID, "versionId": versionID, "policyState": state}
	if detail != "" {
		body["detail"] = detail
	}
	status, _, raw, err := r.c.do(ctx, cx, http.MethodPost, path, body, nil)
	if err != nil {
		return nil, err
	}
	if err := decodeRegistryResponse(status, path, raw, nil); err != nil {
		return nil, err
	}
	return raw, nil
}
