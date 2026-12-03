package spoke

import (
	"context"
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
