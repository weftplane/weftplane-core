// Package spoke implements Core's outbound calls to the platform spokes
// (Registry C2, Gate C5). Every call forwards the resolved
// principal context as explicit headers — spokes deny context-less requests
// and never decode end-user tokens.
package spoke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Forwarded-context wire headers (design-core §7.1; ConnectRPC metadata maps 1:1).
const (
	HeaderActorType   = "X-Weftplane-Actor-Type"
	HeaderActorID     = "X-Weftplane-Actor-Id"
	HeaderWorkspaceID = "X-Weftplane-Workspace-Id"
	HeaderRole        = "X-Weftplane-Role"
	HeaderRequestID   = "X-Request-Id"
	HeaderService     = "X-Weftplane-Service"

	// HeaderDegraded is the spokes' reduced-capability banner (e.g. the
	// Registry's catalog-only mode): relayed to callers on every status,
	// 2xx included — the console reads it to soften its UX.
	HeaderDegraded = "X-Weftplane-Degraded"
)

// Context is the resolved principal context. Role is the caller's
// resolved role for the target scope (rbac.EffectiveRole).
type Context struct {
	ActorType   string
	ActorID     string
	WorkspaceID string
	Role        string
	RequestID   string
}

func (c Context) set(h http.Header) {
	h.Set(HeaderActorType, c.ActorType)
	h.Set(HeaderActorID, c.ActorID)
	h.Set(HeaderWorkspaceID, c.WorkspaceID)
	h.Set(HeaderRole, c.Role)
	h.Set(HeaderRequestID, c.RequestID)
	h.Set(HeaderService, "core")
}

// ErrUnavailable: the spoke did not answer (connection refused, timeout,
// 5xx). Advisory callers treat it as "precheck unavailable"; proxied reads
// surface it as 503.
var ErrUnavailable = errors.New("spoke unavailable")

// client is the shared HTTP plumbing: forwarded-context headers on every request,
// bounded timeouts, problem+json passthrough for non-2xx.
type client struct {
	base *url.URL
	hc   *http.Client
}

func newClient(base string) (*client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("spoke base url: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("spoke base url %q: scheme and host required", base)
	}
	return &client{base: u, hc: &http.Client{Timeout: 10 * time.Second}}, nil
}

// get issues GET base/path?query and returns status + response headers +
// body. Non-2xx is returned with the status (the caller decides passthrough
// vs typed handling); transport failure and 5xx map to ErrUnavailable only
// through typedJSON — raw passthrough needs the status.
func (c *client) get(ctx context.Context, cx Context, path string, query url.Values) (int, http.Header, []byte, error) {
	u := *c.base
	u.Path = path
	if query != nil {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, nil, nil, err
	}
	cx.set(req.Header)
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, body, nil
}

// postRaw issues POST base/path with the caller's body and content type,
// returning status + response headers + body — the raw passthrough shape
// of get for the one proxied C2 write-read (pull-credentials). The path is
// a server-owned constant; no request data is spliced into it.
func (c *client) postRaw(ctx context.Context, cx Context, path, contentType string, body []byte) (int, http.Header, []byte, error) {
	u := *c.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	if contentType == "" {
		contentType = "application/json"
	}
	req.Header.Set("Content-Type", contentType)
	cx.set(req.Header)
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	read, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, read, nil
}

// typedJSON is get + decode for internal callers: 2xx decodes into out;
// anything else errors (5xx and transport failure as ErrUnavailable, other
// statuses carrying the problem body).
func (c *client) typedJSON(ctx context.Context, cx Context, path string, query url.Values, out any) error {
	status, _, body, err := c.get(ctx, cx, path, query)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		if status >= 500 {
			return fmt.Errorf("%w: %s %s", ErrUnavailable, path, http.StatusText(status))
		}
		return fmt.Errorf("%s %s: %s", http.StatusText(status), path, truncate(body))
	}
	if len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, out)
}

// post issues POST base/path with a JSON body and decodes the response.
func (c *client) post(ctx context.Context, cx Context, path string, in, out any) error {
	buf, err := json.Marshal(in)
	if err != nil {
		return err
	}
	u := *c.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	cx.set(req.Header)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if resp.StatusCode >= 500 {
			return fmt.Errorf("%w: %s %s", ErrUnavailable, path, http.StatusText(resp.StatusCode))
		}
		return fmt.Errorf("%s %s: %s", http.StatusText(resp.StatusCode), path, truncate(body))
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, out)
}

// put issues PUT base/path with a JSON body and decodes the response.
func (c *client) put(ctx context.Context, cx Context, path string, in, out any) error {
	buf, err := json.Marshal(in)
	if err != nil {
		return err
	}
	u := *c.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	cx.set(req.Header)
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if resp.StatusCode >= 500 {
			return fmt.Errorf("%w: %s %s", ErrUnavailable, path, http.StatusText(resp.StatusCode))
		}
		return fmt.Errorf("%s %s: %s", http.StatusText(resp.StatusCode), path, truncate(body))
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, out)
}

// StatusError is a non-2xx spoke response carrying the problem+json body so
// orchestration callers can map statuses (409 version-conflict, 422
// validation-failed, 503 backend-unavailable) without parsing strings.
type StatusError struct {
	StatusCode int
	Path       string
	Body       []byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s %s: %s", http.StatusText(e.StatusCode), e.Path, truncate(e.Body))
}

// Unavailable reports whether the spoke failure is retryable infrastructure
// unavailability (5xx or transport failure).
func (e *StatusError) Unavailable() bool {
	return e.StatusCode >= 500
}

// do issues an arbitrary-method JSON request with optional headers and
// returns the status and raw body; transport failure maps to ErrUnavailable.
func (c *client) do(ctx context.Context, cx Context, method, path string, in any, headers http.Header) (int, http.Header, []byte, error) {
	var body io.Reader
	if in != nil {
		buf, err := json.Marshal(in)
		if err != nil {
			return 0, nil, nil, err
		}
		body = bytes.NewReader(buf)
	}
	u := *c.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return 0, nil, nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	cx.set(req.Header)
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	read, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, read, nil
}

// doRaw issues an arbitrary-method request with a raw body, optional query
// and headers; transport failures map to ErrUnavailable.
func (c *client) doRaw(ctx context.Context, cx Context, method, path string, query url.Values, body []byte, contentType string, headers http.Header) (int, http.Header, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	u := *c.base
	u.Path = path
	if query != nil {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	cx.set(req.Header)
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	read, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, read, nil
}

func truncate(b []byte) string {
	if len(b) > 256 {
		b = append(b[:256], "…"...)
	}
	return string(b)
}
