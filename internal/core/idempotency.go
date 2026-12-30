package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/store"
)

// maxIdempotentBody bounds request hashing/replay bodies (§613-class caps).
const maxIdempotentBody = 1 << 20

// idemStore narrows the store surface for testability.
type idemStore interface {
	ClaimIdempotent(ctx context.Context, keyHash, requestHash []byte) (*store.Replay, error)
	CompleteIdempotent(ctx context.Context, keyHash []byte, status int, body []byte, contentType string) error
	ReleaseIdempotent(ctx context.Context, keyHash []byte) error
}

// idempotent wraps unsafe handlers honoring Idempotency-Key (§5.1): the
// first request's status+body replay for 24 h; a body mismatch under the
// same key is 422. Runs inside require() so the principal is resolved.
func (s *Server) idempotent(next http.HandlerFunc) http.HandlerFunc {
	return s.idempotentWithLimit(maxIdempotentBody, next)
}

func (s *Server) idempotentWithLimit(limit int, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !unsafeMethod(r.Method) {
			next(w, r)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" || s.idem == nil {
			next(w, r)
			return
		}
		if len(key) > 255 {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid Idempotency-Key",
				Detail: "Idempotency-Key must be at most 255 bytes",
				Status: http.StatusBadRequest,
			})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
		if err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Unreadable request body",
				Status: http.StatusBadRequest,
			})
			return
		}
		if len(body) > limit {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "payload-too-large", Title: "Request body exceeds the cap",
				Status: http.StatusRequestEntityTooLarge,
			})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		p, _ := principalOf(r)
		uri := r.URL.Path
		if r.URL.RawQuery != "" {
			uri += "?" + r.URL.RawQuery
		}
		keyHash := idempotencyScope(key, p.ID, r.Method, uri)
		reqHash := sha256.Sum256(body)
		replay, err := s.idem.ClaimIdempotent(r.Context(), keyHash[:], reqHash[:])
		if err != nil {
			problem := httpx.Problem{Type: "idempotency-key-reuse", Title: "Idempotency key reused with a different request", Status: http.StatusUnprocessableEntity}
			if err == store.ErrInFlight {
				problem = httpx.Problem{Type: "idempotency-in-flight", Title: "Identical request still in flight", Status: http.StatusConflict}
			}
			httpx.WriteProblem(w, r, problem)
			return
		}
		if replay != nil {
			// A status-only replay: 204 carries no body by definition, and
			// the stored "null" is a settlement marker, not response
			// content — replaying it verbatim would send a stray `null`.
			if replay.Status == http.StatusNoContent || string(bytes.TrimSpace(replay.Body)) == "null" {
				w.WriteHeader(replay.Status)
				return
			}
			ct := replay.ContentType
			if ct == "" {
				ct = "application/json"
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(replay.Status)
			_, _ = w.Write(replay.Body)
			return
		}

		defer func() {
			if rec := recover(); rec != nil {
				relCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
				if err := s.idem.ReleaseIdempotent(relCtx, keyHash[:]); err != nil && s.log != nil {
					s.log.Error("idempotency panic release failed", "err", err)
				}
				cancel()
				panic(rec)
			}
		}()
		bw := &bufferWriter{ResponseWriter: w}
		next(bw, r)
		status := bw.status
		if status == 0 {
			status = http.StatusOK
		}
		ct := bw.Header().Get("Content-Type")
		if ct == "" {
			ct = "application/json"
		}
		idemCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		settle := func(body []byte) {
			if err := s.idem.CompleteIdempotent(idemCtx, keyHash[:], status, body, ct); err != nil {
				if s.log != nil {
					s.log.Error("idempotency completion failed", "status", status, "err", err)
				}
				if relErr := s.idem.ReleaseIdempotent(idemCtx, keyHash[:]); relErr != nil && s.log != nil {
					s.log.Error("idempotency release failed", "err", relErr)
				}
			}
		}
		switch {
		case len(bw.body) > 0 && json.Valid(bw.body):
			// Persist JSON results byte-faithfully. One-time tokens are
			// blanked first: the replay row lives 24 h in plaintext.
			settle(scrubOneTimeSecrets(bw.body))
		case len(bw.body) == 0:
			// Any empty-body response settles with JSON null, success or
			// not: leaving the row in-flight would wedge retries at 409.
			settle([]byte("null"))
		default:
			// A non-JSON body cannot live in the jsonb replay column; release
			// the claim so retries are not wedged for 24 h.
			if err := s.idem.ReleaseIdempotent(idemCtx, keyHash[:]); err != nil && s.log != nil {
				s.log.Error("idempotency release failed", "err", err)
			}
		}
	}
}

// scrubbedFields are the top-level credential fields a replay body must
// omit: one-time tokens (bootstrapToken, token) and the session-create
// accessToken/refreshToken pair. The live response still carries them; only
// the persisted replay body (24 h, plaintext jsonb) is blanked (§7.1).
var scrubbedFields = []string{"bootstrapToken", "accessToken", "refreshToken", "token", "ticket", "secret"}

// scrubOneTimeSecrets blanks those fields before the response body is
// persisted (§7.1: tokens are SHA-256 at rest). A replayed login therefore
// returns the same status but no credentials — the client must
// re-authenticate without the key.
func scrubOneTimeSecrets(body []byte) []byte {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return body
	}
	found := false
	for _, f := range scrubbedFields {
		if _, ok := obj[f]; ok {
			obj[f] = json.RawMessage(`""`)
			found = true
		}
	}
	if !found {
		return body
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// idempotencyScope is the §4.1 key scope: sha256(key + principal + method
// + path and query) with NUL separators.
func idempotencyScope(key, principal, method, path string) [sha256.Size]byte {
	var b bytes.Buffer
	for _, part := range []string{key, principal, method, path} {
		b.WriteString(part)
		b.WriteByte(0)
	}
	return sha256.Sum256(b.Bytes())
}

func unsafeMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

// bufferWriter captures the handler's status+body for persistence while
// forwarding headers live.
type bufferWriter struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (w *bufferWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *bufferWriter) Write(b []byte) (int, error) {
	w.body = append(w.body, b...)
	return w.ResponseWriter.Write(b)
}

func (w *bufferWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *bufferWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *bufferWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
