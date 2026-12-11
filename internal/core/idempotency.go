package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/store"
)

// maxIdempotentBody bounds request hashing/replay bodies (§613-class caps).
const maxIdempotentBody = 1 << 20

// idemStore narrows the store surface for testability.
type idemStore interface {
	ClaimIdempotent(ctx context.Context, keyHash, requestHash []byte) (*store.Replay, error)
	CompleteIdempotent(ctx context.Context, keyHash []byte, status int, body []byte) error
}

// idempotent wraps unsafe handlers honoring Idempotency-Key (§5.1): the
// first request's status+body replay for 24 h; a body mismatch under the
// same key is 422. Runs inside require() so the principal is resolved.
func (s *Server) idempotent(next http.HandlerFunc) http.HandlerFunc {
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
		body, err := io.ReadAll(io.LimitReader(r.Body, maxIdempotentBody+1))
		if err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Unreadable request body",
				Status: http.StatusBadRequest,
			})
			return
		}
		if len(body) > maxIdempotentBody {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "payload-too-large", Title: "Request body exceeds the cap",
				Status: http.StatusRequestEntityTooLarge,
			})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		p, _ := principalOf(r)
		keyHash := idempotencyScope(key, p.ID, r.Method, r.URL.Path)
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
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(replay.Status)
			_, _ = w.Write(replay.Body)
			return
		}

		bw := &bufferWriter{ResponseWriter: w}
		next(bw, r)
		status := bw.status
		if status == 0 {
			status = http.StatusOK
		}
		switch {
		case len(bw.body) > 0 && json.Valid(bw.body):
			// Persist only JSON results that fit the cap — replays must be
			// byte-faithful, and jsonb holds exactly that. One-time tokens
			// are blanked first: the replay row lives 24 h in plaintext.
			_ = s.idem.CompleteIdempotent(r.Context(), keyHash[:], status, scrubOneTimeSecrets(bw.body))
		case len(bw.body) == 0:
			// Any empty-body response settles with JSON null, success or
			// not: leaving the row in-flight would wedge retries at 409.
			_ = s.idem.CompleteIdempotent(r.Context(), keyHash[:], status, []byte("null"))
		}
	}
}

// scrubbedFields are the top-level credential fields a replay body must
// omit: one-time tokens (bootstrapToken, token) and the session-create
// accessToken/refreshToken pair. The live response still carries them; only
// the persisted replay body (24 h, plaintext jsonb) is blanked (§7.1).
var scrubbedFields = []string{"bootstrapToken", "accessToken", "refreshToken", "token"}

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
// + path) with NUL separators.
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
