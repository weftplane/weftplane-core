package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/weftplane/weftplane-core/internal/store"
)

type fakeIdem struct {
	claim     func(context.Context, []byte, []byte) (*store.Replay, error)
	completed []struct {
		key         []byte
		status      int
		body        []byte
		contentType string
	}
	released    [][]byte
	completeErr error
	releaseErr  error
}

func (f *fakeIdem) ClaimIdempotent(_ context.Context, key, req []byte) (*store.Replay, error) {
	return f.claim(context.Background(), key, req)
}

func (f *fakeIdem) CompleteIdempotent(_ context.Context, key []byte, status int, body []byte, contentType string) error {
	if f.completeErr != nil {
		return f.completeErr
	}
	f.completed = append(f.completed, struct {
		key         []byte
		status      int
		body        []byte
		contentType string
	}{key, status, body, contentType})
	return nil
}

func (f *fakeIdem) ReleaseIdempotent(_ context.Context, key []byte) error {
	f.released = append(f.released, append([]byte(nil), key...))
	return f.releaseErr
}

func idemServer(t *testing.T, f *fakeIdem) *Server {
	t.Helper()
	ts, err := NewSignerForTest()
	if err != nil {
		t.Fatal(err)
	}
	return &Server{signer: ts.signer, keys: ts.keys, idem: f}
}

func TestIdempotentReplaysStoredResult(t *testing.T) {
	f := &fakeIdem{claim: func(context.Context, []byte, []byte) (*store.Replay, error) { return nil, nil }}
	s := idemServer(t, f)
	handler := s.idempotent(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"abc"}`))
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/workspaces", bytes.NewReader([]byte(`{"name":"a"}`)))
	req.Header.Set("Idempotency-Key", "k1")
	handler(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first call: %d", rec.Code)
	}
	if len(f.completed) != 1 || f.completed[0].status != http.StatusCreated {
		t.Fatalf("completion not recorded: %+v", f.completed)
	}

	// Same key now replays the stored result without running the handler.
	replay := &store.Replay{Status: http.StatusCreated, Body: []byte(`{"id":"abc"}`)}
	f.claim = func(context.Context, []byte, []byte) (*store.Replay, error) { return replay, nil }
	ran := false
	handler = s.idempotent(func(http.ResponseWriter, *http.Request) { ran = true })
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/workspaces", bytes.NewReader([]byte(`{"name":"a"}`)))
	req.Header.Set("Idempotency-Key", "k1")
	handler(rec, req)
	if ran {
		t.Error("handler ran on replay")
	}
	if rec.Code != http.StatusCreated || rec.Body.String() != `{"id":"abc"}` {
		t.Errorf("replay: %d %s", rec.Code, rec.Body.String())
	}
}

func TestIdempotentKeyReuseAndInFlight(t *testing.T) {
	f := &fakeIdem{claim: func(context.Context, []byte, []byte) (*store.Replay, error) {
		return nil, store.ErrKeyReuse
	}}
	s := idemServer(t, f)
	handler := s.idempotent(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/x", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Idempotency-Key", "k")
	handler(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("key reuse: %d", rec.Code)
	}

	f.claim = func(context.Context, []byte, []byte) (*store.Replay, error) { return nil, store.ErrInFlight }
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/x", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Idempotency-Key", "k")
	handler(rec, req)
	if rec.Code != http.StatusConflict {
		t.Errorf("in flight: %d", rec.Code)
	}
}

func TestIdempotentSkipsSafeAndKeyless(t *testing.T) {
	f := &fakeIdem{claim: func(context.Context, []byte, []byte) (*store.Replay, error) {
		t.Fatal("claim called")
		return nil, nil
	}}
	s := idemServer(t, f)
	handler := s.idempotent(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/x", nil))
	req := httptest.NewRequest(http.MethodPost, "/v1/x", nil) // no key header
	handler(httptest.NewRecorder(), req)
}

// TestIdempotentSettlesEmptyBodyError covers the defensive settle for a
// non-2xx empty body: the row settles 500/"null" instead of wedging in
// flight, and a retry replays the 500 status-only rather than 409.
func TestIdempotentSettlesEmptyBodyError(t *testing.T) {
	st := f4Store(t)
	s := &Server{st: st, idem: st}
	key := "empty-err-" + store.UUIDv7()
	path := "/v1/idem-test-empty-error"
	handler := s.idempotent(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set("Idempotency-Key", key)
	handler(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("first call: %d", rec.Code)
	}

	h := idempotencyScope(key, "", http.MethodPost, path)
	var status int
	var body string
	if err := st.Pool.QueryRow(context.Background(),
		`select response_status, response_body::text from iam.idempotency_keys where key_hash = $1`, h[:]).
		Scan(&status, &body); err != nil {
		t.Fatalf("idempotency row: %v", err)
	}
	if status != http.StatusInternalServerError || body != "null" {
		t.Errorf("settled row = %d/%q, want 500/null", status, body)
	}

	ran := false
	replay := s.idempotent(func(http.ResponseWriter, *http.Request) { ran = true })
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set("Idempotency-Key", key)
	replay(rec, req)
	if ran {
		t.Error("handler ran on replay")
	}
	if rec.Code != http.StatusInternalServerError || rec.Body.Len() != 0 {
		t.Errorf("replay = %d body %q, want 500 with no body", rec.Code, rec.Body.String())
	}
}

// TestIdempotentReplaysStoredNullStatusOnly proves a settled "null" body at
// a non-204 status replays status-only: the marker is not response content.
func TestIdempotentReplaysStoredNullStatusOnly(t *testing.T) {
	st := f4Store(t)
	s := &Server{st: st, idem: st}
	key := "null-body-" + store.UUIDv7()
	path := "/v1/idem-test-null-body"
	h := idempotencyScope(key, "", http.MethodPost, path)
	reqHash := sha256.Sum256(nil)
	if _, err := st.Pool.Exec(context.Background(), `
		insert into iam.idempotency_keys (key_hash, request_hash, response_status, response_body, expires_at)
		values ($1, $2, 200, 'null'::jsonb, now() + interval '1 hour')`,
		h[:], reqHash[:]); err != nil {
		t.Fatalf("seed row: %v", err)
	}

	ran := false
	handler := s.idempotent(func(http.ResponseWriter, *http.Request) { ran = true })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set("Idempotency-Key", key)
	handler(rec, req)
	if ran {
		t.Error("handler ran on replay")
	}
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("replay = %d body %q, want 200 with no body", rec.Code, rec.Body.String())
	}
}

func TestIdempotencyScopeSeparation(t *testing.T) {
	a := idempotencyScope("k", "u1", "POST", "/v1/x")
	b := idempotencyScope("k1", "u", "POST", "/v1/x") // concatenation ambiguity guard
	if a == b {
		t.Error("NUL separation not applied")
	}
	if a != idempotencyScope("k", "u1", "POST", "/v1/x") {
		t.Error("scope not deterministic")
	}
}
