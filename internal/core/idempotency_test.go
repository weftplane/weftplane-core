package core

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/weftplane/weftplane-core/internal/store"
)

type fakeIdem struct {
	claim     func(context.Context, []byte, []byte) (*store.Replay, error)
	completed []struct {
		key    []byte
		status int
		body   []byte
	}
}

func (f *fakeIdem) ClaimIdempotent(_ context.Context, key, req []byte) (*store.Replay, error) {
	return f.claim(context.Background(), key, req)
}

func (f *fakeIdem) CompleteIdempotent(_ context.Context, key []byte, status int, body []byte) error {
	f.completed = append(f.completed, struct {
		key    []byte
		status int
		body   []byte
	}{key, status, body})
	return nil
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
