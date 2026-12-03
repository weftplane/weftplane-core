package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestIDEchoAndGenerate(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := Middleware("/v1/auth/", "/v1/audit", "/v1/whoami")

	req := httptest.NewRequest(http.MethodGet, "/v1/workspaces", nil)
	req.Header.Set("X-Request-Id", "req_client-echo.1")
	rec := httptest.NewRecorder()
	mw(handler).ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Request-Id"); got != "req_client-echo.1" {
		t.Errorf("echo: %q", got)
	}

	rec = httptest.NewRecorder()
	mw(handler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/workspaces", nil))
	if got := rec.Header().Get("X-Request-Id"); !strings.HasPrefix(got, "req_") || len(got) < 10 {
		t.Errorf("generated: %q", got)
	}

	// Control characters and overlong values are not echoed.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("X-Request-Id", "bad\nid")
	mw(handler).ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Request-Id"); strings.Contains(got, "\n") {
		t.Errorf("unsanitized echo: %q", got)
	}
}

func TestSecurityHeadersAndCacheControl(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	mw := Middleware("/v1/auth/", "/v1/audit", "/v1/whoami")

	check := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mw(handler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	for _, path := range []string{"/v1/auth/sessions", "/v1/audit", "/v1/whoami", "/v1/audit/verify"} {
		if got := check(path).Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s cache-control = %q", path, got)
		}
	}
	if got := check("/v1/workspaces").Header().Get("Cache-Control"); got != "" {
		t.Errorf("plain path cache-control = %q", got)
	}
	rec := check("/v1/workspaces")
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Referrer-Policy") != "no-referrer" ||
		rec.Header().Get("Content-Security-Policy") != "default-src 'none'" {
		t.Errorf("security headers: %v", rec.Header())
	}
}

func TestWriteProblemShape(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteProblem(w, r, Problem{
			Type: "policy-denied", Title: "Policy pre-check denied", Status: 422,
			Detail: "blocked", RuleIDs: []string{"gate.signing.require-cosign"},
		})
	})
	mw := Middleware()
	rec := httptest.NewRecorder()
	mw(handler).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/x", nil))

	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("content-type %q", ct)
	}
	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Type != ProblemBase+"policy-denied" || p.Status != 422 || p.RequestID == "" ||
		len(p.RuleIDs) != 1 {
		t.Errorf("problem = %s", rec.Body.String())
	}
}

func TestRecover(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})
	mw := Middleware()
	rec := httptest.NewRecorder()
	mw(Recover(nil)(handler)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), ProblemBase+"internal") {
		t.Errorf("body %q", rec.Body.String())
	}
}
