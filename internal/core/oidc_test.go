package core

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// mintIDToken builds an RS256 ID token like a Dex-style IdP would.
func mintIDToken(t *testing.T, key *rsa.PrivateKey, kid string, header, claims map[string]any) string {
	t.Helper()
	must := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	if header == nil {
		header = map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid}
	}
	signing := must(header) + "." + must(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func b64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestOIDCVerifierRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := "idp-key-1"

	// Discovery + JWKS served by a fake IdP.
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"jwks_uri": %q}`, "http://"+r.Host+"/jwks")
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
				"n": b64URL(key.N.Bytes()),
				"e": b64URL(big.NewInt(int64(key.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	v := NewOIDCVerifier(idp.URL, "weftplane-cli", idp.Client())
	now := time.Now()
	tok := mintIDToken(t, key, kid, nil, map[string]any{
		"iss": idp.URL, "sub": "user-7", "aud": "weftplane-cli",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
		"email": "dev@example.com", "name": "Dev One", "groups": []string{"platform-eng"},
	})
	claims, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.Subject != "user-7" || claims.Email == nil || *claims.Email != "dev@example.com" ||
		len(claims.Groups) != 1 {
		t.Errorf("claims = %+v", claims)
	}

	// Refresh-on-unknown-kid: a second key appears server-side; verify still
	// succeeds without any restart.
	key2, _ := rsa.GenerateKey(rand.Reader, 2048)
	// (The fake IdP still serves only kid-1; unknown kid with a working JWKS
	// endpoint must fail with unknown-kid, not a network error.)
	tok2 := mintIDToken(t, key2, "kid-2", nil, map[string]any{
		"iss": idp.URL, "sub": "x", "aud": "weftplane-cli", "exp": now.Add(time.Hour).Unix(),
	})
	if _, err := v.Verify(context.Background(), tok2); err == nil {
		t.Error("unknown kid accepted")
	}

	// Wrong audience, expired, wrong issuer, tampered payload: all reject.
	bad := []string{
		mintIDToken(t, key, kid, nil, map[string]any{
			"iss": idp.URL, "sub": "u", "aud": "other", "exp": now.Add(time.Hour).Unix(),
		}),
		mintIDToken(t, key, kid, nil, map[string]any{
			"iss": idp.URL, "sub": "u", "aud": "weftplane-cli", "exp": now.Add(-time.Hour).Unix(),
		}),
		mintIDToken(t, key, kid, nil, map[string]any{
			"iss": "https://evil.example", "sub": "u", "aud": "weftplane-cli", "exp": now.Add(time.Hour).Unix(),
		}),
	}
	for i, tk := range bad {
		if _, err := v.Verify(context.Background(), tk); err == nil {
			t.Errorf("bad token %d accepted", i)
		}
	}
	if _, err := v.Verify(context.Background(), tok[:len(tok)-4]+"AAAA"); err == nil {
		t.Error("tampered signature accepted")
	}
}

func TestOIDCVerifierUnknownIssuerUnreachable(t *testing.T) {
	v := NewOIDCVerifier("http://127.0.0.1:1", "aud", &http.Client{Timeout: time.Second})
	_, err := v.Verify(context.Background(), "x.y.z")
	if err == nil || !strings.Contains(err.Error(), "oidc") {
		t.Errorf("err = %v", err)
	}
}

// TestOIDCRefetchTTLCycle pins the MED-1 TTL-cycle refresh gate: a
// garbage kid buys no fetch while the cache is fresh and at most one
// fetch per TTL boundary afterwards; a failed refresh consumes the cycle
// (the stale key keeps verifying, and hammering cannot re-arm the fetch
// — the aggregate-cap pin is structurally gone); a key published
// mid-cycle lands at the next boundary.
func TestOIDCRefetchTTLCycle(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const knownKid = "idp-key-1"
	var fetches, fails atomic.Int64
	healthy := atomic.Bool{}
	healthy.Store(true)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"jwks_uri": %q}`, "http://"+r.Host+"/jwks")
		case "/jwks":
			fetches.Add(1)
			if !healthy.Load() {
				fails.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": knownKid, "alg": "RS256", "use": "sig",
				"n": b64URL(key.N.Bytes()),
				"e": b64URL(big.NewInt(int64(key.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	v := NewOIDCVerifier(idp.URL, "weftplane-cli", idp.Client())
	clock := time.Unix(1_700_000_000, 0)
	v.now = func() time.Time { return clock }

	ghost := func(kid string) string {
		return mintIDToken(t, key, kid, nil, map[string]any{
			"iss": idp.URL, "sub": "u", "aud": "weftplane-cli",
			"exp": clock.Add(time.Hour).Unix(),
		})
	}
	good := func() string {
		return mintIDToken(t, key, knownKid, nil, map[string]any{
			"iss": idp.URL, "sub": "u", "aud": "weftplane-cli",
			"exp": clock.Add(time.Hour).Unix(),
		})
	}
	expectUnknown := func(tok string, wantFetches int64, phase string) {
		t.Helper()
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Fatalf("%s: unknown kid accepted", phase)
		}
		if got := fetches.Load(); got != wantFetches {
			t.Fatalf("%s: jwks fetches = %d, want %d", phase, got, wantFetches)
		}
	}

	// Boot: the first verify fills the cache with one fetch.
	if _, err := v.Verify(context.Background(), good()); err != nil {
		t.Fatalf("boot verify: %v", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("boot fetches = %d, want 1", got)
	}

	// Garbage kids on a FRESH cache: refused with zero egress — no
	// per-request fetch to buy at any price.
	expectUnknown(ghost("ghost-1"), 1, "fresh-cache refusal")
	expectUnknown(ghost("ghost-2"), 1, "fresh-cache refusal (second)")

	// Past the TTL a garbage kid triggers the cycle (fetch #2), and the
	// fresh window it opens cannot be re-armed by further spray.
	clock = clock.Add(6 * time.Minute)
	expectUnknown(ghost("ghost-3"), 2, "cycle fetch")
	expectUnknown(ghost("ghost-4"), 2, "no re-arm inside the fresh window")

	// A failing IdP past the TTL: the cycle is consumed by the failed
	// fetch and the stale key still verifies (degraded-fresh).
	healthy.Store(false)
	clock = clock.Add(6 * time.Minute)
	if _, err := v.Verify(context.Background(), good()); err != nil {
		t.Fatalf("stale cache after failed refetch: %v", err)
	}
	if fails.Load() != 1 {
		t.Fatalf("failed refetches = %d, want 1", fails.Load())
	}

	// THE PIN: sustained hammering — known kids and garbage kids alike —
	// must not buy a single further fetch until the next TTL boundary.
	afterFailed := fetches.Load()
	for i := 0; i < 5; i++ {
		clock = clock.Add(30 * time.Second)
		if _, err := v.Verify(context.Background(), good()); err != nil {
			t.Fatalf("hammer %d on degraded-fresh cache: %v", i, err)
		}
	}
	expectUnknown(ghost("ghost-5"), afterFailed, "garbage kid on degraded-fresh cache")

	// The IdP recovers: the next boundary delivers — rotation latency is
	// bounded by one ttl after the outage, not by attacker behavior.
	healthy.Store(true)
	clock = clock.Add(6 * time.Minute)
	if _, err := v.Verify(context.Background(), good()); err != nil {
		t.Fatalf("verify after recovery: %v", err)
	}
	if got := fetches.Load(); got != afterFailed+1 {
		t.Fatalf("refetch after recovery: fetches = %d, want %d", got, afterFailed+1)
	}
}

// Until the first successful fetch there are no keys to degrade to, so a
// nil key cache must not consume the cycle on failure: boot retries every
// verify, and a transient outage at first boot cannot wedge verification
// for a full ttl.
func TestOIDCNoKeysRetriesEveryVerify(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var fetches atomic.Int64
	healthy := atomic.Bool{}
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"jwks_uri": %q}`, "http://"+r.Host+"/jwks")
		case "/jwks":
			fetches.Add(1)
			if !healthy.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
				"n": b64URL(key.N.Bytes()),
				"e": b64URL(big.NewInt(int64(key.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	v := NewOIDCVerifier(idp.URL, "weftplane-cli", idp.Client())
	clock := time.Unix(1_700_000_000, 0)
	v.now = func() time.Time { return clock }
	tok := func() string {
		return mintIDToken(t, key, "k1", nil, map[string]any{
			"iss": idp.URL, "sub": "u", "aud": "weftplane-cli",
			"exp": clock.Add(time.Hour).Unix(),
		})
	}

	if _, err := v.Verify(context.Background(), tok()); err == nil {
		t.Fatal("verify must fail while the IdP is down")
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("first verify fetches = %d, want 1", got)
	}
	clock = clock.Add(time.Minute)
	if _, err := v.Verify(context.Background(), tok()); err == nil {
		t.Fatal("verify must still fail while the IdP is down")
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("nil-cache retry fetches = %d, want 2 (no cycle consumption without keys)", got)
	}

	healthy.Store(true)
	if _, err := v.Verify(context.Background(), tok()); err != nil {
		t.Fatalf("verify after IdP recovery: %v", err)
	}
	if got := fetches.Load(); got != 3 {
		t.Fatalf("recovery fetches = %d, want 3", got)
	}
}
