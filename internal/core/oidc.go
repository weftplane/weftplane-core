package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// OIDCVerifier is Core as a pure relying party (§6.1): ID tokens are
// accepted only at session creation, verified against the IdP's JWKS —
// cached for a ttl and refreshed at most once per ttl: an unknown kid or
// a past-TTL cache triggers the next cycle (§7.1 line: "JWKS cached,
// refresh-on-unknown-kid"; gating per MED-1, see the comment near key).
type OIDCVerifier struct {
	Issuer   string // expected iss
	Audience string // expected aud (client id)

	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	jwksURI string
	keys    map[string]verifiedKey
	fetched time.Time
	ttl     time.Duration
}

type verifiedKey struct {
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

// IDClaims are the session-creation inputs (§6.1 step 2).
type IDClaims struct {
	Issuer  string
	Subject string
	Email   *string
	Name    *string
	Groups  []string
}

var ErrIDToken = errors.New("oidc: invalid id token")

func NewOIDCVerifier(issuer, audience string, client *http.Client) *OIDCVerifier {
	if client == nil {
		client = http.DefaultClient
	}
	return &OIDCVerifier{Issuer: issuer, Audience: audience, client: client, now: time.Now, ttl: 5 * time.Minute}
}

// Verify parses, fetches the verification key if needed, checks the
// signature and the iss/aud/exp claims, and returns the session inputs.
func (v *OIDCVerifier) Verify(ctx context.Context, token string) (IDClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return IDClaims{}, ErrIDToken
	}
	var h struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &h) != nil {
		return IDClaims{}, ErrIDToken
	}
	if h.Alg != "RS256" && h.Alg != "ES256" {
		return IDClaims{}, fmt.Errorf("%w: alg %q", ErrIDToken, h.Alg)
	}
	key, err := v.key(ctx, h.KID)
	if err != nil {
		return IDClaims{}, err
	}
	if key.alg != h.Alg {
		return IDClaims{}, fmt.Errorf("%w: alg/kid mismatch", ErrIDToken)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return IDClaims{}, ErrIDToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch k := key; {
	case k.rsa != nil:
		if err := rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, digest[:], sig); err != nil {
			return IDClaims{}, ErrIDToken
		}
	case k.ec != nil:
		r, s := new(big.Int).SetBytes(sig[:len(sig)/2]), new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(k.ec, digest[:], r, s) {
			return IDClaims{}, ErrIDToken
		}
	default:
		return IDClaims{}, ErrIDToken
	}

	var c struct {
		Issuer   string   `json:"iss"`
		Subject  string   `json:"sub"`
		Audience any      `json:"aud"`
		Expires  int64    `json:"exp"`
		Email    *string  `json:"email"`
		Name     *string  `json:"name"`
		Groups   []string `json:"groups"`
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(pb, &c) != nil {
		return IDClaims{}, ErrIDToken
	}
	if c.Issuer != v.Issuer || !v.audContains(c.Audience) || c.Subject == "" ||
		v.now().Unix() >= c.Expires {
		return IDClaims{}, ErrIDToken
	}
	return IDClaims{Issuer: c.Issuer, Subject: c.Subject, Email: c.Email, Name: c.Name, Groups: c.Groups}, nil
}

func (v *OIDCVerifier) audContains(aud any) bool {
	switch a := aud.(type) {
	case string:
		return a == v.Audience
	case []any:
		for _, m := range a {
			if s, ok := m.(string); ok && s == v.Audience {
				return true
			}
		}
	}
	return false
}

// Refresh gating (sec-sweep MED-1, TTL-cycle design): a garbage kid must
// not drive a discovery+JWKS fetch per request — that was line-rate
// unauthenticated CPU plus Core→IdP egress, serialized under the verifier
// mutex. Refresh cycles are gated on cache staleness rather than any
// attacker-resettable timestamp: while the cache is fresh, a kid absent
// from it is refused without a fetch, and one full ttl must pass before
// the next cycle no matter whose request asks for it. A failed refresh
// consumes the cycle too (the old keys keep verifying, "degraded-fresh"),
// so a failing IdP cannot be probed at line rate through a known kid
// either. Cost: a key published mid-cycle is picked up at the next
// boundary, at most one ttl late — the old key remains valid verification
// material until then (runbook note in docs §7.2). Distinct junk kids
// allocate no state at all, so no cap is needed.

// key returns the verification key, running at most one refresh cycle
// per cache TTL: an unknown kid or a past-TTL cache triggers the next
// cycle; everything inside a fresh cycle is served from the cache alone.
func (v *OIDCVerifier) key(ctx context.Context, kid string) (verifiedKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok {
		if v.now().Before(v.fetched.Add(v.ttl)) {
			return k, nil
		}
	} else if v.now().Before(v.fetched.Add(v.ttl)) {
		// Kid absent from a fresh cache: refused without a fetch — a
		// garbage-kid spray can neither drive Core→IdP egress nor consume
		// any per-attempt budget.
		return verifiedKey{}, fmt.Errorf("%w: unknown kid", ErrIDToken)
	}
	if err := v.refreshLocked(ctx); err != nil {
		if v.keys == nil {
			return verifiedKey{}, err
		}
		// The cycle is consumed even on failure: the old keys stay
		// authoritative until the next TTL boundary, so neither a failing
		// IdP nor a sustained kid spray can be probed at line rate.
		v.fetched = v.now()
		if k, ok := v.keys[kid]; ok {
			return k, nil // stale cache beats a failed refetch
		}
		return verifiedKey{}, err
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return verifiedKey{}, fmt.Errorf("%w: unknown kid", ErrIDToken)
}

func (v *OIDCVerifier) refreshLocked(ctx context.Context) error {
	if v.jwksURI == "" {
		if err := v.discoverLocked(ctx); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURI, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("oidc: jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc: jwks fetch: status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			KID string `json:"kid"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
			X   string `json:"x"`
			Y   string `json:"y"`
			Crv string `json:"crv"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return fmt.Errorf("oidc: jwks decode: %w", err)
	}
	keys := map[string]verifiedKey{}
	for _, k := range doc.Keys {
		switch k.Kty {
		case "RSA":
			n, err1 := base64.RawURLEncoding.DecodeString(k.N)
			e, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(e) > 8 {
				continue
			}
			exp := uint64(0)
			for _, b := range e {
				exp = exp<<8 | uint64(b)
			}
			eb := make([]byte, 8)
			binary.BigEndian.PutUint64(eb, exp)
			keys[k.KID] = verifiedKey{alg: "RS256", rsa: &rsa.PublicKey{
				N: new(big.Int).SetBytes(n), E: int(binary.BigEndian.Uint64(eb)),
			}}
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			x, err1 := base64.RawURLEncoding.DecodeString(k.X)
			y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil {
				continue
			}
			keys[k.KID] = verifiedKey{alg: "ES256", ec: &ecdsa.PublicKey{
				Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y),
			}}
		}
	}
	v.keys = keys
	v.fetched = v.now()
	return nil
}

func (v *OIDCVerifier) discoverLocked(ctx context.Context) error {
	url := strings.TrimSuffix(v.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("oidc: discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc: discovery: status %d", resp.StatusCode)
	}
	var doc struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil || doc.JWKSURI == "" {
		return errors.New("oidc: discovery: jwks_uri missing")
	}
	v.jwksURI = doc.JWKSURI
	return nil
}

// StartBackground runs the post-GA JWKS refresher: fetch pacing is fully
// decoupled from the request path, one cycle per ttl. A failed cycle
// consumes the boundary (stale keys keep verifying) and the next tick
// retries; request-path Verify calls still obey the same TTL gate.
func (v *OIDCVerifier) StartBackground(ctx context.Context) {
	if v == nil || v.Issuer == "" {
		return
	}
	go func() {
		t := time.NewTicker(v.ttl)
		defer t.Stop()
		v.backgroundCycle(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				v.backgroundCycle(ctx)
			}
		}
	}()
}

func (v *OIDCVerifier) backgroundCycle(ctx context.Context) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fetched.Add(v.ttl).After(v.now()) && len(v.keys) > 0 {
		return
	}
	if err := v.refreshLocked(c); err != nil {
		v.fetched = v.now()
		return
	}
}
