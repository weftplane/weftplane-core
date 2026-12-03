package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	tok, err := s.Mint("018f-usr", "user", "sess-1", now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify([]VerifyKey{{KID: s.KID, Pub: s.Pub()}}, tok, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "018f-usr" || c.Type != "user" || c.Session != "sess-1" || c.Aud != Audience {
		t.Errorf("claims = %+v", c)
	}
	if c.Expires-c.Issued != int64(AccessTTL.Seconds()) {
		t.Errorf("ttl = %d", c.Expires-c.Issued)
	}
	// Expired, wrong audience (forged payload), wrong key, tampered sig.
	if _, err := Verify([]VerifyKey{{KID: s.KID, Pub: s.Pub()}}, tok, now.Add(2*AccessTTL)); err != ErrInvalidToken {
		t.Errorf("expired: %v", err)
	}
	forged := tok[:len(tok)-64-1] // keep header.payload; re-sign not attempted
	if _, err := Verify([]VerifyKey{{KID: s.KID, Pub: s.Pub()}}, forged+".AAAA", now); err != ErrInvalidToken {
		t.Errorf("garbage sig: %v", err)
	}
	other, _ := NewSigner()
	if _, err := Verify([]VerifyKey{{KID: other.KID, Pub: other.Pub()}}, tok, now); err != ErrInvalidToken {
		t.Errorf("unknown kid: %v", err)
	}
}

func TestJWKSAndPEMRoundTrip(t *testing.T) {
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := JWKS([]VerifyKey{{KID: s.KID, Pub: s.Pub()}})
	if err != nil {
		t.Fatal(err)
	}
	var j struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(doc, &j); err != nil {
		t.Fatal(err)
	}
	if len(j.Keys) != 1 || j.Keys[0]["kty"] != "EC" || j.Keys[0]["crv"] != "P-256" || j.Keys[0]["alg"] != "ES256" {
		t.Errorf("jwks = %s", doc)
	}
	// PEM round-trip: same key verifies a minted token.
	pemBytes, err := s.KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSignerPEM(s.KID, pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok, err := loaded.Mint("sub", "user", "sid", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify([]VerifyKey{{KID: loaded.KID, Pub: loaded.Pub()}}, tok, now); err != nil {
		t.Fatalf("pem round-trip: %v", err)
	}
	if _, err := LoadSignerPEM("k", []byte("not pem")); err == nil {
		t.Error("accepted non-PEM key")
	}
}

func TestJWKSFixedWidthCoordinates(t *testing.T) {
	// X=Y=1 forces minimal-width big.Int.Bytes() output; the JWK must still
	// carry exactly 32-byte coordinates (RFC 7518 §6.2.1.2).
	k := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	doc, err := JWKS([]VerifyKey{{KID: "t", Pub: k}})
	if err != nil {
		t.Fatal(err)
	}
	var j struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(doc, &j); err != nil {
		t.Fatal(err)
	}
	if len(j.Keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(j.Keys))
	}
	x, err := base64.RawURLEncoding.DecodeString(j.Keys[0]["x"])
	if err != nil {
		t.Fatal(err)
	}
	y, err := base64.RawURLEncoding.DecodeString(j.Keys[0]["y"])
	if err != nil {
		t.Fatal(err)
	}
	if len(x) != 32 || len(y) != 32 {
		t.Fatalf("coordinate widths x=%d y=%d, want 32/32", len(x), len(y))
	}
	if x[31] != 1 || y[31] != 1 {
		t.Fatalf("coordinates = %x / %x, want low byte 1", x, y)
	}
}

func TestTokenHashing(t *testing.T) {
	tok, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) < 40 || tok[:4] != "wfp_" {
		t.Errorf("token shape: %q", tok[:min(8, len(tok))])
	}
	if len(hash) != 32 {
		t.Errorf("hash len %d", len(hash))
	}
	if string(TokenHash(tok)) != string(hash) {
		t.Error("TokenHash not deterministic")
	}
	srt, _, err := NewPrefixedToken("wfp_srt_")
	if err != nil {
		t.Fatal(err)
	}
	if len(srt) < 48 || srt[:8] != "wfp_srt_" {
		t.Errorf("refresh token shape: %q", srt[:min(8, len(srt))])
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
