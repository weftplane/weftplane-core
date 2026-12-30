// Package auth issues and verifies Core access JWTs (ES256 per §7.1/§7.2,
// 15 min, aud=weftplane-core) and hashes api/bootstrap/refresh tokens
// (SHA-256 at rest). No authz claims are baked into tokens —
// bindings resolve server-side (deny-by-default cannot be bypassed by
// stale tokens).
package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// ErrInvalidToken is the single failure shape presented to callers — the
// reason never distinguishes tampering from staleness.
var ErrInvalidToken = errors.New("auth: invalid token")

// Signer holds the active ES256 key. Dual-key overlap (§7.2) is a list of
// signers: the first signs, all verify.
type Signer struct {
	KID string
	key *ecdsa.PrivateKey
	pub *ecdsa.PublicKey
}

// Claims is the access-JWT payload (§7.1): sub, typ, sid, iat/exp.
type Claims struct {
	Subject string `json:"sub"`
	Type    string `json:"typ"` // user | service_account
	Session string `json:"sid"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
	Aud     string `json:"aud"`
}

const Audience = "weftplane-core"
const AccessTTL = 15 * time.Minute

// NewSigner generates a fresh P-256 key with a random kid (dev/bootstrap
// path). Production loads via LoadSignerPEM.
func NewSigner() (*Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("auth: keygen: %w", err)
	}
	kid, err := randomToken(12)
	if err != nil {
		return nil, err
	}
	return &Signer{KID: "k-" + kid, key: key, pub: &key.PublicKey}, nil
}

// LoadSignerPEM parses an SEC1/PKCS8 EC PRIVATE KEY PEM.
func LoadSignerPEM(kid string, pemBytes []byte) (*Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("auth: no PEM block in signing key")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return &Signer{KID: kid, key: key, pub: &key.PublicKey}, nil
	}
	any, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("auth: parse signing key: %w", err)
	}
	key, ok := any.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("auth: signing key must be EC P-256")
	}
	return &Signer{KID: kid, key: key, pub: &key.PublicKey}, nil
}

// Mint signs a 15-minute access token.
func (s *Signer) Mint(subject, typ, session string, now time.Time) (string, error) {
	return s.mintTTL(subject, typ, session, now, AccessTTL)
}

func (s *Signer) mintTTL(subject, typ, session string, now time.Time, ttl time.Duration) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": s.KID})
	if err != nil {
		return "", err
	}
	claims := Claims{
		Subject: subject, Type: typ, Session: session,
		Issued: now.UTC().Unix(), Expires: now.UTC().Add(ttl).Unix(), Aud: Audience,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := base64URL(header) + "." + base64URL(payload)
	digest := sha256.Sum256([]byte(signing))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("auth: sign: %w", err)
	}
	return signing + "." + base64URL(rawSignature(sig)), nil
}

// SignJWS signs arbitrary claims as a compact ES256 JWS with the active kid.
func (s *Signer) SignJWS(claims any) (string, error) {
	if s == nil || s.key == nil || s.KID == "" {
		return "", errors.New("auth: signer unavailable")
	}
	header, err := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": s.KID})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := base64URL(header) + "." + base64URL(payload)
	digest := sha256.Sum256([]byte(signing))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("auth: sign: %w", err)
	}
	return signing + "." + base64URL(rawSignature(sig)), nil
}

// Verify checks alg/kid, signature, audience and expiry; returns claims.
func Verify(keysets []VerifyKey, token string, now time.Time) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[2] == "" {
		return Claims{}, ErrInvalidToken
	}
	var h struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	if err := json.Unmarshal(hb, &h); err != nil || h.Alg != "ES256" {
		return Claims{}, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return Claims{}, ErrInvalidToken
	}
	found := false
	for _, k := range keysets {
		if k.KID != h.KID {
			continue
		}
		found = true
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if !ecdsa.Verify(k.Pub, digest[:], r, s) {
			return Claims{}, ErrInvalidToken
		}
	}
	if !found {
		return Claims{}, ErrInvalidToken
	}
	var c Claims
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(pb, &c) != nil {
		return Claims{}, ErrInvalidToken
	}
	if c.Aud != Audience || now.UTC().Unix() >= c.Expires {
		return Claims{}, ErrInvalidToken
	}
	return c, nil
}

// VerifyKey is one acceptable verification key (kid → public half).
type VerifyKey struct {
	KID string
	Pub *ecdsa.PublicKey
}

// Pub renders the public half for the verify-key list.
func (s *Signer) Pub() *ecdsa.PublicKey { return s.pub }

// JWKS renders the RFC 7517 document for /.well-known/jwks.json (§7.2).
func JWKS(signers []VerifyKey) ([]byte, error) {
	keys := make([]map[string]string, 0, len(signers))
	for _, k := range signers {
		keys = append(keys, map[string]string{
			"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
			"kid": k.KID,
			// Fixed-width per RFC 7518 §6.2.1.2: big.Int.Bytes strips leading
			// zeros and would emit a malformed JWK when a coordinate is < 32 bytes.
			"x": base64URL(fixedWidth(k.Pub.X)),
			"y": base64URL(fixedWidth(k.Pub.Y)),
		})
	}
	return json.Marshal(map[string]any{"keys": keys})
}

// KeyPEM exports the private half (dev/test only; production keeps keys in
// a K8s Secret).
func (s *Signer) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(s.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// NewToken returns a new opaque wfp_-prefixed token and its SHA-256 hash
// (the only form stored).
func NewToken() (token string, hash []byte, err error) {
	return NewPrefixedToken("wfp_")
}

// NewPrefixedToken returns a random opaque token under the given prefix —
// wfp_ for api tokens, wfp_srt_ for refresh tokens (§7.1) — plus its
// SHA-256 hash. The prefix is what the authn middleware dispatches on and
// the only thing logged (§831).
func NewPrefixedToken(prefix string) (token string, hash []byte, err error) {
	suffix, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	token = prefix + suffix
	return token, TokenHash(token), nil
}

// TokenHash is the at-rest form for api/refresh/bootstrap/agent tokens.
func TokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func base64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// fixedWidth renders a P-256 coordinate as exactly 32 big-endian bytes.
func fixedWidth(n *big.Int) []byte {
	out := make([]byte, 32)
	n.FillBytes(out)
	return out
}

// rawSignature converts SignASN1's DER to the fixed 64-byte r||s JOSE form.
func rawSignature(der []byte) []byte {
	var pair struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &pair); err != nil {
		return make([]byte, 64) // unreachable: DER came from SignASN1
	}
	out := make([]byte, 64)
	pair.R.FillBytes(out[:32])
	pair.S.FillBytes(out[32:])
	return out
}
