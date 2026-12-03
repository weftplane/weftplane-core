package core

// Internal-channel caller pin (§3.3): "mTLS with the caller pinned to
// sa/gate" is encoded, not assumed — CA-bundle verification alone accepts
// any certificate the client CA signed.

import (
	"net/http"
)

// RequireClientIdentity wraps an internal-channel handler: the verified
// peer certificate's CommonName must match the expected identity — the
// chart-issued sa/gate cert uses CN sa/gate. Wire it over a
// RequireAndVerifyClientCert listener — VerifiedChains is the proof of
// verification, so a non-verifying or plaintext listener rejects
// everything (fail closed).
func RequireClientIdentity(expected string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified := r.TLS != nil &&
			len(r.TLS.PeerCertificates) > 0 &&
			len(r.TLS.VerifiedChains) > 0
		if !verified || r.TLS.PeerCertificates[0].Subject.CommonName != expected {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"client-identity-required","title":"Verified sa/gate client certificate required","status":401}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}
