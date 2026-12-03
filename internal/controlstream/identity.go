package controlstream

// Agent peer identity (§5.1): the stream identity is the verified client
// certificate, CommonName agent/{cluster-id} — hub methods only.
// Service identities are refused here by construction: the
// core-v1 service mounts under its own CN pin (RequireClientIdentity).

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// AgentPeer is the authenticated agent identity for one connection.
type AgentPeer struct {
	ClusterID   string
	Fingerprint string
	ExpiresAt   *time.Time
}

type peerKey struct{}

func withAgentPeer(ctx context.Context, p *AgentPeer) context.Context {
	return context.WithValue(ctx, peerKey{}, p)
}

// agentPeerFrom returns the connection's agent identity, or nil when the
// handler was reached without one (plaintext listener, unverified cert).
func agentPeerFrom(ctx context.Context) *AgentPeer {
	p, _ := ctx.Value(peerKey{}).(*AgentPeer)
	return p
}

// agentPeer extracts the verified agent identity from the request's TLS
// state. Fail closed: no TLS, no verified chain, or a CN outside the
// agent class is a refusal — the pin's proof is the verified chain.
func agentPeer(r *http.Request) (*AgentPeer, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return nil, errors.New("verified agent/{cluster-id} client certificate required")
	}
	cert := r.TLS.PeerCertificates[0]
	if !strings.HasPrefix(cert.Subject.CommonName, "agent/") {
		return nil, errors.New("identity is not an agent-class principal")
	}
	id := strings.TrimPrefix(cert.Subject.CommonName, "agent/")
	if id == "" {
		return nil, errors.New("agent identity carries no cluster id")
	}
	p := &AgentPeer{ClusterID: id, Fingerprint: peerCertFingerprint(cert)}
	if !cert.NotAfter.IsZero() {
		t := cert.NotAfter
		p.ExpiresAt = &t
	}
	return p, nil
}
