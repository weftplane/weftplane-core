package controlstream

// Agent client-cert issuance (§5.2 step 4, §5.10): the hub signs
// agent/{cluster-id} client certs (30 d) with the platform intermediate.
// The intermediate arrives via env/Secret (CORE_AGENT_CA_CERT/KEY);
// NewEphemeralAgentCA exists for dev/test only — it dies with the process,
// so every registration would re-bootstrap on restart.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// AgentCA issues agent client certificates.
type AgentCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// LoadAgentCA parses the intermediate cert+key PEM pair.
func LoadAgentCA(certPEM, keyPEM []byte) (*AgentCA, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("controlstream: agent CA cert PEM carries no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("controlstream: parse agent CA cert: %w", err)
	}
	key, err := parseSignerKey(keyPEM)
	if err != nil {
		return nil, err
	}
	return &AgentCA{cert: cert, key: key}, nil
}

func parseSignerKey(keyPEM []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("controlstream: agent CA key PEM carries no key")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("controlstream: parse agent CA key: %w", err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("controlstream: agent CA key is not a signer")
	}
	return s, nil
}

// NewEphemeralAgentCA generates a throwaway intermediate (dev/test).
func NewEphemeralAgentCA() (*AgentCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "weftplane-agent-intermediate"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &AgentCA{cert: cert, key: key}, nil
}

// Certificate exposes the issuing CA cert for TLS ClientCAs pools.
func (ca *AgentCA) Certificate() *x509.Certificate { return ca.cert }

// IssueAgentCert mints a 30 d agent client cert bound to the cluster
// identity. The hub generates the agent's keypair (the §5.2 sketch returns
// only the cert; the key must ride with it for the agent to prove the
// identity). Returns cert PEM, key PEM, the CA bundle the agent pins, and
// the SHA-256 fingerprint recorded in iam.clusters.active_cert_fingerprint.
func (ca *AgentCA) IssueAgentCert(clusterID string, ttl time.Duration) (certPEM, keyPEM, caBundle []byte, fingerprint string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "agent/" + clusterID},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, nil, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, "", err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caBundle = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
	fingerprint = fmt.Sprintf("sha256:%x", sha256.Sum256(der))
	return certPEM, keyPEM, caBundle, fingerprint, nil
}
