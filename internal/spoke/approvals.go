package spoke

// C6 approval proxy client (design-gate §5.6): Core is Gate's only
// consumer — it proxies GET /v1/approvals and POST
// /v1/approvals/{id}/decision (design-core §5.2) onto Gate's
// ApprovalService ConnectRPC. The forwarded context rides every call; the
// deciding principal is Core-minted into X-Weftplane-Actor-Id and never a
// request field — Gate re-verifies it at decide time.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-core/internal/gatev1"
	"github.com/weftplane/weftplane-core/internal/gatev1/gatev1connect"
)

// MTLSClient builds a verified-peer outbound transport (Gate and Fleet
// channels): the client certificate authenticates Core, caPEM pins the
// server's chain. All-empty returns nil (keep the caller's plain
// transport — dev posture); a partial pair is a config error, never a
// silent downgrade.
func MTLSClient(certPEM, keyPEM, caPEM []byte) (*http.Client, error) {
	if len(certPEM) == 0 && len(keyPEM) == 0 && len(caPEM) == 0 {
		return nil, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(certPEM) > 0 || len(keyPEM) > 0 {
		if len(certPEM) == 0 || len(keyPEM) == 0 {
			return nil, errors.New("spoke: mTLS client cert and key must be configured together")
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("spoke: mTLS client keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("spoke: CA bundle carries no PEM certificates")
		}
		cfg.RootCAs = pool
	}
	// Neither partial shape is a downgrade, but both are almost certainly
	// config drift — say so at startup rather than silently half-pinning.
	if len(caPEM) > 0 && len(certPEM) == 0 {
		slog.Warn("CA pinned without a client cert: Core authenticates anonymously over verified-server TLS")
	}
	if len(certPEM) > 0 && len(caPEM) == 0 {
		slog.Warn("client cert configured without a CA: the server chain verifies against system roots only")
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}, nil
}

// Approvals is the C6 proxy client over the ApprovalService ConnectRPC.
type Approvals struct {
	c gatev1connect.ApprovalServiceClient
}

// NewApprovals builds the client over base (Gate's 9443 surface) and an
// optional transport; nil keeps Go's default (plain or system-roots TLS).
func NewApprovals(base string, hc *http.Client) (*Approvals, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &Approvals{c: gatev1connect.NewApprovalServiceClient(hc, base)}, nil
}

func call[T any](cx Context, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	cx.set(req.Header())
	return req
}

// List consults the §5.6 inbox. The workspace filter is Core-resolved
// tenancy — the caller's query never names it on the wire.
func (a *Approvals) List(ctx context.Context, cx Context, in *gatev1.ListApprovalsRequest) (*gatev1.ListApprovalsResponse, error) {
	res, err := a.c.ListApprovals(ctx, call(cx, in))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// Get fetches one approval. Server-side only: the decide flow's snapshot
// and tenancy anchor; no public route forwards it.
func (a *Approvals) Get(ctx context.Context, cx Context, in *gatev1.GetApprovalRequest) (*gatev1.Approval, error) {
	res, err := a.c.GetApproval(ctx, call(cx, in))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// Decide records one decision. The principal arrives only via the
// forwarded-context header minted from the authenticated session — a body
// principal would let any 9443 caller decide as anyone.
func (a *Approvals) Decide(ctx context.Context, cx Context, in *gatev1.DecideApprovalRequest) (*gatev1.Approval, error) {
	res, err := a.c.DecideApproval(ctx, call(cx, in))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
