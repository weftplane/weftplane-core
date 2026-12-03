package spoke

import (
	"context"
	"encoding/json"
	"net/http"
)

// Gate is the C5 eval client (design-gate §6.2). Pre-checks are advisory by
// contract: a deny is fast-feedback UX (Core skips the doomed write), and
// unavailability never blocks the CR write — Gate's validating webhook is
// the sole authoritative enforcement.
type Gate struct {
	c *client
}

// NewGate builds the client over the C5 base URL.
func NewGate(base string) (*Gate, error) {
	c, err := newClient(base)
	if err != nil {
		return nil, err
	}
	return &Gate{c: c}, nil
}

// NewGateTransport builds the client over an explicit transport (the
// verified-peer mTLS channel when the deployment configures one); nil
// keeps the plain default. Both the eval API and the approval surface
// share Gate's 9443, so they share this transport.
func NewGateTransport(base string, hc *http.Client) (*Gate, error) {
	if hc == nil {
		return NewGate(base)
	}
	c, err := newClient(base)
	if err != nil {
		return nil, err
	}
	c.hc = hc
	return &Gate{c: c}, nil
}

// Eval points (design-gate §4.1 eval_point; the advisory set per §6.5).
const (
	EvalPublish        = "publish"
	EvalPromotion      = "promotion"
	EvalDeployPrecheck = "deploy-precheck"
	EvalFleetPreflight = "fleet-preflight"
	OperationCreate    = "CREATE"
	OperationUpdate    = "UPDATE"
)

// EvalRequest is the advisory eval input: the subject and the
// Registry-recorded facts. Gate re-runs its own verification regardless
// (§5.8) — Core forwards what it has, never a verdict.
type EvalRequest struct {
	EvalPoint  string          `json:"evalPoint"`
	RequestID  string          `json:"requestId"`
	Username   string          `json:"username"`
	Kind       string          `json:"kind"`
	Namespace  string          `json:"namespace"`
	Name       string          `json:"name"`
	Workspace  string          `json:"workspace"`
	SpecDigest string          `json:"specDigest,omitempty"`
	Repo       string          `json:"repo,omitempty"`
	Digest     string          `json:"digest,omitempty"`
	Object     json.RawMessage `json:"object,omitempty"`
	Operation  string          `json:"operation,omitempty"`
}

// EvalResult is the §6.2 eval contract {decision, decisionId, ruleIds}.
type EvalResult struct {
	Decision      string   `json:"decision"`
	DecisionID    string   `json:"decisionId"`
	RuleIDs       []string `json:"ruleIds"`
	PolicySetHash string   `json:"policySetHash"`
	Message       string   `json:"message,omitempty"`
}

// Eval consults the advisory eval API.
func (g *Gate) Eval(ctx context.Context, cx Context, req EvalRequest) (*EvalResult, error) {
	var out EvalResult
	if err := g.c.post(ctx, cx, "/v1/eval", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
