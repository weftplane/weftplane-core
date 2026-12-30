package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var auditBundleHashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// GateDecisionFrameVerifier is Core's fail-closed hub verifier for relayed
// per-cluster Gate decision frames (§5.8). The per-cluster profile's
// signature format is still deferred upstream, so this verifies the frozen
// forwarding envelope shape: a JSON object carrying a non-empty decisionId
// and an allow/deny decision plus a well-formed sha256 bundle hash. Semantic
// policy-bundle re-verification remains the management-Gate profile's job.
type GateDecisionFrameVerifier struct{}

// NewGateDecisionFrameVerifier returns the production verifier wired into the
// control-stream hub.
func NewGateDecisionFrameVerifier() GateDecisionFrameVerifier {
	return GateDecisionFrameVerifier{}
}

// VerifyAuditForward implements controlstream.AuditForwardVerifier.
func (GateDecisionFrameVerifier) VerifyAuditForward(_ context.Context, clusterID string, frame []byte, bundleHash string) error {
	if clusterID == "" {
		return errors.New("audit forward: missing cluster id")
	}
	if !auditBundleHashPattern.MatchString(bundleHash) {
		return fmt.Errorf("audit forward: bundle hash %q must be sha256:<64 hex>", bundleHash)
	}
	dec := json.NewDecoder(bytes.NewReader(frame))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return errors.New("audit forward: decision frame is not a JSON object")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("audit forward: trailing data after decision frame")
	}
	id, _ := doc["decisionId"].(string)
	if strings.TrimSpace(id) == "" {
		return errors.New("audit forward: decisionId is required")
	}
	decision, _ := doc["decision"].(string)
	if decision != "allow" && decision != "deny" {
		return errors.New("audit forward: decision must be allow or deny")
	}
	return nil
}
