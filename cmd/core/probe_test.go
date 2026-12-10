package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func certPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	}))
}

// The §7.9 probe dials Gate's TLS admission surface; its chain is pinned by
// CORE_GATE_CA, not a system root, so the probe must build a client that
// trusts that CA — otherwise every properly TLS'd install reports
// enforcement absent and Core refuses new AgentRelease writes.
func TestGateProbeTrustsConfiguredCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("CORE_GATE_URL", srv.URL)
	t.Setenv("CORE_GATE_CA", certPEM(t, srv))
	if err := gateProbe()(); err != nil {
		t.Fatalf("probe with pinned CA must pass, got %v", err)
	}
}

func TestGateProbeWithoutCAFailsVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("CORE_GATE_URL", srv.URL)
	t.Setenv("CORE_GATE_CA", "")
	err := gateProbe()()
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("probe without CA must fail TLS verification, got %v", err)
	}
}

func TestGateProbeNonOKStatus(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	t.Setenv("CORE_GATE_URL", srv.URL)
	t.Setenv("CORE_GATE_CA", certPEM(t, srv))
	err := gateProbe()()
	if err == nil || !strings.Contains(err.Error(), "gate healthz status") {
		t.Fatalf("non-200 healthz must error, got %v", err)
	}
}

func TestGateProbeDisabledWithoutURL(t *testing.T) {
	t.Setenv("CORE_GATE_URL", "")
	if gateProbe() != nil {
		t.Fatal("empty CORE_GATE_URL must disable the explicit probe (VWC dial path)")
	}
}
