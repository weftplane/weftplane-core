package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// The decide channel accepts CORE_GATE_CA as a PEM body or as a
// mounted-Secret file path; the probe must honor both, or a path-shaped
// install reproduces the §7.9 false negative this fix targets.
func TestGateProbeTrustsConfiguredCAPath(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, []byte(certPEM(t, srv)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORE_GATE_URL", srv.URL)
	t.Setenv("CORE_GATE_CA", p)
	if err := gateProbe()(); err != nil {
		t.Fatalf("probe with path-shaped CA must pass, got %v", err)
	}
}

func TestGateProbeUnparsableCAFallsBackToSystemRoots(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("CORE_GATE_URL", srv.URL)
	t.Setenv("CORE_GATE_CA", "not-a-pem-and-not-a-file")
	err := gateProbe()()
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("unparsable CA must leave the system-root client and fail verification, got %v", err)
	}
}

func TestGateProbePEMWithSurroundingWhitespace(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("CORE_GATE_URL", srv.URL)
	t.Setenv("CORE_GATE_CA", "\n\t "+certPEM(t, srv)+"\n")
	if err := gateProbe()(); err != nil {
		t.Fatalf("whitespace-wrapped PEM body must be trimmed and trusted, got %v", err)
	}
}

func TestGateProbeDisabledWithoutURL(t *testing.T) {
	t.Setenv("CORE_GATE_URL", "")
	if gateProbe() != nil {
		t.Fatal("empty CORE_GATE_URL must disable the explicit probe (VWC dial path)")
	}
}
