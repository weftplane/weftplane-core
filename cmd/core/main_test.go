package main

// Channel TLS loader tests: both documented env shapes (QUICKSTART §2
// PEM bodies via envFrom and mounted-file paths) must boot-clean, a
// partial pair stays a startup error, and a failure never echoes the
// value — it names the env var instead (sec-gate MED, D2).

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Obviously-dummy material — armor-shaped, no real keys.
const testCertPEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
const testKeyPEM = "-----BEGIN PRIVATE KEY-----\nMAgE\n-----END PRIVATE KEY-----\n"
const testCAPEM = "-----BEGIN CERTIFICATE-----\nMIIBCA\n-----END CERTIFICATE-----\n"

func TestLoadTLSFilesPEMValues(t *testing.T) {
	t.Setenv("TEST_CHANNEL_CERT", testCertPEM)
	t.Setenv("TEST_CHANNEL_KEY", testKeyPEM)
	t.Setenv("TEST_CHANNEL_CA", testCAPEM)
	cert, key, ca, err := loadTLSFiles("TEST_CHANNEL_CERT", "TEST_CHANNEL_KEY", "TEST_CHANNEL_CA")
	if err != nil {
		t.Fatalf("pem values: %v", err)
	}
	// Env bodies arrive trimmed (the armor check's precondition), which
	// is insignificant for PEM.
	if string(cert) != strings.TrimSpace(testCertPEM) ||
		string(key) != strings.TrimSpace(testKeyPEM) ||
		string(ca) != strings.TrimSpace(testCAPEM) {
		t.Error("PEM values were not passed through")
	}
}

func TestLoadTLSFilesWhitespacePEM(t *testing.T) {
	// The echo/YAML-block-scalar slip: a leading newline must not demote
	// the body to a path lookup (whose error would carry the material).
	t.Setenv("TEST_CHANNEL_CERT", "\n\t"+testCertPEM)
	t.Setenv("TEST_CHANNEL_KEY", testKeyPEM)
	cert, _, _, err := loadTLSFiles("TEST_CHANNEL_CERT", "TEST_CHANNEL_KEY", "")
	if err != nil {
		t.Fatalf("whitespace-led pem: %v", err)
	}
	if string(cert) != strings.TrimSpace(testCertPEM) {
		t.Errorf("cert = %q, want trimmed PEM", cert)
	}
}

func TestLoadTLSFilePaths(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	certPath, keyPath, caPath := write("tls.crt", testCertPEM), write("tls.key", testKeyPEM), write("ca.crt", testCAPEM)
	t.Setenv("TEST_CHANNEL_CERT", certPath)
	t.Setenv("TEST_CHANNEL_KEY", keyPath)
	t.Setenv("TEST_CHANNEL_CA", caPath)

	cert, key, ca, err := loadTLSFiles("TEST_CHANNEL_CERT", "TEST_CHANNEL_KEY", "TEST_CHANNEL_CA")
	if err != nil {
		t.Fatalf("paths: %v", err)
	}
	if string(cert) != testCertPEM || string(key) != testKeyPEM || string(ca) != testCAPEM {
		t.Error("file contents were not loaded")
	}

	// Mixed shapes boot too (one leg envFrom, one leg mounted).
	t.Setenv("TEST_CHANNEL_CERT", testCertPEM)
	t.Setenv("TEST_CHANNEL_KEY", keyPath)
	if cert, _, _, err := loadTLSFiles("TEST_CHANNEL_CERT", "TEST_CHANNEL_KEY", ""); err != nil || string(cert) != strings.TrimSpace(testCertPEM) {
		t.Errorf("mixed shapes: cert=%q err=%v", cert, err)
	}
}

func TestLoadTLSFilesErrorNamesLegNotValue(t *testing.T) {
	// A non-PEM, non-path value (a mis-keyed secret body) must fail with
	// the env-var name and never the value — even via the wrapped OS
	// error, which embeds the "path".
	const dummyBody = "DUMMY-KEY-BODY-NOT-A-PATH"
	t.Setenv("TEST_CHANNEL_CA", dummyBody)
	_, _, _, err := loadTLSFiles("TEST_CHANNEL_CERT", "TEST_CHANNEL_KEY", "TEST_CHANNEL_CA")
	if err == nil {
		t.Fatal("unreadable CA passed")
	}
	msg := err.Error()
	if !strings.Contains(msg, "TEST_CHANNEL_CA") {
		t.Errorf("error does not name the leg: %v", msg)
	}
	if strings.Contains(msg, dummyBody) {
		t.Errorf("error echoes the value: %v", msg)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err=%v, want wrapped os.ErrNotExist", err)
	}
}

func TestLoadTLSFilesErrors(t *testing.T) {
	// Cert without key is refused before any read.
	t.Setenv("TEST_CHANNEL_CERT", testCertPEM)
	if _, _, _, err := loadTLSFiles("TEST_CHANNEL_CERT", "", ""); err == nil {
		t.Error("cert without key passed")
	}
	// All legs unset keeps the dev-plaintext posture (nils, no error).
	if _, _, _, err := loadTLSFiles("TEST_CHANNEL_UNSET_CERT", "TEST_CHANNEL_UNSET_KEY", "TEST_CHANNEL_UNSET_CA"); err != nil {
		t.Errorf("all-empty: %v", err)
	}
	// A path leg that misses the disk stays an ErrNotExist (the path
	// posture's failure mode is preserved).
	t.Setenv("TEST_CHANNEL_KEY", testKeyPEM)
	t.Setenv("TEST_CHANNEL_CA", filepath.Join(t.TempDir(), "absent.ca"))
	if _, _, _, err := loadTLSFiles("TEST_CHANNEL_CERT", "TEST_CHANNEL_KEY", "TEST_CHANNEL_CA"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing path: err=%v, want ErrNotExist", err)
	}
}
