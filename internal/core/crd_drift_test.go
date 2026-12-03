//go:build envtest

package core

// A stale fixture CRD copy under-validates or over-rejects relative to
// real admission — fakes can't see either, and envtest with a stale copy
// silently drills the wrong contract (the stale capabilities array-level
// enum 500'd every MCP deploy here while all fake-path tests passed).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCRDFixturesMatchOperator(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}",
		"github.com/weftplane/weftplane-operator").Output()
	if err != nil {
		t.Skipf("operator module not resolvable: %v", err)
	}
	bases := filepath.Join(strings.TrimSpace(string(out)), "config", "crd", "bases")
	want, err := os.ReadDir(bases)
	if err != nil {
		t.Fatalf("operator crd bases: %v", err)
	}
	for _, e := range want {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(bases, e.Name()))
		if err != nil {
			t.Fatalf("read operator base %s: %v", e.Name(), err)
		}
		f := filepath.Join(crdDir, e.Name())
		got, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("fixture copy missing: %s (refresh test/envtest/crds from the operator bases)", f)
		}
		if string(got) != string(b) {
			t.Errorf("stale fixture %s: drifts from the pinned operator CRD — refresh test/envtest/crds from weftplane-operator config/crd/bases", e.Name())
		}
	}
}
