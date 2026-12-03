package core

import "testing"

// The release PATCH merges caller labels into the CR's
// ObjectMeta — keys under platform or Kubernetes domains are rejected
// before the gateway call so controllers trusting those labels see only
// operator-written values.
func TestReservedLabelDomain(t *testing.T) {
	cases := []struct {
		key   string
		block bool
	}{
		{"team", false}, // unprefixed: syntax is the apiserver's job
		{"example.com/team", false},
		{"weftplane.io/env", true},
		{"agents.weftplane.io/owner", true}, // platform subdomain
		{"kubernetes.io/role", true},
		{"app.kubernetes.io/name", true},
		{"rbac.authorization.k8s.io/thing", true},
		{"notweftplane.io/env", false}, // suffix must be dot-anchored
		{"weftplane.io.evil.com/x", false},
	}
	for _, c := range cases {
		if got := reservedLabelDomain(c.key); got != c.block {
			t.Errorf("reservedLabelDomain(%q) = %v, want %v", c.key, got, c.block)
		}
	}
}
