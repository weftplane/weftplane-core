package rbac

import "testing"

func TestEffectiveRolePrecedence(t *testing.T) {
	ws := "ws-acme"
	admin, viewer, deployer := RoleAdmin, RoleViewer, RoleDeployer
	user := Subject{Type: SubjectUser, ID: "u1"}
	target := Target{WorkspaceID: "ws-acme"}

	// Highest-precedence covering role wins.
	got := EffectiveRole(user, target, []Binding{
		binding("workspace", &ws, nil, nil, nil, &viewer, nil),
		binding("workspace", &ws, nil, nil, nil, &admin, nil),
	})
	if got != RoleAdmin {
		t.Errorf("admin must outrank viewer, got %q", got)
	}

	// Out-of-scope bindings do not contribute.
	other := "ws-other"
	got = EffectiveRole(user, target, []Binding{
		binding("workspace", &other, nil, nil, nil, &admin, nil),
		binding("workspace", &ws, nil, nil, nil, &deployer, nil),
	})
	if got != RoleDeployer {
		t.Errorf("out-of-scope admin must be ignored, got %q", got)
	}

	// Custom-role-only grants forward as viewer (rules enforced Core-side).
	got = EffectiveRole(user, target, []Binding{
		binding("workspace", &ws, nil, nil, nil, nil, []Rule{{Action: "release.write", Effect: "allow"}}),
	})
	if got != RoleViewer {
		t.Errorf("custom-only grant must forward viewer, got %q", got)
	}
}

func TestEffectiveRoleServiceAccount(t *testing.T) {
	ws := "ws-acme"
	admin := RoleAdmin
	sa := Subject{Type: SubjectServiceAccount, ID: "sa1"}
	if got := EffectiveRole(sa, Target{WorkspaceID: "ws-acme"}, []Binding{
		binding("workspace", &ws, nil, nil, nil, &admin, nil),
	}); got != RoleViewer {
		t.Errorf("SA must not forward admin (S3.3), got %q", got)
	}
}
