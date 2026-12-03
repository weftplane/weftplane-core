package rbac

import (
	"testing"
)

func ptr[T any](v T) *T { return &v }

var wsAcme = ptr("ws-acme")
var projWeb = ptr("proj-web")

func binding(scope string, ws, proj, rtype, rid, role *string, rules []Rule) Binding {
	return Binding{Scope: scope, WorkspaceID: ws, ProjectID: proj, ResourceType: rtype, ResourceID: rid, RoleName: role, CustomRules: rules}
}

func TestBuiltinMatrix(t *testing.T) {
	user := Subject{Type: SubjectUser, ID: "u1"}
	anyWS := Target{WorkspaceID: "ws-acme"}
	cases := []struct {
		role   string
		action Action
		want   bool
	}{
		{RoleAdmin, ActionWorkspaceCreate, true},
		{RoleAdmin, ActionIAMWrite, true},
		{RoleAdmin, ActionAuditVerify, true},
		{RolePublisher, ActionArtifactPublish, true},
		{RolePublisher, ActionReleaseWrite, false},
		{RoleDeployer, ActionReleaseWrite, true},
		{RoleDeployer, ActionArtifactPublish, false},
		{RoleApprover, ActionApprovalDecide, true},
		{RoleApprover, ActionReleaseWrite, false},
		{RoleViewer, ActionReleaseRead, true},
		{RoleViewer, ActionLogsRead, false},
		{RoleAuditor, ActionAuditRead, true},
		{RoleAuditor, ActionWorkspaceRead, false}, // no read surface beyond audit
		{RoleViewer, ActionAuditRead, false},
	}
	for _, c := range cases {
		role := c.role
		got := Evaluate(user, c.action, anyWS, []Binding{binding("workspace", wsAcme, nil, nil, nil, &role, nil)})
		if got != c.want {
			t.Errorf("%s %s = %v, want %v", c.role, c.action, got, c.want)
		}
	}
}

func TestDenyBeatsAllowAcrossScopes(t *testing.T) {
	// §6.2: custom-role deny wins over an admin allow (break-glass freeze).
	user := Subject{Type: SubjectUser, ID: "u1"}
	admin := RoleAdmin
	freeze := []Rule{{Action: "release.write", Effect: "deny"}}
	bindings := []Binding{
		binding("platform", nil, nil, nil, nil, &admin, nil),
		binding("workspace", wsAcme, nil, nil, nil, nil, freeze),
	}
	target := Target{WorkspaceID: "ws-acme", ProjectID: "proj-web", Kind: "release", ResourceID: "ns/name"}
	if Evaluate(user, ActionReleaseWrite, target, bindings) {
		t.Error("deny did not override platform-admin allow")
	}
	// Same rules bound in a non-contained workspace must not leak.
	other := ptr("ws-other")
	bindings[1] = binding("workspace", other, nil, nil, nil, nil, freeze)
	if !Evaluate(user, ActionReleaseWrite, target, bindings) {
		t.Error("uncontained deny fired")
	}
}

func TestDefaultDeny(t *testing.T) {
	user := Subject{Type: SubjectUser, ID: "u1"}
	if Evaluate(user, ActionReleaseWrite, Target{WorkspaceID: "ws-acme"}, nil) {
		t.Error("no bindings must default-deny")
	}
	pub := RolePublisher
	// Publisher in acme grants nothing in ws-other.
	if Evaluate(user, ActionReleaseRead, Target{WorkspaceID: "ws-other"},
		[]Binding{binding("workspace", wsAcme, nil, nil, nil, &pub, nil)}) {
		t.Error("cross-workspace leak")
	}
}

func TestScopeContainment(t *testing.T) {
	user := Subject{Type: SubjectUser, ID: "u1"}
	viewer := RoleViewer
	projBinding := binding("project", wsAcme, projWeb, nil, nil, &viewer, nil)

	// Project binding contained by a project target.
	if !Evaluate(user, ActionReleaseRead, Target{WorkspaceID: "ws-acme", ProjectID: "proj-web"}, []Binding{projBinding}) {
		t.Error("project binding did not match its project")
	}
	// …but not by a sibling project, nor a bare workspace target.
	if Evaluate(user, ActionReleaseRead, Target{WorkspaceID: "ws-acme", ProjectID: "proj-api"}, []Binding{projBinding}) {
		t.Error("project binding leaked to sibling project")
	}
	if Evaluate(user, ActionWorkspaceRead, Target{WorkspaceID: "ws-acme"}, []Binding{projBinding}) {
		t.Error("project binding leaked to workspace-level target")
	}
	// Resource binding: exact kind/ns/name; the workspace admin role at
	// workspace scope contains the resource target.
	res := ptr("release")
	resID := ptr("ns/name")
	resBinding := binding("resource", wsAcme, nil, res, resID, &viewer, nil)
	rt := Target{WorkspaceID: "ws-acme", ProjectID: "proj-web", Kind: "release", ResourceID: "ns/name"}
	if !Evaluate(user, ActionReleaseRead, rt, []Binding{resBinding}) {
		t.Error("resource binding did not match exact resource")
	}
	if Evaluate(user, ActionReleaseRead, Target{WorkspaceID: "ws-acme", Kind: "release", ResourceID: "ns/other"}, []Binding{resBinding}) {
		t.Error("resource binding leaked to other resource")
	}
}

func TestPlatformTargetsMatchPlatformBindingsOnly(t *testing.T) {
	user := Subject{Type: SubjectUser, ID: "u1"}
	admin := RoleAdmin
	wsAdmin := binding("workspace", wsAcme, nil, nil, nil, &admin, nil)
	// workspace.create targets platform level: a workspace-scoped admin
	// binding must not match (PA-only row, §5.4).
	if Evaluate(user, ActionWorkspaceCreate, Target{}, []Binding{wsAdmin}) {
		t.Error("workspace-scope admin matched a platform target")
	}
	if Evaluate(user, ActionIAMWrite, Target{}, []Binding{wsAdmin}) {
		t.Error("users/clusters reachable via workspace binding")
	}
}

func TestServiceAccountRestrictions(t *testing.T) {
	sa := Subject{Type: SubjectServiceAccount, ID: "sa1"}
	customAllow := []Rule{
		{Action: "approval.decide", Effect: "allow"},
		{Action: "iam.write", Effect: "allow"},
		{Action: "artifact.publish", Effect: "allow"},
	}
	b := binding("workspace", wsAcme, nil, nil, nil, nil, customAllow)
	target := Target{WorkspaceID: "ws-acme"}
	// SA never matches approval.decide / iam.*, even via rules…
	if Evaluate(sa, ActionApprovalDecide, target, []Binding{b}) {
		t.Error("SA matched approval.decide via custom rule")
	}
	if Evaluate(sa, ActionIAMWrite, target, []Binding{b}) {
		t.Error("SA matched iam.write via custom rule")
	}
	// …but its legitimate actions work.
	if !Evaluate(sa, ActionArtifactPublish, target, []Binding{b}) {
		t.Error("SA publish denied")
	}
	// Defense in depth: an (impossible per DB CHECK) SA admin binding.
	admin := RoleAdmin
	if Evaluate(sa, ActionApprovalDecide, target, []Binding{binding("workspace", wsAcme, nil, nil, nil, &admin, nil)}) {
		t.Error("SA admin binding matched approval.decide")
	}
}

func TestGroupBindingsCount(t *testing.T) {
	// Step 1 is the store's; the evaluator just receives the union. Guard
	// the group path end-to-end with a group-bound viewer role.
	user := Subject{Type: SubjectUser, ID: "u1", GroupIDs: []string{"g1"}}
	viewer := RoleViewer
	// The store resolves group bindings into this slice keyed by user; the
	// evaluator sees them as ordinary rows.
	got := Evaluate(user, ActionWorkspaceRead, Target{WorkspaceID: "ws-acme"},
		[]Binding{binding("workspace", wsAcme, nil, nil, nil, &viewer, nil)})
	if !got {
		t.Error("group-derived binding not honored")
	}
}

func TestViewForMirrorsEvaluate(t *testing.T) {
	ws := "01920000-0000-7000-8000-000000000001"
	proj := "01920000-0000-7000-8000-000000000002"
	target := Target{WorkspaceID: ws, ProjectID: proj, Kind: "release", ResourceID: "ns/name"}
	adminRole := RoleAdmin
	customRules := []Rule{{Action: "release.write", Effect: "deny"}, {Action: "release.read", Effect: "allow"}}
	bindings := []Binding{
		{Scope: "workspace", WorkspaceID: &ws, RoleName: &adminRole},
		{Scope: "platform"},
		{Scope: "project", WorkspaceID: &ws, ProjectID: &proj, CustomRules: customRules},
		{Scope: "workspace", WorkspaceID: &ws, RoleName: &adminRole}, // same shape twice
	}

	vb := ViewFor(Subject{Type: SubjectUser, ID: "u1"}, ActionReleaseWrite, target, bindings)
	if len(vb) != 4 {
		t.Fatalf("ViewFor returned %d bindings, want 4 (all four match the target)", len(vb))
	}
	if vb[0].RoleName == nil || *vb[0].RoleName != RoleAdmin || vb[0].BuiltinAllow == nil || !*vb[0].BuiltinAllow {
		t.Fatalf("builtin binding projection wrong: %+v", vb[0])
	}
	if len(vb[2].CustomRules) != 1 || vb[2].CustomRules[0].Effect != "deny" {
		t.Fatalf("custom rules not filtered to the action: %+v", vb[2])
	}

	// A custom binding is recorded even when every matching rule is
	// filtered out — its absence of rules is part of the decision.
	empty := ViewFor(Subject{Type: SubjectUser, ID: "u1"}, ActionApprovalDecide, target, bindings)
	if len(empty) != 4 || len(empty[2].CustomRules) != 0 {
		t.Fatalf("ViewFor dropped or misfiltered a matching binding: %+v", empty)
	}

	// SAs contribute neither managed-action rule text nor skipped admin
	// bindings (mirrors Evaluate's skips).
	sa := ViewFor(Subject{Type: SubjectServiceAccount, ID: "sa"}, ActionIAMWrite, target, bindings)
	if len(sa) != 0 {
		t.Fatalf("SA view must skip managed actions: %+v", sa)
	}
	saRel := ViewFor(Subject{Type: SubjectServiceAccount, ID: "sa"}, ActionReleaseWrite, target, bindings)
	if len(saRel) != 2 || saRel[0].RoleName != nil {
		t.Fatalf("SA release view wrong: %+v", saRel)
	}
}
