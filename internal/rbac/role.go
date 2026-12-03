package rbac

// Role forwarding: spokes key their role matrix off the resolved
// role Core forwards, so the proxy path needs the caller's effective role
// for the target scope, not just an allow/deny.

// rolePrecedence orders built-in roles for forwarding (most to least
// capable); the spoke matrices are additive over these names.
var rolePrecedence = []string{
	RoleAdmin, RolePublisher, RoleDeployer, RoleApprover, RoleAuditor, RoleViewer,
}

// EffectiveRole returns the highest-precedence built-in role the subject
// holds over the target scope (§6.2 step 2 containment), for the
// X-Weftplane-Role header. Custom-role-only grants forward as viewer —
// custom rules are already enforced Core-side before any spoke call; the
// forwarded role only needs to satisfy the spoke's read matrix. SAs never
// forward admin/approver (defense in depth, mirroring Evaluate).
// "" means no covering binding (callers authorize first, so this is
// unreachable in the proxy path).
func EffectiveRole(subject Subject, target Target, bindings []Binding) string {
	best := len(rolePrecedence)
	for _, b := range bindings {
		if !containsTarget(b, target) || b.RoleName == nil {
			continue
		}
		if subject.Type == SubjectServiceAccount &&
			(*b.RoleName == RoleAdmin || *b.RoleName == RoleApprover) {
			continue
		}
		for i, r := range rolePrecedence {
			if r == *b.RoleName && i < best {
				best = i
			}
		}
	}
	if best == len(rolePrecedence) {
		return RoleViewer
	}
	return rolePrecedence[best]
}
