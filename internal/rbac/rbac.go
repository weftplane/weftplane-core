// Package rbac implements §6.2 F2 evaluation: collect the
// principal's bindings, keep those whose scope contains the target, expand
// to rules, then decide — any explicit deny, else any allow, else default
// deny. Specificity never overrides: broader scopes merely contribute to
// the union, and a custom-role deny beats a built-in admin allow.
package rbac

import "strings"

// Action is a permission token ("resource.verb") per §5.4. iam.write covers
// the IAM-management surface (bindings, roles, service accounts, tokens,
// webhooks, users, groups, clusters) — §5.2 assigns those endpoints to the
// admin role, with scope containment deciding platform vs workspace reach.
type Action string

const (
	ActionWorkspaceRead   Action = "workspace.read"
	ActionWorkspaceCreate Action = "workspace.create"
	ActionWorkspaceWrite  Action = "workspace.write"
	ActionProjectRead     Action = "project.read"
	ActionProjectCreate   Action = "project.create"
	ActionArtifactRead    Action = "artifact.read"
	ActionArtifactPublish Action = "artifact.publish"
	ActionReleaseRead     Action = "release.read"
	ActionReleaseWrite    Action = "release.write"
	ActionEventsRead      Action = "events.read"
	ActionLogsRead        Action = "logs.read"
	ActionApprovalDecide  Action = "approval.decide"
	ActionAuditRead       Action = "audit.read"
	ActionAuditVerify     Action = "audit.verify"
	ActionIAMWrite        Action = "iam.write"
	// Sandbox surfaces (OQ-studio-03): the studio executor provisions and
	// polls SandboxRun CRs through Core; `author` and studio's service
	// principal are the intended grants.
	ActionSandboxesRead  Action = "sandbox.read"
	ActionSandboxesWrite Action = "sandbox.write"
)

// Builtin role names (§5.4).
const (
	RoleAdmin     = "admin"
	RolePublisher = "publisher"
	RoleDeployer  = "deployer"
	RoleApprover  = "approver"
	RoleViewer    = "viewer"
	RoleAuditor   = "auditor"
	// RoleAuthor is the studio author (design-studio §7.3): studio surfaces
	// (drafts, eval sets, runs, transcripts, workflows) live in Studio's own
	// role table; Core-side it carries only the sandbox and catalog-read
	// actions. Deliberately absent from the forwarding precedence — an
	// author-only grant forwards as viewer on spoke calls.
	RoleAuthor = "author"
)

// subjectTypes as stored in iam.role_bindings.
const (
	SubjectUser           = "user"
	SubjectGroup          = "group"
	SubjectServiceAccount = "service_account"
)

// builtinAllows is the §5.4 matrix. whoami is
// authn-only (any principal) and deliberately absent.
var builtinAllows = map[string]map[Action]bool{
	RoleAdmin: {
		ActionWorkspaceRead: true, ActionWorkspaceCreate: true, ActionWorkspaceWrite: true,
		ActionProjectRead: true, ActionProjectCreate: true,
		ActionArtifactRead: true, ActionArtifactPublish: true,
		ActionReleaseRead: true, ActionReleaseWrite: true,
		ActionEventsRead: true, ActionLogsRead: true,
		ActionApprovalDecide: true, ActionAuditRead: true, ActionAuditVerify: true,
		ActionIAMWrite: true,
	},
	RolePublisher: {
		ActionWorkspaceRead: true, ActionProjectRead: true,
		ActionArtifactRead: true, ActionArtifactPublish: true,
		ActionReleaseRead: true, ActionEventsRead: true, ActionLogsRead: true,
	},
	RoleDeployer: {
		ActionWorkspaceRead: true, ActionProjectRead: true,
		ActionArtifactRead: true,
		ActionReleaseRead:  true, ActionReleaseWrite: true,
		ActionEventsRead: true, ActionLogsRead: true,
	},
	RoleApprover: {
		ActionWorkspaceRead: true, ActionProjectRead: true,
		ActionArtifactRead: true,
		ActionReleaseRead:  true, ActionEventsRead: true, ActionLogsRead: true,
		ActionApprovalDecide: true,
	},
	RoleViewer: {
		ActionWorkspaceRead: true, ActionProjectRead: true,
		ActionArtifactRead: true, ActionReleaseRead: true, ActionEventsRead: true,
	},
	RoleAuditor: {
		ActionAuditRead: true, ActionAuditVerify: true,
	},
	RoleAuthor: {
		ActionWorkspaceRead:  true, ActionProjectRead: true,
		ActionArtifactRead:   true, // composition resolves pieces via Core C2/C3
		ActionSandboxesRead:  true, ActionSandboxesWrite: true,
	},
}

// iamManaged reports whether the action is one an SA can never match
// (approval.decide + all iam.* management actions, regardless
// of custom-role rules — the DB CHECK sees only built-in role_names).
func iamManaged(a Action) bool {
	return a == ActionApprovalDecide || strings.HasPrefix(string(a), "iam.")
}

// Binding is one iam.role_bindings row with its role expanded.
type Binding struct {
	Scope        string // platform | workspace | project | resource
	WorkspaceID  *string
	ProjectID    *string
	ResourceType *string
	ResourceID   *string // "namespace/name"
	RoleName     *string // built-in role when set
	CustomRules  []Rule  // expanded from the bound custom role
}

// Rule is one custom-role rule at the binding's pinned version.
type Rule struct {
	Action string `json:"action"`
	Effect string `json:"effect"` // allow | deny
}

// Target is the resolved resource an action is attempted on. WorkspaceID is
// empty only for platform-level targets (workspaces, users, groups,
// clusters, platform bindings) — those match platform bindings only (§6.2
// step 2).
type Target struct {
	WorkspaceID string
	ProjectID   string
	Kind        string // resource kind, e.g. "release"
	ResourceID  string // "namespace/name"
}

// Subject is the authenticated principal: a user (with its OIDC groups —
// group-derived access is fixed at session creation, §6.1) or a service
// account (own id only, §6.2 step 1).
type Subject struct {
	Type     string
	ID       string
	GroupIDs []string
}

// Evaluate applies §6.2 steps 2-4 over the caller's collected bindings.
// Step 1 (collection) is the store's job so the cache can sit between.
func Evaluate(subject Subject, action Action, target Target, bindings []Binding) bool {
	deny, allow := false, false
	for _, b := range bindings {
		if !containsTarget(b, target) {
			continue
		}
		if b.RoleName != nil {
			// Defense in depth: the DB CHECK already blocks
			// admin/approver bindings for SAs; skip them here too.
			if subject.Type == SubjectServiceAccount &&
				(*b.RoleName == RoleAdmin || *b.RoleName == RoleApprover) {
				continue
			}
			if builtinAllows[*b.RoleName][action] {
				allow = true
			}
			continue
		}
		if subject.Type == SubjectServiceAccount && iamManaged(action) {
			continue // rules never even match for SAs
		}
		for _, r := range b.CustomRules {
			if r.Action != string(action) {
				continue
			}
			switch r.Effect {
			case "deny":
				deny = true
			case "allow":
				allow = true
			}
		}
	}
	// Step 4, in order: any explicit deny, else any allow, else default deny.
	if deny {
		return false
	}
	return allow
}

// containsTarget is §6.2 step 2: platform ⊃ any; workspace = the target's
// workspace; project ⊂ that workspace; resource = exact kind/ns/name
// (⊂ its workspace, and project when the binding pins one).
func containsTarget(b Binding, t Target) bool {
	switch b.Scope {
	case "platform":
		return true
	case "workspace":
		return b.WorkspaceID != nil && *b.WorkspaceID == t.WorkspaceID && t.WorkspaceID != ""
	case "project":
		return b.WorkspaceID != nil && *b.WorkspaceID == t.WorkspaceID && t.WorkspaceID != "" &&
			b.ProjectID != nil && *b.ProjectID == t.ProjectID && t.ProjectID != ""
	case "resource":
		if b.WorkspaceID == nil || *b.WorkspaceID != t.WorkspaceID || t.WorkspaceID == "" {
			return false
		}
		if b.ProjectID != nil && *b.ProjectID != t.ProjectID {
			return false
		}
		return b.ResourceType != nil && *b.ResourceType == t.Kind &&
			b.ResourceID != nil && *b.ResourceID == t.ResourceID
	default:
		return false
	}
}

// ViewBinding is the decision-relevant projection of one target-matching
// binding (rule-snapshot): a built-in binding carries the matrix verdict
// for the action; a custom binding carries its action-matching rules
// verbatim as expanded at read time.
type ViewBinding struct {
	Scope        string  `json:"scope"`
	RoleName     *string `json:"roleName,omitempty"`
	BuiltinAllow *bool   `json:"builtinAllow,omitempty"`
	CustomRules  []Rule  `json:"customRules,omitempty"`
}

// ViewFor renders the §6.2 step-2 matching bindings behind a decision: the
// same set Evaluate consults, projected for the audit payload. The SA skips
// mirror Evaluate — a skipped binding contributed
// nothing to the decision and is not recorded.
func ViewFor(subject Subject, action Action, target Target, bindings []Binding) []ViewBinding {
	var out []ViewBinding
	for _, b := range bindings {
		if !containsTarget(b, target) {
			continue
		}
		if b.RoleName != nil {
			if subject.Type == SubjectServiceAccount &&
				(*b.RoleName == RoleAdmin || *b.RoleName == RoleApprover) {
				continue
			}
			allow := builtinAllows[*b.RoleName][action]
			out = append(out, ViewBinding{Scope: b.Scope, RoleName: b.RoleName, BuiltinAllow: &allow})
			continue
		}
		if subject.Type == SubjectServiceAccount && iamManaged(action) {
			continue
		}
		var rules []Rule
		for _, r := range b.CustomRules {
			if r.Action == string(action) {
				rules = append(rules, r)
			}
		}
		out = append(out, ViewBinding{Scope: b.Scope, CustomRules: rules})
	}
	return out
}
