// Package hub serves Core's internal API for Gate (weftplane.core.v1,
// design-core §3.3 + §5.5): the identity mapping and the
// quota snapshot over the mTLS channel. Trust boundary: every answer is
// re-derived from Core's own data — the gate supplies only principals;
// nothing from the request is trusted about workspaces or roles.
package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	hubv1 "github.com/weftplane/weftplane-core/internal/hub/hubv1"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// ReleaseCounter counts releases for the "releases" quota dimension (the
// CR gateway satisfies it). Nil degrades the dimension to CodeUnavailable
// — fail-closed on the gate side.
type ReleaseCounter interface {
	ListReleases(ctx context.Context, namespace string) ([]kube.AgentRelease, error)
}

// Server implements weftplane.core.v1.InternalService.
type Server struct {
	st       *store.Store
	releases ReleaseCounter
}

// New builds the internal service over the store. A nil counter (no
// cluster client) degrades only the releases dimension.
func New(st *store.Store, releases ReleaseCounter) *Server {
	return &Server{st: st, releases: releases}
}

// resolve re-derives the principal's Weftplane identity from Core's own
// data: the k8s mapping, the mapped user's live bindings, the
// workspace those bindings scope to, and the effective role
// over that workspace. The single workspace requirement is the airtight
// variant: an ambiguous or empty derivation cannot agree with a request,
// so it refuses rather than guessing.
func (s *Server) resolve(ctx context.Context, principal string) (hubv1.Identity, error) {
	id, err := s.st.LookupK8sIdentity(ctx, principal)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return hubv1.Identity{}, errUnmapped
	case errors.Is(err, store.ErrAmbiguousIdentity):
		return hubv1.Identity{}, err
	case err != nil:
		return hubv1.Identity{}, err
	}

	groups, err := s.st.UserGroups(ctx, id.PrincipalID)
	if err != nil {
		return hubv1.Identity{}, err
	}
	// The binding rows reference the mapped user (subject_type 'user');
	// group-derived access rides the user's current memberships.
	bindings, err := s.st.CollectBindings(ctx, rbac.SubjectUser, id.PrincipalID, groups)
	if err != nil {
		return hubv1.Identity{}, err
	}

	seen := map[string]struct{}{}
	for _, b := range bindings {
		if b.WorkspaceID != nil {
			seen[*b.WorkspaceID] = struct{}{}
		}
	}
	var workspace string
	for ws := range seen {
		workspace = ws
	}
	switch len(seen) {
	case 0:
		return hubv1.Identity{}, errNoWorkspace
	case 1:
	default:
		return hubv1.Identity{}, errAmbiguousWorkspace
	}

	return hubv1.Identity{
		Principal: id.PrincipalID,
		Workspace: workspace,
		// A k8s service-account principal is capped like an SA (never
		// admin/approver) even though the mapping lands on a user record
		// (defense in depth, mirroring the proxy path).
		EffectiveRole: rbac.EffectiveRole(d12Subject(principal, id.PrincipalID, groups),
			rbac.Target{WorkspaceID: workspace}, bindings),
	}, nil
}

const k8sServiceAccountPrefix = "system:serviceaccount:"

// d12Subject builds the §6.2 subject for role derivation.
func d12Subject(principal, principalID string, groups []string) rbac.Subject {
	t := rbac.SubjectUser
	if strings.HasPrefix(principal, k8sServiceAccountPrefix) {
		t = rbac.SubjectServiceAccount
	}
	return rbac.Subject{Type: t, ID: principalID, GroupIDs: groups}
}

var (
	// errUnmapped: no active identity mapping, or an explicit deny.
	errUnmapped = errors.New("hub: principal has no active k8s identity mapping")
	// errNoWorkspace: the mapped principal holds no workspace-scoped bindings.
	errNoWorkspace = errors.New("hub: principal holds no workspace-scoped bindings")
	// errAmbiguousWorkspace: bindings span multiple workspaces; a single
	// workspace answer would be a guess (fail closed).
	errAmbiguousWorkspace = errors.New("hub: principal holds bindings across multiple workspaces")
)

func resolveErr(err error) error {
	switch {
	case errors.Is(err, errUnmapped):
		return connect.NewError(connect.CodeNotFound, errors.New("principal has no active k8s identity mapping"))
	case errors.Is(err, errNoWorkspace):
		return connect.NewError(connect.CodeNotFound, errors.New("principal holds no workspace-scoped bindings"))
	case errors.Is(err, errAmbiguousWorkspace):
		return connect.NewError(connect.CodePermissionDenied, errors.New("principal holds bindings across multiple workspaces"))
	case errors.Is(err, store.ErrAmbiguousIdentity):
		return connect.NewError(connect.CodeInternal, errors.New("k8s identity mapping conflicts across clusters"))
	}
	return err
}

// ResolveIdentity maps a k8s principal to its Weftplane identity.
// The requested_principal echo is verified by the client
// against its request (audit-row integrity).
func (s *Server) ResolveIdentity(ctx context.Context, req *connect.Request[hubv1.ResolveIdentityRequest]) (*connect.Response[hubv1.ResolveIdentityResponse], error) {
	ident, err := s.resolve(ctx, req.Msg.GetPrincipal())
	if err != nil {
		return nil, resolveErr(err)
	}
	ident.RequestedPrincipal = req.Msg.GetPrincipal()
	return connect.NewResponse(&hubv1.ResolveIdentityResponse{Identity: &ident}), nil
}

// Quota kinds; the workspace quota jsonb keys carry the limits.
const (
	quotaKindReleases = "releases"
	quotaKindProjects = "projects"
	quotaKindTokens   = "tokens"
)

// QuotaSnapshot serves the workspace quota snapshot (§5.5). The
// request workspace is a cross-check, not trust: the answer goes out only
// when it agrees with the re-derived mapping (mismatch ⇒
// CodePermissionDenied). An unknown kind or unmapped principal is
// CodeNotFound — the seam's unbounded pass. served_at is the assembly
// instant (post data-fill); there is no TTL field, the gate's 60s bound
// is the only freshness rule.
func (s *Server) QuotaSnapshot(ctx context.Context, req *connect.Request[hubv1.QuotaSnapshotRequest]) (*connect.Response[hubv1.QuotaSnapshotResponse], error) {
	ident, err := s.resolve(ctx, req.Msg.GetPrincipal())
	switch {
	case err == nil:
	case errors.Is(err, errUnmapped):
		return nil, connect.NewError(connect.CodeNotFound, errors.New("principal has no active k8s identity mapping"))
	case errors.Is(err, errNoWorkspace), errors.Is(err, errAmbiguousWorkspace):
		// The re-derived mapping cannot agree with the requested workspace.
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("request workspace does not agree with the principal's mapping"))
	case errors.Is(err, store.ErrAmbiguousIdentity):
		return nil, connect.NewError(connect.CodeInternal, errors.New("k8s identity mapping conflicts across clusters"))
	default:
		return nil, err
	}
	if req.Msg.GetWorkspace() != ident.Workspace {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("request workspace does not agree with the principal's mapping"))
	}

	kind := req.Msg.GetKind()
	switch kind {
	case quotaKindReleases, quotaKindProjects, quotaKindTokens:
	default:
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("unknown quota kind %q", kind))
	}

	defs, err := s.st.WorkspaceQuota(ctx, ident.Workspace)
	if errors.Is(err, store.ErrNotFound) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("workspace not found"))
	}
	if err != nil {
		return nil, err
	}
	max, ok, err := quotaMax(defs, kind)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no configured %s quota", kind))
	}

	var used int64
	switch kind {
	case quotaKindReleases:
		used, err = s.countReleases(ctx, ident.Workspace)
	case quotaKindProjects:
		used, err = s.st.CountProjects(ctx, ident.Workspace)
	case quotaKindTokens:
		used, err = s.st.CountWorkspaceTokens(ctx, ident.Workspace)
	}
	if err != nil {
		return nil, err
	}

	if used > math.MaxInt32 {
		used = math.MaxInt32
	}
	return connect.NewResponse(&hubv1.QuotaSnapshotResponse{Quota: &hubv1.QuotaSnapshot{
		Workspace: ident.Workspace,
		Kind:      kind,
		Max:       int32(max),                  // #nosec G115 -- quotaMax clamps max to [0, MaxInt32]
		Used:      int32(used),                 // #nosec G115 -- clamped to [0, MaxInt32] above
		ServedAt:  timestamppb.New(time.Now()), // assembly instant, post data-fill
	}}), nil
}

// countReleases counts AgentReleases across the workspace's project
// namespaces ("releases").
func (s *Server) countReleases(ctx context.Context, workspace string) (int64, error) {
	if s.releases == nil {
		return 0, connect.NewError(connect.CodeUnavailable, errors.New("cluster client unavailable"))
	}
	namespaces, err := s.st.ListProjectNamespaces(ctx, workspace)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, ns := range namespaces {
		rels, err := s.releases.ListReleases(ctx, ns)
		if err != nil {
			return 0, connect.NewError(connect.CodeUnavailable, fmt.Errorf("release count unavailable: %w", err))
		}
		total += int64(len(rels))
	}
	return total, nil
}

// quotaKey maps the wire quota kind to its workspace-quota jsonb key.
func quotaKey(kind string) string {
	switch kind {
	case quotaKindReleases:
		return "max_releases"
	case quotaKindProjects:
		return "max_projects"
	case quotaKindTokens:
		return "max_api_tokens"
	}
	return kind
}

// quotaMax extracts the kind's configured limit from the workspace quota
// jsonb. An absent key is unconfigured (ok=false — the seam's unbounded
// pass); a malformed definition is a server error.
func quotaMax(quota json.RawMessage, kind string) (int64, bool, error) {
	if len(quota) == 0 {
		return 0, false, nil
	}
	var defs map[string]json.RawMessage
	if err := json.Unmarshal(quota, &defs); err != nil {
		return 0, false, fmt.Errorf("workspace quota jsonb: %w", err)
	}
	raw, ok := defs[quotaKey(kind)]
	if !ok {
		return 0, false, nil
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, false, fmt.Errorf("workspace quota %s: %w", quotaKey(kind), err)
	}
	if v < 0 {
		return 0, false, fmt.Errorf("workspace quota %s is negative", kind)
	}
	if v > math.MaxInt32 {
		v = math.MaxInt32 // proto field bound; any larger config is equivalent
	}
	return v, true, nil
}
