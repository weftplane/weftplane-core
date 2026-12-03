package store

// Hub-store reads for the weftplane.core.v1 internal service (design-core
// §3.3, §5.5): the k8s identity mapping, the user's current OIDC
// groups, and the quota counters. Read-only; workspace derivation
// reuses the §6.2 binding collection.

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrAmbiguousIdentity: the same k8s principal is mapped to distinct
// users across clusters. The wire contract carries no cluster name, so a
// conflict is unanswerable — callers must fail closed.
var ErrAmbiguousIdentity = errors.New("store: k8s identity mapping conflicts across clusters")

// K8sIdentity is the resolved identity mapping for a k8s principal.
type K8sIdentity struct {
	PrincipalID string
}

// LookupK8sIdentity resolves a k8s principal across all clusters (the
// wire contract has no cluster field): an explicit deny (NULL
// principal_id) wins, one distinct active user resolves, conflicting ids
// are ErrAmbiguousIdentity, anything else is ErrNotFound.
func (s *Store) LookupK8sIdentity(ctx context.Context, k8sPrincipal string) (K8sIdentity, error) {
	rows, err := s.Pool.Query(ctx, `
		select m.principal_id, u.status
		  from iam.k8s_identity_mappings m
		  left join iam.users u on u.id = m.principal_id
		 where m.k8s_principal = $1`, k8sPrincipal)
	if err != nil {
		return K8sIdentity{}, err
	}
	defer rows.Close()

	deny := false
	ids := map[string]struct{}{}
	for rows.Next() {
		var pid, status *string
		if err := rows.Scan(&pid, &status); err != nil {
			return K8sIdentity{}, err
		}
		if pid == nil {
			deny = true // explicit deny
			continue
		}
		if status == nil || *status != "active" {
			continue // mapped user disabled: no active identity
		}
		ids[*pid] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return K8sIdentity{}, err
	}
	switch {
	case deny, len(ids) == 0:
		return K8sIdentity{}, ErrNotFound
	case len(ids) > 1:
		return K8sIdentity{}, ErrAmbiguousIdentity
	}
	for id := range ids {
		return K8sIdentity{PrincipalID: id}, nil
	}
	return K8sIdentity{}, ErrNotFound
}

// K8sPrincipalsForUser is the reverse direction: the distinct
// k8s principals mapped to an active core user — the only principal form
// Gate resolves (the decide-time identity check, C6 proxy).
func (s *Store) K8sPrincipalsForUser(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		select distinct m.k8s_principal
		  from iam.k8s_identity_mappings m
		  join iam.users u on u.id = m.principal_id
		 where m.principal_id = $1::uuid and u.status = 'active'`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UserGroups returns the user's current OIDC group ids (iam.group_members).
func (s *Store) UserGroups(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.Pool.Query(ctx,
		`select group_id::text from iam.group_members where user_id = $1::uuid`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// WorkspaceQuota reads the workspace's quota definition jsonb; an
// unknown or soft-deleted workspace is ErrNotFound.
func (s *Store) WorkspaceQuota(ctx context.Context, workspaceID string) ([]byte, error) {
	var quota []byte
	err := s.Pool.QueryRow(ctx,
		`select quota from iam.workspaces where id = $1::uuid and deleted_at is null`,
		workspaceID).Scan(&quota)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return quota, err
}

// CountProjects counts the workspace's live projects ("projects").
func (s *Store) CountProjects(ctx context.Context, workspaceID string) (int64, error) {
	var n int64
	err := s.Pool.QueryRow(ctx,
		`select count(*) from iam.projects where workspace_id = $1::uuid and deleted_at is null`,
		workspaceID).Scan(&n)
	return n, err
}

// CountWorkspaceTokens counts the workspace's live API tokens: unrevoked,
// unexpired, across the workspace's service accounts ("tokens").
func (s *Store) CountWorkspaceTokens(ctx context.Context, workspaceID string) (int64, error) {
	var n int64
	err := s.Pool.QueryRow(ctx, `
		select count(*)
		  from iam.api_tokens t
		  join iam.service_accounts sa on sa.id = t.service_account_id
		 where sa.workspace_id = $1::uuid and t.revoked_at is null and t.expires_at > now()`,
		workspaceID).Scan(&n)
	return n, err
}
