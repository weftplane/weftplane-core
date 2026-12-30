package store

import (
	"context"
	"time"
)

func clampLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 500 {
		return 500
	}
	return limit
}

func pageBounds(cursor string) (bool, *time.Time, *string, error) {
	if cursor == "" {
		return false, nil, nil, nil
	}
	t, id, err := decodePageCursor(cursor)
	if err != nil {
		return false, nil, nil, err
	}
	return true, &t, &id, nil
}

// ListWorkspacesPage pages live workspaces newest-first with §5.1 cursors.
func (s *Store) ListWorkspacesPage(ctx context.Context, cursor string, limit int) ([]Workspace, string, int, error) {
	limit = clampLimit(limit)
	has, ct, cid, err := pageBounds(cursor)
	if err != nil {
		return nil, "", 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, name, display_name, status, quota, settings, created_at, updated_at
		  from iam.workspaces
		 where deleted_at is null
		   and (not $1 or (created_at, id) < ($2::timestamptz, $3::uuid))
		 order by created_at desc, id desc
		 limit $4`, has, ct, cid, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	items := []Workspace{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		var w Workspace
		if err := rows.Scan(&w.ID, &w.Name, &w.DisplayName, &w.Status, &w.Quota, &w.Settings, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, w)
		lastT, lastID = w.CreatedAt, w.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `select count(*) from iam.workspaces where deleted_at is null`).Scan(&total); err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(select 1 from iam.workspaces
			 where deleted_at is null and (created_at, id) < ($1::timestamptz, $2::uuid))`,
			lastT, lastID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}

// ListUserSessionsPage pages the caller's sessions newest-first.
func (s *Store) ListUserSessionsPage(ctx context.Context, userID, cursor string, limit int) ([]SessionRow, string, int, error) {
	limit = clampLimit(limit)
	has, ct, cid, err := pageBounds(cursor)
	if err != nil {
		return nil, "", 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, client, device_label, created_at, last_refreshed_at, expires_at
		  from iam.sessions
		 where user_id = $1::uuid
		   and (not $2 or (created_at, id) < ($3::timestamptz, $4::uuid))
		 order by created_at desc, id desc
		 limit $5`, userID, has, ct, cid, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	items := []SessionRow{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		var sess SessionRow
		if err := rows.Scan(&sess.ID, &sess.Client, &sess.Device, &sess.CreatedAt, &sess.LastRefreshedAt, &sess.ExpiresAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, sess)
		lastT, lastID = sess.CreatedAt, sess.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `select count(*) from iam.sessions where user_id = $1::uuid`, userID).Scan(&total); err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(select 1 from iam.sessions
			 where user_id = $1::uuid and (created_at, id) < ($2::timestamptz, $3::uuid))`,
			userID, lastT, lastID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}

// ListCustomRolesPage pages a workspace's custom roles.
func (s *Store) ListCustomRolesPage(ctx context.Context, workspaceID, cursor string, limit int) ([]CustomRole, string, int, error) {
	limit = clampLimit(limit)
	has, ct, cid, err := pageBounds(cursor)
	if err != nil {
		return nil, "", 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, workspace_id::text, name, rules, version, created_at
		  from iam.custom_roles
		 where workspace_id = $1::uuid
		   and (not $2 or (created_at, id) < ($3::timestamptz, $4::uuid))
		 order by created_at desc, id desc
		 limit $5`, workspaceID, has, ct, cid, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	items := []CustomRole{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		var r CustomRole
		if err := rows.Scan(&r.ID, &r.WorkspaceID, &r.Name, &r.Rules, &r.Version, &r.CreatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, r)
		lastT, lastID = r.CreatedAt, r.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `select count(*) from iam.custom_roles where workspace_id = $1::uuid`, workspaceID).Scan(&total); err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(select 1 from iam.custom_roles
			 where workspace_id = $1::uuid and (created_at, id) < ($2::timestamptz, $3::uuid))`,
			workspaceID, lastT, lastID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}

// ListGroupsPage pages groups platform-wide.
func (s *Store) ListGroupsPage(ctx context.Context, cursor string, limit int) ([]Group, string, int, error) {
	limit = clampLimit(limit)
	has, ct, cid, err := pageBounds(cursor)
	if err != nil {
		return nil, "", 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, source, external_id, name, created_at
		  from iam.groups
		 where (not $1 or (created_at, id) < ($2::timestamptz, $3::uuid))
		 order by created_at desc, id desc
		 limit $4`, has, ct, cid, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	items := []Group{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Source, &g.ExternalID, &g.Name, &g.CreatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, g)
		lastT, lastID = g.CreatedAt, g.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `select count(*) from iam.groups`).Scan(&total); err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(select 1 from iam.groups
			 where (created_at, id) < ($1::timestamptz, $2::uuid))`,
			lastT, lastID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}

// ListServiceAccountsPage pages a workspace's service accounts.
func (s *Store) ListServiceAccountsPage(ctx context.Context, workspaceID, cursor string, limit int) ([]ServiceAccount, string, int, error) {
	limit = clampLimit(limit)
	has, ct, cid, err := pageBounds(cursor)
	if err != nil {
		return nil, "", 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, workspace_id::text, name, description, status, last_used_at, created_at
		  from iam.service_accounts
		 where workspace_id = $1::uuid
		   and (not $2 or (created_at, id) < ($3::timestamptz, $4::uuid))
		 order by created_at desc, id desc
		 limit $5`, workspaceID, has, ct, cid, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	items := []ServiceAccount{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		var sa ServiceAccount
		if err := rows.Scan(&sa.ID, &sa.WorkspaceID, &sa.Name, &sa.Description, &sa.Status, &sa.LastUsedAt, &sa.CreatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, sa)
		lastT, lastID = sa.CreatedAt, sa.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `select count(*) from iam.service_accounts where workspace_id = $1::uuid`, workspaceID).Scan(&total); err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(select 1 from iam.service_accounts
			 where workspace_id = $1::uuid and (created_at, id) < ($2::timestamptz, $3::uuid))`,
			workspaceID, lastT, lastID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}

// ListSATokensPage pages a service account's live tokens.
func (s *Store) ListSATokensPage(ctx context.Context, saID, cursor string, limit int) ([]SATokenRow, string, int, error) {
	limit = clampLimit(limit)
	has, ct, cid, err := pageBounds(cursor)
	if err != nil {
		return nil, "", 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, name, token_prefix, expires_at, last_used_at, created_at
		  from iam.api_tokens
		 where service_account_id = $1::uuid and revoked_at is null
		   and (not $2 or (created_at, id) < ($3::timestamptz, $4::uuid))
		 order by created_at desc, id desc
		 limit $5`, saID, has, ct, cid, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	items := []SATokenRow{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		var t SATokenRow
		if err := rows.Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, t)
		lastT, lastID = t.CreatedAt, t.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		select count(*) from iam.api_tokens
		 where service_account_id = $1::uuid and revoked_at is null`, saID).Scan(&total); err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(select 1 from iam.api_tokens
			 where service_account_id = $1::uuid and revoked_at is null
			   and (created_at, id) < ($2::timestamptz, $3::uuid))`,
			saID, lastT, lastID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}

// CountClusters returns the number of registered clusters (workspace quota).
func (s *Store) CountClusters(ctx context.Context) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `select count(*) from iam.clusters`).Scan(&n)
	return n, err
}

// CountClustersInWorkspace scopes maxClusters to clusters registered for one
// workspace; pre-migration rows with NULL workspace_id do not count.
func (s *Store) CountClustersInWorkspace(ctx context.Context, workspaceID string) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx,
		`select count(*) from iam.clusters where workspace_id = $1::uuid`, workspaceID).Scan(&n)
	return n, err
}

// CountWebhookSubscriptions counts a workspace's live subscriptions.
func (s *Store) CountWebhookSubscriptions(ctx context.Context, workspaceID string) (int, error) {
	var n int
	var ws *string
	if workspaceID != "" {
		ws = &workspaceID
	}
	err := s.Pool.QueryRow(ctx, `
		select count(*) from events.webhook_subscriptions
		 where deleted_at is null and ($1::uuid is null or workspace_id = $1::uuid)`, ws).Scan(&n)
	return n, err
}
