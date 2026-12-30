package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Project stores (§4.1 iam.projects). Read paths for
// the C4 gateway: the CR namespace resolves to the project whose
// authorization scope it carries. §5.2 adds the management surface —
// create/list/patch/soft-delete, all write-audited per §6.8.

type Project struct {
	ID          string
	WorkspaceID string
	Name        string
	DisplayName string
	Namespace   string
	Status      string
	CreatedAt   time.Time
}

// ProjectNamespace mints the project namespace: wp-{ws}-{proj}-{hash8} — the
// first 8 hex chars of sha256(ws+"\x00"+proj) — truncated to 63. The mint
// is deterministic, so a soft-deleted project keeps holding its unique
// namespace and a recreate-same-name collides (409).
func ProjectNamespace(wsName, projName string) string {
	h := sha256.Sum256([]byte(wsName + "\x00" + projName))
	ns := fmt.Sprintf("wp-%s-%s-%x", wsName, projName, h[:4])
	if len(ns) > 63 {
		ns = ns[:63]
	}
	return ns
}

// GetProjectByNamespace resolves the project owning a CR namespace within a
// workspace (namespaces are unique and project-scoped).
func (s *Store) GetProjectByNamespace(ctx context.Context, workspaceID, namespace string) (Project, error) {
	var p Project
	err := s.Pool.QueryRow(ctx, `
		select id::text, workspace_id::text, name, display_name, namespace, status, created_at
		  from iam.projects
		 where workspace_id = $1::uuid and namespace = $2 and deleted_at is null`,
		workspaceID, namespace).Scan(&p.ID, &p.WorkspaceID, &p.Name, &p.DisplayName, &p.Namespace, &p.Status, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}

// GetProjectByName resolves a project by name within a workspace.
func (s *Store) GetProjectByName(ctx context.Context, workspaceID, name string) (Project, error) {
	var p Project
	err := s.Pool.QueryRow(ctx, `
		select id::text, workspace_id::text, name, display_name, namespace, status, created_at
		  from iam.projects
		 where workspace_id = $1::uuid and name = $2 and deleted_at is null`,
		workspaceID, name).Scan(&p.ID, &p.WorkspaceID, &p.Name, &p.DisplayName, &p.Namespace, &p.Status, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}

// ListProjectNamespaces returns the live CR namespaces of a workspace's
// projects (the C4 list surface fans out over them).
func (s *Store) ListProjectNamespaces(ctx context.Context, workspaceID string) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		select namespace from iam.projects
		 where workspace_id = $1::uuid and deleted_at is null
		 order by created_at`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ns string
		if err := rows.Scan(&ns); err != nil {
			return nil, err
		}
		out = append(out, ns)
	}
	return out, rows.Err()
}

// CreateProject inserts the project with its namespace and its
// write-ahead audit row atomically; complete the audit outcome after this
// returns. A duplicate (live or soft-deleted — the namespace mint is
// deterministic) surfaces as the driver's unique-violation error.
func (s *Store) CreateProject(ctx context.Context, workspaceID, wsName, name string, audit *AuditEntry) (Project, error) {
	return s.CreateProjectWithDisplayName(ctx, workspaceID, wsName, name, name, audit)
}

// CreateProjectWithDisplayName is CreateProject with an explicit
// display_name (defaults to the name when empty).
func (s *Store) CreateProjectWithDisplayName(ctx context.Context, workspaceID, wsName, name, displayName string, audit *AuditEntry) (Project, error) {
	if displayName == "" {
		displayName = name
	}
	var p Project
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return p, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	p.ID = UUIDv7()
	p.Namespace = ProjectNamespace(wsName, name)
	err = tx.QueryRow(ctx, `
		insert into iam.projects (id, workspace_id, name, display_name, namespace)
		values ($1::uuid, $2::uuid, $3::text, $4::text, $5)
		returning workspace_id::text, name, display_name, namespace, status, created_at`,
		p.ID, workspaceID, name, displayName, p.Namespace,
	).Scan(&p.WorkspaceID, &p.Name, &p.DisplayName, &p.Namespace, &p.Status, &p.CreatedAt)
	if err != nil {
		return p, err
	}

	audit.WorkspaceID = p.WorkspaceID
	audit.Action = "project.create"
	audit.ResourceType = "project"
	audit.ResourceID = p.ID
	audit.Payload = mustJSON(map[string]any{"name": name, "displayName": p.DisplayName, "namespace": p.Namespace})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return p, err
	}
	return p, tx.Commit(ctx)
}

// ListProjects pages a workspace's live projects newest-first, cursor-paged
// (§5.1: opaque cursor {k,i,d}, keyset on (created_at, id) desc, default 50
// / max 500). nextCursor is handed only when a successor row actually
// exists. Returns the page, the next cursor ("" = end), and the total.
func (s *Store) ListProjects(ctx context.Context, workspaceID, cursor string, limit int) ([]Project, string, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	hasCursor := cursor != ""
	var curTime *time.Time
	var curID *string
	if hasCursor {
		t, id, err := decodePageCursor(cursor)
		if err != nil {
			return nil, "", 0, err
		}
		curTime, curID = &t, &id
	}

	rows, err := s.Pool.Query(ctx, `
		select id::text, workspace_id::text, name, display_name, namespace, status, created_at
		  from iam.projects
		 where workspace_id = $1::uuid and deleted_at is null
		   and (not $2 or (created_at, id) < ($3::timestamptz, $4::uuid))
		 order by created_at desc, id desc
		 limit $5`,
		workspaceID, hasCursor, curTime, curID, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()

	items := []Project{}
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.WorkspaceID, &p.Name, &p.DisplayName, &p.Namespace, &p.Status, &p.CreatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}

	var total int
	if err := s.Pool.QueryRow(ctx,
		`select count(*) from iam.projects where workspace_id = $1::uuid and deleted_at is null`,
		workspaceID).Scan(&total); err != nil {
		return nil, "", 0, err
	}

	next := ""
	if len(items) > 0 {
		last := items[len(items)-1]
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(
				select 1 from iam.projects
				 where workspace_id = $1::uuid and deleted_at is null
				   and (created_at, id) < ($2::timestamptz, $3::uuid))`,
			workspaceID, last.CreatedAt, last.ID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(last.CreatedAt, last.ID)
		}
	}
	return items, next, total, nil
}

// PatchProject patches displayName and/or status; only present fields
// change. Write-audited.
func (s *Store) PatchProject(ctx context.Context, workspaceID, name string, displayName, status *string, audit *AuditEntry) (Project, error) {
	var p Project
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return p, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		update iam.projects set
		  display_name = coalesce($3, display_name),
		  status = coalesce($4, status)
		 where workspace_id = $1::uuid and name = $2 and deleted_at is null`,
		workspaceID, name, displayName, status)
	if err != nil {
		return p, err
	}
	if tag.RowsAffected() == 0 {
		return Project{}, ErrNotFound
	}
	if err := tx.QueryRow(ctx, `
		select id::text, workspace_id::text, name, display_name, namespace, status, created_at
		  from iam.projects
		 where workspace_id = $1::uuid and name = $2 and deleted_at is null`,
		workspaceID, name,
	).Scan(&p.ID, &p.WorkspaceID, &p.Name, &p.DisplayName, &p.Namespace, &p.Status, &p.CreatedAt); err != nil {
		return p, err
	}

	fields := []string{}
	payload := map[string]any{}
	if displayName != nil {
		fields = append(fields, "displayName")
		payload["displayName"] = *displayName
	}
	if status != nil {
		fields = append(fields, "status")
		payload["status"] = *status
	}
	payload["fields"] = fields
	audit.WorkspaceID = p.WorkspaceID
	audit.Action = "project.update"
	audit.ResourceType = "project"
	audit.ResourceID = p.ID
	audit.Payload = mustJSON(payload)
	if err := AppendTx(ctx, tx, audit); err != nil {
		return p, err
	}
	return p, tx.Commit(ctx)
}

// PatchProjectStatus is the status-only wrapper over PatchProject.
func (s *Store) PatchProjectStatus(ctx context.Context, workspaceID, name, status string, audit *AuditEntry) (Project, error) {
	return s.PatchProject(ctx, workspaceID, name, nil, &status, audit)
}

// SoftDeleteProject marks the project deleted; the row (and its unique
// namespace) is retained, so a same-name recreate is a 409.
// Write-audited.
func (s *Store) SoftDeleteProject(ctx context.Context, workspaceID, name string, audit *AuditEntry) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id string
	err = tx.QueryRow(ctx, `
		update iam.projects set deleted_at = now()
		 where workspace_id = $1::uuid and name = $2 and deleted_at is null
		returning id::text`,
		workspaceID, name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	audit.WorkspaceID = workspaceID
	audit.Action = "project.delete"
	audit.ResourceType = "project"
	audit.ResourceID = id
	audit.Payload = mustJSON(map[string]any{"name": name})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
