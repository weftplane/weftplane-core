package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Workspace stores (§4.1 iam.workspaces). Mutations are write-audited per
// §6.8: the pending audit entry joins the mutation's transaction, the
// outcome completes after commit.

var ErrNotFound = errors.New("store: resource not found")

// Workspace is one iam.workspaces row.
type Workspace struct {
	ID          string
	Name        string
	DisplayName string
	Status      string
	Quota       []byte // jsonb, canonical
	Settings    []byte // jsonb, canonical
	CreatedAt   time.Time
	UpdatedAt   time.Time
	DeletedAt   *time.Time
}

// CreateWorkspace inserts the workspace and its write-ahead audit row
// atomically; complete the audit outcome after this returns (the caller
// owns the response).
func (s *Store) CreateWorkspace(ctx context.Context, name, displayName, actorType, actorID, requestID string, quota, settings json.RawMessage, audit *AuditEntry) (Workspace, error) {
	var w Workspace
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return w, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if quota == nil {
		quota = json.RawMessage("{}")
	}
	if settings == nil {
		settings = json.RawMessage("{}")
	}
	w.ID = UUIDv7()
	err = tx.QueryRow(ctx, `
		insert into iam.workspaces (id, name, display_name, quota, settings)
		values ($1::uuid, $2, $3, $4, $5)
		returning name, display_name, status, quota, settings, created_at, updated_at`,
		w.ID, name, displayName, quota, settings,
	).Scan(&w.Name, &w.DisplayName, &w.Status, &w.Quota, &w.Settings, &w.CreatedAt, &w.UpdatedAt)
	if err != nil {
		return w, err
	}

	audit.WorkspaceID = w.ID
	audit.Action = "workspace.create"
	audit.ResourceType = "workspace"
	audit.ResourceID = w.ID
	audit.Payload = mustJSON(map[string]any{"name": name})
	if audit.ActorType == "" {
		audit.ActorType = actorType
		audit.ActorID = actorID
		audit.RequestID = requestID
	}
	if err := AppendTx(ctx, tx, audit); err != nil {
		return w, err
	}
	return w, tx.Commit(ctx)
}

// mustJSON renders deterministic audit payloads.
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// GetWorkspaceByName resolves the citext name (or the uuid) to the row.
func (s *Store) GetWorkspaceByName(ctx context.Context, nameOrID string) (Workspace, error) {
	var w Workspace
	err := s.Pool.QueryRow(ctx, `
		select id::text, name, display_name, status, quota, settings, created_at, updated_at, deleted_at
		  from iam.workspaces
		 where name = $1 or id::text = $1`,
		nameOrID).Scan(&w.ID, &w.Name, &w.DisplayName, &w.Status, &w.Quota, &w.Settings, &w.CreatedAt, &w.UpdatedAt, &w.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Workspace{}, ErrNotFound
	}
	return w, err
}

// ListWorkspaces returns active workspaces newest-first. Cursor pagination
// (§5.1) lands with the contract-test milestone; a1 returns the page plus
// a null cursor.
func (s *Store) ListWorkspaces(ctx context.Context, limit int) ([]Workspace, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, name, display_name, status, quota, settings, created_at, updated_at
		  from iam.workspaces
		 where deleted_at is null
		 order by created_at desc, id
		 limit $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Workspace
	for rows.Next() {
		var w Workspace
		if err := rows.Scan(&w.ID, &w.Name, &w.DisplayName, &w.Status, &w.Quota, &w.Settings, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// UpdateWorkspace patches display_name/quota/settings/status; only the
// present fields change. Write-audited.
func (s *Store) UpdateWorkspace(ctx context.Context, id string, displayName *string, status *string, quota, settings json.RawMessage, audit *AuditEntry) (Workspace, error) {
	if len(quota) == 0 {
		quota = nil
	}
	if len(settings) == 0 {
		settings = nil
	}
	var w Workspace
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return w, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		update iam.workspaces set
		  display_name = coalesce($2, display_name),
		  status = coalesce($3, status),
		  quota = coalesce($4, quota),
		  settings = coalesce($5, settings),
		  updated_at = now()
		 where id = $1::uuid and deleted_at is null`,
		id, displayName, status, quota, settings)
	if err != nil {
		return w, err
	}
	if tag.RowsAffected() == 0 {
		return Workspace{}, ErrNotFound
	}
	if err := tx.QueryRow(ctx, `
		select id::text, name, display_name, status, quota, settings, created_at, updated_at
		  from iam.workspaces where id = $1::uuid`, id,
	).Scan(&w.ID, &w.Name, &w.DisplayName, &w.Status, &w.Quota, &w.Settings, &w.CreatedAt, &w.UpdatedAt); err != nil {
		return w, err
	}

	audit.WorkspaceID = w.ID
	audit.Action = "workspace.update"
	audit.ResourceType = "workspace"
	audit.ResourceID = w.ID
	audit.Payload = mustJSON(map[string]any{"fields": auditFields(displayName, status, quota, settings)})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return w, err
	}
	return w, tx.Commit(ctx)
}

func auditFields(fields ...any) []string {
	var out []string
	for i := 0; i+1 < len(fields); i += 2 {
		if v, ok := fields[i+1].(json.RawMessage); ok && len(v) == 0 {
			continue
		}
		if name, ok := fields[i].(string); ok && fields[i+1] != nil {
			out = append(out, name)
		}
	}
	return out
}

// SoftDeleteWorkspace marks the workspace deleting (§5.5: 7-day grace
// before the irreversible finalize job). Write-audited.
func (s *Store) SoftDeleteWorkspace(ctx context.Context, id string, audit *AuditEntry) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		update iam.workspaces set status = 'deleting', deleted_at = now(), updated_at = now()
		 where id = $1::uuid and deleted_at is null`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	audit.Action = "workspace.delete"
	audit.ResourceType = "workspace"
	audit.ResourceID = id
	audit.Payload = mustJSON(map[string]any{"grace": "7d"})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
