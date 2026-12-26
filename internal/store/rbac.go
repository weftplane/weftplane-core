package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/weftplane/weftplane-core/internal/rbac"
)

// RBAC step-1 collection (§6.2) and the snapshot-cache version stamp.
// Queries are parameterized; the stamp bump is a plain unconditional
// counter but is only ever called inside the write transaction it
// invalidates for.

// bindingsWhere is the §6.2 step-1 subject match shared by the evaluator
// collection and the whoami render: a user's own rows plus its OIDC
// groups' (group-derived access is fixed at session creation, §6.1); a
// service account matches its own id only.
const bindingsWhere = ` where (b.subject_type = $1 and b.subject_id = $2::uuid)
		    or ($3 and b.subject_type = 'group' and b.subject_id = any($4::uuid[]))`

// groupAllowed reports whether the group clause can match at all.
func groupAllowed(subjectType string, groupIDs []string) bool {
	return subjectType == rbac.SubjectUser && len(groupIDs) > 0
}

// CollectBindings loads a principal's bindings for §6.2 evaluation. Custom
// roles expand at their current version — the §4.1 sketch's per-binding
// version pin has no column to pin with.
func (s *Store) CollectBindings(ctx context.Context, subjectType, subjectID string, groupIDs []string) ([]rbac.Binding, error) {
	rows, err := s.Pool.Query(ctx, `
		select b.scope, b.workspace_id::text, b.project_id::text,
		       b.resource_type, b.resource_id,
		       b.role_name, cr.rules
		  from iam.role_bindings b
		  left join iam.custom_roles cr on cr.id = b.custom_role_id`+
		bindingsWhere,
		subjectType, subjectID, groupAllowed(subjectType, groupIDs), groupIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []rbac.Binding
	for rows.Next() {
		var b rbac.Binding
		var rules []byte
		if err := rows.Scan(&b.Scope, &b.WorkspaceID, &b.ProjectID,
			&b.ResourceType, &b.ResourceID, &b.RoleName, &rules); err != nil {
			return nil, err
		}
		if rules != nil {
			if err := json.Unmarshal(rules, &b.CustomRules); err != nil {
				return nil, fmt.Errorf("store: custom role rules: %w", err)
			}
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// RoleBindingRow is one binding rendered for /v1/whoami (§5.2): display
// names resolved, subject and role references intact.
type RoleBindingRow struct {
	ID           string
	Scope        string
	WorkspaceID  *string
	Workspace    *string
	Project      *string
	ResourceType *string
	ResourceID   *string
	RoleName     *string
	CustomRoleID *string
	SubjectType  string
	SubjectID    string
	CreatedAt    time.Time
}

// ListBindings is the whoami view of CollectBindings: same subject match,
// display names joined.
func (s *Store) ListBindings(ctx context.Context, subjectType, subjectID string, groupIDs []string) ([]RoleBindingRow, error) {
	rows, err := s.Pool.Query(ctx, `
		select b.id::text, b.scope, b.workspace_id::text, w.name, pr.name,
		       b.resource_type, b.resource_id,
		       b.role_name, cr.id::text,
		       b.subject_type, b.subject_id::text, b.created_at
		  from iam.role_bindings b
		  left join iam.workspaces w on w.id = b.workspace_id
		  left join iam.projects pr on pr.id = b.project_id
		  left join iam.custom_roles cr on cr.id = b.custom_role_id`+
		bindingsWhere,
		subjectType, subjectID, groupAllowed(subjectType, groupIDs), groupIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RoleBindingRow
	for rows.Next() {
		var b RoleBindingRow
		if err := rows.Scan(&b.ID, &b.Scope, &b.WorkspaceID, &b.Workspace, &b.Project,
			&b.ResourceType, &b.ResourceID,
			&b.RoleName, &b.CustomRoleID,
			&b.SubjectType, &b.SubjectID, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// RBACVersion reads the §6.2 invalidation stamp (one indexed read per
// request; the snapshot cache compares it before reusing bindings).
func (s *Store) RBACVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.Pool.QueryRow(ctx, `select version from iam.rbac_version where id = true`).Scan(&v)
	return v, err
}

// BumpRBACVersion invalidates every replica's snapshot caches; call inside
// the same transaction as the binding/role write it accompanies.
func (s *Store) BumpRBACVersion(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `update iam.rbac_version set version = version + 1, bumped_at = now() where id = true`)
	return err
}

// BumpRBACVersionTx is the transaction-scoped form for write paths. The
// upsert self-heals a stamp row missing from a not-yet-migrated database.
func BumpRBACVersionTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `
		insert into iam.rbac_version (id, version) values (true, 1)
		on conflict (id) do update
		  set version = iam.rbac_version.version + 1, bumped_at = now()`)
	return err
}

// ErrRoleInUse reports a custom-role delete refused because bindings still
// reference it (§5.2 documents the 409).
var ErrRoleInUse = errors.New("store: custom role is referenced by bindings")

// BindingCreate carries a §5.2 role-binding insert. WorkspaceID/ProjectID
// are "" where the scope geometry wants NULL; exactly one of RoleName /
// CustomRoleID is set.
type BindingCreate struct {
	Scope        string
	WorkspaceID  string
	ProjectID    string
	ResourceType string
	ResourceID   string
	RoleName     string
	CustomRoleID string
	SubjectType  string
	SubjectID    string
	CreatedBy    string
}

// CreateBinding inserts the binding, bumps the snapshot stamp, and joins
// the write-ahead audit row — all in one transaction. Returns the rendered
// row (display names resolved, §5.2 RoleBinding shape).
func (s *Store) CreateBinding(ctx context.Context, b BindingCreate, audit *AuditEntry) (RoleBindingRow, error) {
	var row RoleBindingRow
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return row, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id string
	var createdAt time.Time
	err = tx.QueryRow(ctx, `
		insert into iam.role_bindings
		  (id, workspace_id, project_id, resource_type, resource_id,
		   scope, role_name, custom_role_id, subject_type, subject_id, created_by)
		values ($1::uuid, nullif($2,'')::uuid, nullif($3,'')::uuid,
		        nullif($4,''), nullif($5,''), $6,
		        nullif($7,''), nullif($8,'')::uuid, $9, $10::uuid, $11::uuid)
		returning id::text, created_at`,
		UUIDv7(), b.WorkspaceID, b.ProjectID, b.ResourceType, b.ResourceID,
		b.Scope, b.RoleName, b.CustomRoleID, b.SubjectType, b.SubjectID, b.CreatedBy,
	).Scan(&id, &createdAt)
	if err != nil {
		return row, err
	}
	if err := BumpRBACVersionTx(ctx, tx); err != nil {
		return row, err
	}

	audit.WorkspaceID = b.WorkspaceID
	audit.Action = "binding.create"
	audit.ResourceType = "role_binding"
	audit.ResourceID = id
	role := map[string]any{}
	if b.RoleName != "" {
		role["name"] = b.RoleName
	} else {
		role["customRoleId"] = b.CustomRoleID
	}
	payload := map[string]any{"scope": b.Scope, "role": role,
		"subject": map[string]any{"type": b.SubjectType, "id": b.SubjectID}}
	if b.ProjectID != "" {
		payload["projectId"] = b.ProjectID
	}
	if b.ResourceType != "" {
		payload["resource"] = b.ResourceType + "/" + b.ResourceID
	}
	audit.Payload = mustJSON(payload)
	if err := AppendTx(ctx, tx, audit); err != nil {
		return row, err
	}
	if err := tx.Commit(ctx); err != nil {
		return row, err
	}

	row, err = s.getBindingRow(ctx, id)
	return row, err
}

// getBindingRow renders one binding with its display-name joins (the
// §5.2 RoleBinding wire shape).
func (s *Store) getBindingRow(ctx context.Context, id string) (RoleBindingRow, error) {
	var b RoleBindingRow
	err := s.Pool.QueryRow(ctx, `
		select b.id::text, b.scope, b.workspace_id::text, w.name, pr.name,
		       b.resource_type, b.resource_id,
		       b.role_name, cr.id::text,
		       b.subject_type, b.subject_id::text, b.created_at
		  from iam.role_bindings b
		  left join iam.workspaces w on w.id = b.workspace_id
		  left join iam.projects pr on pr.id = b.project_id
		  left join iam.custom_roles cr on cr.id = b.custom_role_id
		 where b.id = $1::uuid`, id,
	).Scan(&b.ID, &b.Scope, &b.WorkspaceID, &b.Workspace, &b.Project,
		&b.ResourceType, &b.ResourceID,
		&b.RoleName, &b.CustomRoleID,
		&b.SubjectType, &b.SubjectID, &b.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RoleBindingRow{}, ErrNotFound
	}
	return b, err
}

// DeleteBinding removes the scope-matched binding (the §5.2 delete routes
// are scope-strict: a binding outside the route's scope or tenancy is
// ErrNotFound — no existence leak). Bumps the snapshot stamp and joins the
// write-ahead audit row.
func (s *Store) DeleteBinding(ctx context.Context, bindingID, scope, workspaceID, projectID string, audit *AuditEntry) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		delete from iam.role_bindings
		 where id = $1::uuid and scope = $2
		   and workspace_id is not distinct from nullif($3,'')::uuid
		   and project_id  is not distinct from nullif($4,'')::uuid`,
		bindingID, scope, workspaceID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err := BumpRBACVersionTx(ctx, tx); err != nil {
		return err
	}

	audit.WorkspaceID = workspaceID
	audit.Action = "binding.delete"
	audit.ResourceType = "role_binding"
	audit.ResourceID = bindingID
	audit.Payload = mustJSON(map[string]any{"scope": scope})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListBindingsByScope pages a §5.2 binding list, D2-cursored (§5.1 keyset
// on (created_at, id) desc, default 50 / max 500). Scope selects the route's
// leg: platform (no tenancy), workspace, or project. Returns the page, the
// next cursor ("" = end), and the total over the filter.
func (s *Store) ListBindingsByScope(ctx context.Context, scope, workspaceID, projectID, cursor string, limit int) ([]RoleBindingRow, string, int, error) {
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

	tenancy := ""
	var tenancyArgs []any
	switch scope {
	case "platform":
		tenancy = ` where b.scope = 'platform'`
	case "workspace":
		tenancyArgs = append(tenancyArgs, workspaceID)
		tenancy = fmt.Sprintf(` where b.scope = 'workspace' and b.workspace_id = $%d::uuid`, len(tenancyArgs))
	case "project":
		tenancyArgs = append(tenancyArgs, workspaceID, projectID)
		tenancy = fmt.Sprintf(` where b.scope = 'project' and b.workspace_id = $%d::uuid and b.project_id = $%d::uuid`, len(tenancyArgs)-1, len(tenancyArgs))
	case "resource":
		tenancyArgs = append(tenancyArgs, workspaceID, projectID)
		tenancy = fmt.Sprintf(` where b.scope = 'resource' and b.workspace_id = $%d::uuid and b.project_id = $%d::uuid`, len(tenancyArgs)-1, len(tenancyArgs))
	case "project-resource":
		// Project-path listing: both scopes anchored to the project.
		tenancyArgs = append(tenancyArgs, workspaceID, projectID)
		tenancy = fmt.Sprintf(` where b.scope in ('project','resource') and b.workspace_id = $%d::uuid and b.project_id = $%d::uuid`, len(tenancyArgs)-1, len(tenancyArgs))
	default:
		return nil, "", 0, fmt.Errorf("store: unknown binding scope %q", scope)
	}

	query := `
		select b.id::text, b.scope, b.workspace_id::text, w.name, pr.name,
		       b.resource_type, b.resource_id,
		       b.role_name, cr.id::text,
		       b.subject_type, b.subject_id::text, b.created_at
		  from iam.role_bindings b
		  left join iam.workspaces w on w.id = b.workspace_id
		  left join iam.projects pr on pr.id = b.project_id
		  left join iam.custom_roles cr on cr.id = b.custom_role_id` + tenancy
	if hasCursor {
		args := append(append([]any{}, tenancyArgs...), curTime, curID)
		n := len(args)
		query += fmt.Sprintf(` and (b.created_at, b.id) < ($%d::timestamptz, $%d::uuid)`, n-1, n)
		args = append(args, limit)
		query += fmt.Sprintf(` order by b.created_at desc, b.id desc limit $%d`, len(args))
		rows, err := s.Pool.Query(ctx, query, args...)
		return scanBindingPage(ctx, s, rows, err, tenancy, tenancyArgs)
	}
	args := append(append([]any{}, tenancyArgs...), limit)
	query += fmt.Sprintf(` order by b.created_at desc, b.id desc limit $%d`, len(args))
	rows, err := s.Pool.Query(ctx, query, args...)
	return scanBindingPage(ctx, s, rows, err, tenancy, tenancyArgs)
}

// scanBindingPage drains the page query, then counts the total over the
// filter (no cursor predicate — the total is not a remaining-count) and
// probes for a successor row.
func scanBindingPage(ctx context.Context, s *Store, rows pgx.Rows, qerr error, tenancy string, tenancyArgs []any) ([]RoleBindingRow, string, int, error) {
	if qerr != nil {
		return nil, "", 0, qerr
	}
	defer rows.Close()

	items := []RoleBindingRow{}
	for rows.Next() {
		var b RoleBindingRow
		if err := rows.Scan(&b.ID, &b.Scope, &b.WorkspaceID, &b.Workspace, &b.Project,
			&b.ResourceType, &b.ResourceID,
			&b.RoleName, &b.CustomRoleID,
			&b.SubjectType, &b.SubjectID, &b.CreatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, b)
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}

	var total int
	if err := s.Pool.QueryRow(ctx,
		`select count(*) from iam.role_bindings b`+tenancy, tenancyArgs...).Scan(&total); err != nil {
		return nil, "", 0, err
	}

	next := ""
	if len(items) > 0 {
		last := items[len(items)-1]
		probeArgs := append(append([]any{}, tenancyArgs...), last.CreatedAt, last.ID)
		n := len(probeArgs)
		var more bool
		if err := s.Pool.QueryRow(ctx,
			`select exists(select 1 from iam.role_bindings b`+tenancy+
				fmt.Sprintf(` and (b.created_at, b.id) < ($%d::timestamptz, $%d::uuid))`, n-1, n),
			probeArgs...).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(last.CreatedAt, last.ID)
		}
	}
	return items, next, total, nil
}

// CustomRole is one iam.custom_roles row. WorkspaceID "" is a platform-
// scope role; Rules is the raw jsonb rules array.
type CustomRole struct {
	ID          string
	WorkspaceID string
	Name        string
	Rules       []byte
	Version     int
	CreatedAt   time.Time
}

// CreateCustomRole inserts the role (version 1) with its write-ahead audit
// row. No snapshot bump: nothing can reference a brand-new role, so no
// evaluation can change.
func (s *Store) CreateCustomRole(ctx context.Context, workspaceID, name string, rules []byte, audit *AuditEntry) (CustomRole, error) {
	var r CustomRole
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return r, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	r.ID = UUIDv7()
	err = tx.QueryRow(ctx, `
		insert into iam.custom_roles (id, workspace_id, name, rules)
		values ($1::uuid, $2::uuid, $3, $4)
		returning workspace_id::text, name, rules, version, created_at`,
		r.ID, workspaceID, name, rules,
	).Scan(&r.WorkspaceID, &r.Name, &r.Rules, &r.Version, &r.CreatedAt)
	if err != nil {
		return r, err
	}

	audit.WorkspaceID = r.WorkspaceID
	audit.Action = "role.create"
	audit.ResourceType = "custom_role"
	audit.ResourceID = r.ID
	audit.Payload = mustJSON(map[string]any{"name": name})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return r, err
	}
	return r, tx.Commit(ctx)
}

// GetCustomRole resolves one workspace's custom role; a role outside the
// workspace is ErrNotFound (no existence leak).
func (s *Store) GetCustomRole(ctx context.Context, workspaceID, roleID string) (CustomRole, error) {
	var r CustomRole
	err := s.Pool.QueryRow(ctx, `
		select id::text, workspace_id::text, name, rules, version, created_at
		  from iam.custom_roles
		 where id = $1::uuid and workspace_id = $2::uuid`,
		roleID, workspaceID,
	).Scan(&r.ID, &r.WorkspaceID, &r.Name, &r.Rules, &r.Version, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return CustomRole{}, ErrNotFound
	}
	return r, err
}

// GetCustomRoleByID resolves a custom role by id alone: binding creation
// validates role tenancy from the resolved row (workspace-scope bindings
// demand the role's workspace; platform-scope bindings demand a
// workspace_id-null role).
func (s *Store) GetCustomRoleByID(ctx context.Context, roleID string) (CustomRole, error) {
	var r CustomRole
	err := s.Pool.QueryRow(ctx, `
		select id::text, coalesce(workspace_id::text, ''), name, rules, version, created_at
		  from iam.custom_roles
		 where id = $1::uuid`,
		roleID,
	).Scan(&r.ID, &r.WorkspaceID, &r.Name, &r.Rules, &r.Version, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return CustomRole{}, ErrNotFound
	}
	return r, err
}

// ListCustomRoles returns the workspace's custom roles newest-first,
// bounded to the newest 500 (the §5.2 list carries no cursor).
func (s *Store) ListCustomRoles(ctx context.Context, workspaceID string, limit int) ([]CustomRole, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, workspace_id::text, name, rules, version, created_at
		  from iam.custom_roles
		 where workspace_id = $1::uuid
		 order by created_at desc, id desc
		 limit $2`, workspaceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CustomRole{}
	for rows.Next() {
		var r CustomRole
		if err := rows.Scan(&r.ID, &r.WorkspaceID, &r.Name, &r.Rules, &r.Version, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PatchCustomRole overwrites name/rules and bumps the version (§5.2: the
// recorded exception stands — bindings expand at the current version), bumping
// the snapshot stamp so live collections re-expand. Write-audited.
func (s *Store) PatchCustomRole(ctx context.Context, workspaceID, roleID string, name *string, rules []byte, audit *AuditEntry) (CustomRole, error) {
	var r CustomRole
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return r, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		update iam.custom_roles set
		  name = coalesce($3, name),
		  rules = coalesce($4, rules),
		  version = version + 1
		 where id = $1::uuid and workspace_id = $2::uuid`,
		roleID, workspaceID, name, rules)
	if err != nil {
		return r, err
	}
	if tag.RowsAffected() == 0 {
		return CustomRole{}, ErrNotFound
	}
	if err := tx.QueryRow(ctx, `
		select id::text, workspace_id::text, name, rules, version, created_at
		  from iam.custom_roles
		 where id = $1::uuid and workspace_id = $2::uuid`,
		roleID, workspaceID,
	).Scan(&r.ID, &r.WorkspaceID, &r.Name, &r.Rules, &r.Version, &r.CreatedAt); err != nil {
		return r, err
	}
	if err := BumpRBACVersionTx(ctx, tx); err != nil {
		return r, err
	}

	audit.WorkspaceID = r.WorkspaceID
	audit.Action = "role.update"
	audit.ResourceType = "custom_role"
	audit.ResourceID = r.ID
	audit.Payload = mustJSON(map[string]any{
		"fields": auditFields("name", name, "rules", json.RawMessage(rules)), "version": r.Version,
	})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return r, err
	}
	return r, tx.Commit(ctx)
}

// DeleteCustomRole removes the role in a single guarded statement — the
// NOT-EXISTS predicate makes a binding-referenced delete a no-op, and the
// follow-up probe distinguishes ErrNotFound from ErrRoleInUse (§5.2: 409).
func (s *Store) DeleteCustomRole(ctx context.Context, workspaceID, roleID string, audit *AuditEntry) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var name string
	err = tx.QueryRow(ctx, `
		delete from iam.custom_roles
		 where id = $1::uuid and workspace_id = $2::uuid
		   and not exists (select 1 from iam.role_bindings b where b.custom_role_id = iam.custom_roles.id)
		returning name`,
		roleID, workspaceID).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := s.Pool.QueryRow(ctx,
			`select exists(select 1 from iam.custom_roles where id = $1::uuid and workspace_id = $2::uuid)`,
			roleID, workspaceID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrRoleInUse
		}
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	audit.WorkspaceID = workspaceID
	audit.Action = "role.delete"
	audit.ResourceType = "custom_role"
	audit.ResourceID = roleID
	audit.Payload = mustJSON(map[string]any{"name": name})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
