package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrGraceActive        = errors.New("store: workspace grace period has not elapsed")
	ErrAlreadyFinalized   = errors.New("store: workspace already finalized")
	ErrTicketExpired      = errors.New("store: log ticket expired or used")
	AuditPendingDeadline  = 15 * time.Minute
	WorkspaceDeletionGate = 7 * 24 * time.Hour
)

// VerifyTail re-renders the last limit rows of the audit chain and checks
// hash linkage including the row immediately preceding the sample.
func (s *Store) VerifyTail(ctx context.Context, limit int) (AuditVerifyResult, error) {
	res := AuditVerifyResult{Valid: true}
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	rows, err := s.Pool.Query(ctx, `
		select id, time, actor_type, actor_id, action, resource_type, resource_id,
		       request_id, decision_id, prev_hash, entry_hash, payload
		  from (select id, time, actor_type, actor_id, action, resource_type, resource_id,
		               request_id, decision_id, prev_hash, entry_hash, payload
		          from events.audit_log order by id desc limit $1) t
		 order by id asc`, limit)
	if err != nil {
		return res, fmt.Errorf("store: audit tail verify: %w", err)
	}
	defer rows.Close()

	type row struct {
		entry   AuditEntry
		payload []byte
	}
	rowsOut := []row{}
	for rows.Next() {
		var e AuditEntry
		var actorID, decisionID *string
		var payload []byte
		if err := rows.Scan(&e.ID, &e.Time, &e.ActorType, &actorID, &e.Action,
			&e.ResourceType, &e.ResourceID, &e.RequestID, &decisionID,
			&e.PrevHash, &e.EntryHash, &payload); err != nil {
			return res, fmt.Errorf("store: audit tail verify: %w", err)
		}
		if actorID != nil {
			e.ActorID = *actorID
		}
		if decisionID != nil {
			e.DecisionID = *decisionID
		}
		rowsOut = append(rowsOut, row{entry: e, payload: payload})
	}
	if err := rows.Err(); err != nil {
		return res, fmt.Errorf("store: audit tail verify: %w", err)
	}
	if len(rowsOut) == 0 {
		res.HeadHash = zeroHash
		return res, nil
	}

	var prev []byte
	first := rowsOut[0].entry
	err = s.Pool.QueryRow(ctx, `
		select entry_hash from events.audit_log
		 where id < $1::uuid order by id desc limit 1`, first.ID).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return res, fmt.Errorf("store: audit tail predecessor: %w", err)
	}
	for i, r := range rowsOut {
		canonical, err := CanonicalJSON(r.payload)
		if err != nil {
			res.Valid, res.BrokenAt = false, r.entry.ID
			return res, nil
		}
		want := hashInputBytes(r.entry.Time, r.entry.ActorType, r.entry.ActorID, r.entry.Action,
			r.entry.ResourceType, r.entry.ResourceID, r.entry.RequestID, r.entry.DecisionID, canonical)
		wantHash := sha256.Sum256(append(append([]byte(nil), r.entry.PrevHash...), want...))
		if !bytesEqual(wantHash[:], r.entry.EntryHash) || (i > 0 && !bytesEqual(prev, r.entry.PrevHash)) ||
			(i == 0 && prev != nil && !bytesEqual(prev, r.entry.PrevHash)) {
			res.Valid, res.BrokenAt = false, r.entry.ID
			return res, nil
		}
		prev = r.entry.EntryHash
		res.VerifiedRows++
	}
	last := rowsOut[len(rowsOut)-1].entry
	res.HeadID, res.HeadHash = last.ID, last.EntryHash
	return res, nil
}

// AuditVerification is one verifier run record.
type AuditVerification struct {
	ID                 string
	Mode               string
	Valid              bool
	VerifiedRows       int
	HeadID             string
	HeadHash           []byte
	BrokenAt           string
	Err                string
	InterruptedPending int
	Anchored           bool
	StartedAt          time.Time
	FinishedAt         time.Time
}

// RecordAuditVerification persists a verifier outcome.
func (s *Store) RecordAuditVerification(ctx context.Context, v AuditVerification) (AuditVerification, error) {
	if v.ID == "" {
		v.ID = UUIDv7()
	}
	if v.StartedAt.IsZero() {
		v.StartedAt = time.Now().UTC()
	}
	if v.FinishedAt.IsZero() {
		v.FinishedAt = time.Now().UTC()
	}
	_, err := s.Pool.Exec(ctx, `
		insert into events.audit_verifications
		  (id, mode, valid, verified_rows, head_id, head_hash, broken_at, error,
		   interrupted_pending, anchored, started_at, finished_at)
		values ($1::uuid, $2, $3, $4, nullif($5, '')::uuid, $6, nullif($7, '')::uuid,
		        $8, $9, $10, $11, $12)`,
		v.ID, v.Mode, v.Valid, v.VerifiedRows, v.HeadID, v.HeadHash, v.BrokenAt,
		v.Err, v.InterruptedPending, v.Anchored, v.StartedAt, v.FinishedAt)
	return v, err
}

// LatestAuditVerification returns the newest persisted verifier run.
func (s *Store) LatestAuditVerification(ctx context.Context) (AuditVerification, bool, error) {
	var v AuditVerification
	err := s.Pool.QueryRow(ctx, `
		select id::text, mode, valid, verified_rows, coalesce(head_id::text, ''),
		       head_hash, coalesce(broken_at::text, ''), error, interrupted_pending,
		       anchored, started_at, finished_at
		  from events.audit_verifications
		 order by finished_at desc, id desc limit 1`).
		Scan(&v.ID, &v.Mode, &v.Valid, &v.VerifiedRows, &v.HeadID, &v.HeadHash,
			&v.BrokenAt, &v.Err, &v.InterruptedPending, &v.Anchored,
			&v.StartedAt, &v.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuditVerification{}, false, nil
	}
	if err != nil {
		return AuditVerification{}, false, err
	}
	return v, true, nil
}

// WriteAuditAnchor appends a weekly anchor row for the current chain head.
func (s *Store) WriteAuditAnchor(ctx context.Context, headID string, headHash []byte, verifiedRows int) (time.Time, error) {
	if headID == "" || !uuidShape(headID) {
		return time.Time{}, errors.New("store: no audit head to anchor")
	}
	t := time.Now().UTC().Truncate(time.Microsecond)
	_, err := s.Pool.Exec(ctx, `
		insert into events.audit_anchors (id, anchored_at, head_id, head_hash, verified_rows)
		values ($1::uuid, $2, $3::uuid, $4, $5)`,
		UUIDv7(), t, headID, headHash, verifiedRows)
	return t, err
}

// InterruptPendingAudits surfaces write-ahead rows stuck past the deadline by
// marking them interrupted (§6.8).
func (s *Store) InterruptPendingAudits(ctx context.Context, deadline time.Duration) (int64, error) {
	if deadline <= 0 {
		deadline = AuditPendingDeadline
	}
	detail := mustJSON(map[string]any{"reason": "pending past deadline"})
	tag, err := s.Pool.Exec(ctx, `
		update events.audit_log
		   set outcome = 'interrupted', completed_at = now(), outcome_detail = $2
		 where outcome = 'pending' and time < now() - make_interval(secs => $1)`,
		deadline.Seconds(), detail)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// CountPendingInterrupted counts pending rows older than the deadline.
func (s *Store) CountPendingInterrupted(ctx context.Context, deadline time.Duration) (int, error) {
	if deadline <= 0 {
		deadline = AuditPendingDeadline
	}
	var n int
	err := s.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log
		 where outcome = 'pending' and time < now() - make_interval(secs => $1)`,
		deadline.Seconds()).Scan(&n)
	return n, err
}

// WorkspacesReadyToFinalize lists soft-deleted workspaces whose 7-day grace
// has elapsed and that have not yet been finalized.
func (s *Store) WorkspacesReadyToFinalize(ctx context.Context, limit int) ([]Workspace, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, name, display_name, status, quota, settings, created_at, updated_at, deleted_at
		  from iam.workspaces
		 where deleted_at is not null and finalized_at is null
		   and deleted_at <= now() - make_interval(secs => $1)
		 order by deleted_at limit $2`, WorkspaceDeletionGate.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Workspace{}
	for rows.Next() {
		var w Workspace
		if err := rows.Scan(&w.ID, &w.Name, &w.DisplayName, &w.Status, &w.Quota,
			&w.Settings, &w.CreatedAt, &w.UpdatedAt, &w.DeletedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// FinalizeResult reports what the irreversible workspace finalize removed.
type FinalizeResult struct {
	WorkspaceID string
	Name        string
	Namespaces  []string
	Bindings    int64
	Tokens      int64
	Accounts    int64
}

// FinalizeWorkspace performs the irreversible §5.5 finalize in one
// transaction: revoke bindings and service accounts/tokens, drop custom
// roles, mark projects deleted, record reserved pending namespace cleanup
// intent rows (not executed or routed by Core), set the
// workspace deleted, emit io.weftplane.workspace.deleted and record the
// workspace.finalize audit row (write-ahead in the same tx).
func (s *Store) FinalizeWorkspace(ctx context.Context, workspaceID string, audit *AuditEntry) (FinalizeResult, error) {
	var res FinalizeResult
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var name string
	var deletedAt, finalizedAt *time.Time
	err = tx.QueryRow(ctx, `
		select name, deleted_at, finalized_at from iam.workspaces where id = $1::uuid`,
		workspaceID).Scan(&name, &deletedAt, &finalizedAt)
	if errors.Is(err, pgx.ErrNoRows) || deletedAt == nil {
		return res, ErrNotFound
	}
	if err != nil {
		return res, err
	}
	if finalizedAt != nil {
		return res, ErrAlreadyFinalized
	}
	if time.Since(*deletedAt) < WorkspaceDeletionGate {
		return res, ErrGraceActive
	}
	res.WorkspaceID, res.Name = workspaceID, name

	rows, err := tx.Query(ctx, `
		select namespace from iam.projects
		 where workspace_id = $1::uuid and deleted_at is null
		 order by created_at`, workspaceID)
	if err != nil {
		return res, err
	}
	for rows.Next() {
		var ns string
		if err := rows.Scan(&ns); err != nil {
			rows.Close()
			return res, err
		}
		res.Namespaces = append(res.Namespaces, ns)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}

	tag, err := tx.Exec(ctx, `delete from iam.role_bindings where workspace_id = $1::uuid`, workspaceID)
	if err != nil {
		return res, err
	}
	res.Bindings = tag.RowsAffected()

	if _, err := tx.Exec(ctx, `
		update iam.api_tokens set revoked_at = now()
		 where service_account_id in (select id from iam.service_accounts where workspace_id = $1::uuid)
		   and revoked_at is null`, workspaceID); err != nil {
		return res, err
	}
	tag, err = tx.Exec(ctx, `
		delete from iam.api_tokens
		 where service_account_id in (select id from iam.service_accounts where workspace_id = $1::uuid)`,
		workspaceID)
	if err != nil {
		return res, err
	}
	res.Tokens = tag.RowsAffected()

	tag, err = tx.Exec(ctx, `delete from iam.service_accounts where workspace_id = $1::uuid`, workspaceID)
	if err != nil {
		return res, err
	}
	res.Accounts = tag.RowsAffected()

	if _, err := tx.Exec(ctx, `delete from iam.custom_roles where workspace_id = $1::uuid`, workspaceID); err != nil {
		return res, err
	}
	if _, err := tx.Exec(ctx, `
		update iam.projects set deleted_at = coalesce(deleted_at, now())
		 where workspace_id = $1::uuid and deleted_at is null`, workspaceID); err != nil {
		return res, err
	}
	for _, ns := range res.Namespaces {
		if _, err := tx.Exec(ctx, `
			insert into events.workspace_namespace_cleanups (id, workspace_id, namespace)
			values ($1::uuid, $2::uuid, $3)
			on conflict (workspace_id, namespace) do update
			  set status = 'pending', updated_at = now()`,
			UUIDv7(), workspaceID, ns); err != nil {
			return res, err
		}
	}
	if _, err := tx.Exec(ctx, `
		update events.webhook_subscriptions
		   set deleted_at = now(), status = 'paused', updated_at = now()
		 where workspace_id = $1::uuid and deleted_at is null`, workspaceID); err != nil {
		return res, err
	}
	if _, err := tx.Exec(ctx, `
		insert into events.workspace_artifact_tombstones (workspace_id, artifact_id, version_id)
		select distinct workspace_id, data->>'artifactId', coalesce(data->>'versionId', '')
		  from events.events
		 where workspace_id = $1::uuid and type = 'io.weftplane.artifact.published'
		   and data ? 'artifactId'
		on conflict (workspace_id, artifact_id, version_id) do nothing`, workspaceID); err != nil {
		return res, err
	}
	if _, err := tx.Exec(ctx, `
		update iam.workspaces set status = 'deleted', finalized_at = now(), updated_at = now()
		 where id = $1::uuid`, workspaceID); err != nil {
		return res, err
	}
	if err := BumpRBACVersionTx(ctx, tx); err != nil {
		return res, err
	}

	payload := mustJSON(map[string]any{
		"workspaceId": workspaceID, "name": name, "namespaces": res.Namespaces,
		"bindingsRevoked": res.Bindings, "tokensRevoked": res.Tokens, "accountsDeleted": res.Accounts,
	})
	if audit != nil {
		audit.WorkspaceID = workspaceID
		audit.Action = "workspace.finalize"
		audit.ResourceType = "workspace"
		audit.ResourceID = workspaceID
		audit.Payload = payload
		if err := AppendTx(ctx, tx, audit); err != nil {
			return res, err
		}
	} else if err := AppendTx(ctx, tx, &AuditEntry{
		ActorType: "system", Action: "workspace.finalize", ResourceType: "workspace",
		ResourceID: workspaceID, WorkspaceID: workspaceID, Payload: payload,
	}); err != nil {
		return res, err
	}
	if _, err := EmitEventTx(ctx, tx, Event{
		Type:        EventWorkspaceDeleted,
		Subject:     workspaceID,
		WorkspaceID: workspaceID,
		Data:        payload,
	}); err != nil {
		return res, err
	}
	return res, tx.Commit(ctx)
}

// PendingNamespaceCleanups returns pending namespace cleanup intent rows.
// They are a reserved queue with no consumer/routing or agent acknowledgement.
func (s *Store) PendingNamespaceCleanups(ctx context.Context) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		select namespace from events.workspace_namespace_cleanups
		 where status = 'pending' order by created_at`)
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

// LogTicket is a single-use WebSocket log-stream ticket.
type LogTicket struct {
	WorkspaceID   string
	Namespace     string
	ReleaseName   string
	ReleaseUID    string
	SessionID     string
	PrincipalID   string
	PrincipalType string
}

// CreateLogTicket stores a hashed ticket with a TTL.
func (s *Store) CreateLogTicket(ctx context.Context, ticketHash []byte, t LogTicket, ttl time.Duration) error {
	_, err := s.Pool.Exec(ctx, `
		insert into events.log_tickets
		  (ticket_hash, workspace_id, namespace, release_name, release_uid,
		   session_id, principal_id, principal_type, expires_at)
		values ($1, $2::uuid, $3, $4, $5, $6, $7, $8, now() + make_interval(secs => $9))`,
		ticketHash, t.WorkspaceID, t.Namespace, t.ReleaseName, t.ReleaseUID,
		t.SessionID, t.PrincipalID, t.PrincipalType, ttl.Seconds())
	return err
}

// ConsumeLogTicket atomically burns the ticket; expired or reused tickets
// are ErrTicketExpired (mapped to 401 by the handler).
func (s *Store) ConsumeLogTicket(ctx context.Context, ticketHash []byte) (LogTicket, error) {
	var t LogTicket
	err := s.Pool.QueryRow(ctx, `
		update events.log_tickets set used_at = now()
		 where ticket_hash = $1 and used_at is null and expires_at > now()
		returning workspace_id::text, namespace, release_name, release_uid,
		          session_id, principal_id, principal_type`, ticketHash).
		Scan(&t.WorkspaceID, &t.Namespace, &t.ReleaseName, &t.ReleaseUID, &t.SessionID, &t.PrincipalID, &t.PrincipalType)
	if errors.Is(err, pgx.ErrNoRows) {
		return LogTicket{}, ErrTicketExpired
	}
	return t, err
}

// PurgeLogTickets removes expired tickets.
func (s *Store) PurgeLogTickets(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `delete from events.log_tickets where expires_at < now() - interval '1 hour'`)
	return err
}

// AuditChainHeadTime returns the timestamp of the newest audit entry.
func (s *Store) AuditChainHeadTime(ctx context.Context) (time.Time, error) {
	var t *time.Time
	if err := s.Pool.QueryRow(ctx, `select max(time) from events.audit_log`).Scan(&t); err != nil {
		return time.Time{}, err
	}
	if t == nil {
		return time.Time{}, nil
	}
	return *t, nil
}

// WorkspaceArtifactRef names one published artifact version emitted by
// Core for a workspace, sourced from the durable events log.
type WorkspaceArtifactRef struct {
	ArtifactID string
	VersionID  string
}

// WorkspacePublishedArtifacts returns the artifact/version pairs Core
// recorded as published in a workspace so the finalize job can tombstone
// them via the Registry API.
func (s *Store) WorkspacePublishedArtifacts(ctx context.Context, workspaceID string) ([]WorkspaceArtifactRef, error) {
	rows, err := s.Pool.Query(ctx, `
		select distinct data->>'artifactId', coalesce(data->>'versionId', '')
		  from events.events
		 where workspace_id = $1::uuid and type = 'io.weftplane.artifact.published'
		   and data ? 'artifactId'
		 order by 1, 2`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkspaceArtifactRef
	for rows.Next() {
		var r WorkspaceArtifactRef
		if err := rows.Scan(&r.ArtifactID, &r.VersionID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// WorkspaceTombstone is one Registry tombstone target queued for a finalized
// workspace.
type WorkspaceTombstone struct {
	WorkspaceID string
	ArtifactID  string
	VersionID   string
	Attempts    int
}

// SeedWorkspaceTombstones backfills queue rows from retained published events
// for finalized workspaces, covering rows finalized before the queue existed.
func (s *Store) SeedWorkspaceTombstones(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `
		insert into events.workspace_artifact_tombstones (workspace_id, artifact_id, version_id)
		select distinct e.workspace_id, e.data->>'artifactId', coalesce(e.data->>'versionId', '')
		  from events.events e
		  join iam.workspaces w on w.id = e.workspace_id and w.finalized_at is not null
		 where e.type = 'io.weftplane.artifact.published' and e.data ? 'artifactId'
		on conflict (workspace_id, artifact_id, version_id) do nothing`)
	return err
}

// PendingWorkspaceTombstones lists queued tombstones not yet acknowledged by
// the Registry. workspaceID empty selects across all finalized workspaces.
func (s *Store) PendingWorkspaceTombstones(ctx context.Context, workspaceID string, limit int) ([]WorkspaceTombstone, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		select t.workspace_id::text, t.artifact_id, t.version_id, t.attempts
		  from events.workspace_artifact_tombstones t
		  join iam.workspaces w on w.id = t.workspace_id and w.finalized_at is not null
		 where t.status = 'pending'
		   and ($1 = '' or t.workspace_id = $1::uuid)
		 order by t.created_at
		 limit $2`, workspaceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkspaceTombstone
	for rows.Next() {
		var t WorkspaceTombstone
		if err := rows.Scan(&t.WorkspaceID, &t.ArtifactID, &t.VersionID, &t.Attempts); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// MarkWorkspaceTombstoneDone records a successful Registry tombstone.
func (s *Store) MarkWorkspaceTombstoneDone(ctx context.Context, workspaceID, artifactID, versionID string) error {
	_, err := s.Pool.Exec(ctx, `
		update events.workspace_artifact_tombstones
		   set status = 'done', attempts = attempts + 1, last_error = '', updated_at = now()
		 where workspace_id = $1::uuid and artifact_id = $2 and version_id = $3`,
		workspaceID, artifactID, versionID)
	return err
}

// MarkWorkspaceTombstoneFailed records a failed attempt and leaves the row
// pending for the next maintenance pass.
func (s *Store) MarkWorkspaceTombstoneFailed(ctx context.Context, workspaceID, artifactID, versionID, errMsg string) error {
	if len(errMsg) > 1024 {
		errMsg = errMsg[:1024]
	}
	_, err := s.Pool.Exec(ctx, `
		update events.workspace_artifact_tombstones
		   set attempts = attempts + 1, last_error = $4, updated_at = now()
		 where workspace_id = $1::uuid and artifact_id = $2 and version_id = $3`,
		workspaceID, artifactID, versionID, errMsg)
	return err
}
