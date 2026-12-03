package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrAlreadyCompleted reports a completion race: the outcome was recorded by
// a concurrent caller (the guarded UPDATE matched zero rows).
var ErrAlreadyCompleted = errors.New("store: audit entry already completed")

// ErrInvalidCursor reports a malformed page cursor (§5.1: opaque
// base64url JSON {k,i,d}).
var ErrInvalidCursor = errors.New("store: invalid audit cursor")

// AuditEntry is one hash-chained decision record (§4.2). Outcome/completion
// columns are EXCLUDED from the chain hash; a single guarded completion
// UPDATE cannot invalidate the chain.
type AuditEntry struct {
	ID            string
	Time          time.Time
	ActorType     string
	ActorID       string // "" → null
	ActorDisplay  string
	WorkspaceID   string // "" → null
	Action        string
	ResourceType  string
	ResourceID    string
	RequestID     string
	DecisionID    string // "" → null
	Payload       []byte // raw JSON; canonicalized before store + hash
	PrevHash      []byte
	EntryHash     []byte
	Outcome       string
	CompletedAt   *time.Time
	OutcomeDetail []byte
}

// AuditVerifyResult is the chain verification outcome (GET /v1/audit/verify).
type AuditVerifyResult struct {
	Valid        bool
	VerifiedRows int
	HeadID       string
	HeadHash     []byte
	BrokenAt     string `json:",omitempty"` // first failing entry id
}

var zeroHash = make([]byte, sha256.Size)

// Append write-ahead inserts the entry in its own transaction (standalone
// audit writes); the decision record commits atomically with the mutation
// it guards. For §6.8 write-ahead inside a mutation, use AppendTx with that
// transaction.
func (s *Store) Append(ctx context.Context, e *AuditEntry) error {
	if err := prepAuditEntry(e); err != nil {
		return err
	}
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("store: audit append: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := appendTx(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AppendTx is the §6.8 in-mutation form: the pending entry joins the
// caller's transaction so the decision record commits (or rolls back)
// atomically with the mutation. Outcome completion stays a separate guarded
// UPDATE after commit (write-ahead pattern).
func AppendTx(ctx context.Context, tx pgx.Tx, e *AuditEntry) error {
	if err := prepAuditEntry(e); err != nil {
		return err
	}
	return appendTx(ctx, tx, e)
}

// prepAuditEntry assigns identity/time and canonicalizes the payload.
func prepAuditEntry(e *AuditEntry) error {
	if e.ID == "" {
		e.ID = UUIDv7()
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC().Truncate(time.Microsecond) // match timestamptz precision
	canonical, err := CanonicalJSON(e.Payload)
	if err != nil {
		return fmt.Errorf("store: audit append: %w", err)
	}
	e.Payload = canonical
	return nil
}

func appendTx(ctx context.Context, tx pgx.Tx, e *AuditEntry) error {
	// Serialize appends on the chain head (correctness absolute, volume low).
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtext('events.audit_log'))`); err != nil {
		return fmt.Errorf("store: audit append lock: %w", err)
	}
	if _, err := tx.Exec(ctx, `select events.ensure_audit_partition($1)`, e.Time); err != nil {
		return fmt.Errorf("store: audit append partition: %w", err)
	}
	prev := zeroHash
	var headHash []byte
	err := tx.QueryRow(ctx,
		`select entry_hash from events.audit_log order by id desc limit 1`).Scan(&headHash)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return fmt.Errorf("store: audit append head: %w", err)
	default:
		prev = headHash
	}
	e.PrevHash = append([]byte(nil), prev...)
	e.EntryHash = auditEntryHash(e)

	_, err = tx.Exec(ctx, `insert into events.audit_log
		(id, time, actor_type, actor_id, actor_display, workspace_id, action,
		 resource_type, resource_id, request_id, decision_id, prev_hash, entry_hash, payload, outcome)
		values ($1,$2,$3,nullif($4,'')::uuid,$5,nullif($6,'')::uuid,$7,$8,$9,$10,
		 nullif($11,'')::uuid,$12,$13,$14,'pending')`,
		e.ID, e.Time, e.ActorType, e.ActorID, e.ActorDisplay, e.WorkspaceID,
		e.Action, e.ResourceType, e.ResourceID, e.RequestID, e.DecisionID,
		e.PrevHash, e.EntryHash, e.Payload)
	if err != nil {
		return fmt.Errorf("store: audit append: %w", err)
	}
	return nil
}

// Complete records the outcome via a single guarded UPDATE — WHERE
// outcome='pending' + rows-affected (review I-G2): a completion cannot
// overwrite a recorded outcome, and zero rows ⇒ ErrAlreadyCompleted. The
// audit DB role grants UPDATE only on (outcome, completed_at, outcome_detail).
func (s *Store) Complete(ctx context.Context, id, outcome string, detail []byte) error {
	tag, err := s.Pool.Exec(ctx,
		`update events.audit_log set outcome=$2, completed_at=now(), outcome_detail=$3
		 where id=$1::uuid and outcome='pending'`, id, outcome, detail)
	if err != nil {
		return fmt.Errorf("store: audit complete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrAlreadyCompleted
	}
	return nil
}

// Verify re-renders every row's hash from the hash-covered columns and
// checks chain linkage. The re-render is byte-identical to Append's input
// (UTC RFC3339Nano micro-truncated time, canonical payload bytes via the
// same encoder over the jsonb round-trip).
func (s *Store) Verify(ctx context.Context) (AuditVerifyResult, error) {
	res := AuditVerifyResult{Valid: true}
	rows, err := s.Pool.Query(ctx, `select id, time, actor_type, actor_id, action,
		resource_type, resource_id, request_id, decision_id, prev_hash, entry_hash, payload
		from events.audit_log order by id`)
	if err != nil {
		return res, fmt.Errorf("store: audit verify: %w", err)
	}
	defer rows.Close()

	var prev []byte
	for rows.Next() {
		var e AuditEntry
		var actorID, decisionID *string
		var payload []byte
		if err := rows.Scan(&e.ID, &e.Time, &e.ActorType, &actorID, &e.Action,
			&e.ResourceType, &e.ResourceID, &e.RequestID, &decisionID,
			&e.PrevHash, &e.EntryHash, &payload); err != nil {
			return res, fmt.Errorf("store: audit verify: %w", err)
		}
		if actorID != nil {
			e.ActorID = *actorID
		}
		if decisionID != nil {
			e.DecisionID = *decisionID
		}
		canonical, err := CanonicalJSON(payload)
		if err != nil {
			res.Valid, res.BrokenAt = false, e.ID
			return res, nil
		}
		want := hashInputBytes(e.Time, e.ActorType, e.ActorID, e.Action,
			e.ResourceType, e.ResourceID, e.RequestID, e.DecisionID, canonical)
		wantHash := sha256.Sum256(append(append([]byte(nil), e.PrevHash...), want...))
		if !bytesEqual(wantHash[:], e.EntryHash) || (prev != nil && !bytesEqual(prev, e.PrevHash)) {
			res.Valid, res.BrokenAt = false, e.ID
			return res, nil
		}
		prev = e.EntryHash
		res.VerifiedRows++
	}
	if err := rows.Err(); err != nil {
		return res, fmt.Errorf("store: audit verify: %w", err)
	}
	// Head (last id) for the verify response.
	err = s.Pool.QueryRow(ctx,
		`select id, entry_hash from events.audit_log order by id desc limit 1`).Scan(&res.HeadID, &res.HeadHash)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		res.HeadHash = zeroHash
	case err != nil:
		return res, fmt.Errorf("store: audit verify head: %w", err)
	}
	return res, nil
}

// AuditQueryRow is one read-model projection for the audit list surfaces —
// the wire fields (GET /v1/audit, GET /v1/workspaces/{ws}/audit) plus the
// resolved workspace name. Hash columns are verify-only and excluded.
type AuditQueryRow struct {
	ID            string
	Time          time.Time
	ActorType     string
	ActorDisplay  string
	WorkspaceName string // "" → platform-wide row
	Action        string
	ResourceType  string
	ResourceID    string
	RequestID     string
	DecisionID    string // "" → null
	Outcome       string
}

// AuditFilter scopes a ListAudit page. WorkspaceID "" is the platform-wide
// (PA) leg; Since zero is unbounded; Cursor "" is the first page.
type AuditFilter struct {
	WorkspaceID string
	Action      string
	Since       time.Time
	Cursor      string
	Limit       int
}

// ListAudit pages the hash-chained log newest-first, D2-cursored (§5.1:
// opaque base64url cursor {k,i,d}, keyset on (time, id) desc, default 50 /
// max 500). nextCursor is handed only when a successor row actually
// exists (one indexed exists-probe — no empty follow-up pages). The count
// rides the same filters — the field name follows the wire contract,
// not a precision claim. Returns the page, the next cursor ("" = end),
// and the total over the filter.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditQueryRow, string, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	var curTime *time.Time
	var curID *string
	if f.Cursor != "" {
		t, id, err := decodeAuditCursor(f.Cursor)
		if err != nil {
			return nil, "", 0, err
		}
		curTime, curID = &t, &id
	}
	var since *time.Time
	if !f.Since.IsZero() {
		since = &f.Since
	}
	var wsID *string
	if f.WorkspaceID != "" {
		wsID = &f.WorkspaceID
	}
	hasCursor := f.Cursor != ""

	rows, err := s.Pool.Query(ctx, `
		select a.id, a.time, a.actor_type, coalesce(a.actor_display, ''),
		       coalesce(w.name, ''), a.action, coalesce(a.resource_type, ''),
		       coalesce(a.resource_id, ''), a.request_id,
		       coalesce(a.decision_id::text, ''), coalesce(a.outcome, '')
		from events.audit_log a
		left join iam.workspaces w on w.id = a.workspace_id
		where ($1::uuid is null or a.workspace_id = $1::uuid)
		  and ($2 = '' or a.action = $2)
		  and ($3::timestamptz is null or a.time >= $3::timestamptz)
		  and (not $4 or (a.time, a.id) < ($5::timestamptz, $6::uuid))
		order by a.time desc, a.id desc
		limit $7`,
		wsID, f.Action, since, hasCursor, curTime, curID, limit)
	if err != nil {
		return nil, "", 0, fmt.Errorf("store: audit list: %w", err)
	}
	defer rows.Close()

	items := []AuditQueryRow{}
	for rows.Next() {
		var r AuditQueryRow
		if err := rows.Scan(&r.ID, &r.Time, &r.ActorType, &r.ActorDisplay,
			&r.WorkspaceName, &r.Action, &r.ResourceType, &r.ResourceID,
			&r.RequestID, &r.DecisionID, &r.Outcome); err != nil {
			return nil, "", 0, fmt.Errorf("store: audit list: %w", err)
		}
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, fmt.Errorf("store: audit list: %w", err)
	}

	var total int
	if err := s.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log a
		where ($1::uuid is null or a.workspace_id = $1::uuid)
		  and ($2 = '' or a.action = $2)
		  and ($3::timestamptz is null or a.time >= $3::timestamptz)`,
		wsID, f.Action, since).Scan(&total); err != nil {
		return nil, "", 0, fmt.Errorf("store: audit list count: %w", err)
	}

	next := ""
	if len(items) > 0 {
		last := items[len(items)-1]
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(
				select 1 from events.audit_log a
				where ($1::uuid is null or a.workspace_id = $1::uuid)
				  and ($2 = '' or a.action = $2)
				  and ($3::timestamptz is null or a.time >= $3::timestamptz)
				  and (a.time, a.id) < ($4::timestamptz, $5::uuid))`,
			wsID, f.Action, since, last.Time, last.ID).Scan(&more); err != nil {
			return nil, "", 0, fmt.Errorf("store: audit list next: %w", err)
		}
		if more {
			next = encodeAuditCursor(last.Time, last.ID)
		}
	}
	return items, next, total, nil
}

// LastAuditAnchor returns the most recent anchor time from the §7.7 chain
// anchoring table; zero when nothing has been anchored.
func (s *Store) LastAuditAnchor(ctx context.Context) (time.Time, error) {
	var t *time.Time
	if err := s.Pool.QueryRow(ctx,
		`select max(anchored_at) from events.audit_anchors`).Scan(&t); err != nil {
		return time.Time{}, fmt.Errorf("store: audit anchor: %w", err)
	}
	if t == nil {
		return time.Time{}, nil
	}
	return *t, nil
}

// encodeAuditCursor/decodeAuditCursor are the audit flavor of the shared
// §5.1 page cursor (cursor.go): the sort key is the entry time.
func encodeAuditCursor(t time.Time, id string) string {
	return encodePageCursor(t, id)
}

func decodeAuditCursor(s string) (time.Time, string, error) {
	return decodePageCursor(s)
}

// uuidShape checks the canonical 8-4-4-4-12 hex form the store generates.
func uuidShape(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			continue
		}
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// auditEntryHash computes entry_hash = sha256(prev_hash || canonical(...)).
func auditEntryHash(e *AuditEntry) []byte {
	in := hashInputBytes(e.Time, e.ActorType, e.ActorID, e.Action,
		e.ResourceType, e.ResourceID, e.RequestID, e.DecisionID, e.Payload)
	h := sha256.New()
	h.Write(e.PrevHash)
	h.Write(in)
	return h.Sum(nil)
}

// hashInputBytes renders the canonical hash input per §4.2: fixed field
// order, null for empty optionals, RFC3339Nano UTC time, canonical payload.
func hashInputBytes(t time.Time, actorType, actorID, action, resourceType, resourceID, requestID, decisionID string, payload []byte) []byte {
	in := struct {
		Time         string          `json:"time"`
		ActorType    string          `json:"actor_type"`
		ActorID      *string         `json:"actor_id"`
		Action       string          `json:"action"`
		ResourceType *string         `json:"resource_type"`
		ResourceID   *string         `json:"resource_id"`
		RequestID    string          `json:"request_id"`
		DecisionID   *string         `json:"decision_id"`
		Payload      json.RawMessage `json:"payload"`
	}{
		Time:      t.UTC().Format(time.RFC3339Nano),
		ActorType: actorType,
		Action:    action,
		RequestID: requestID,
		Payload:   payload,
	}
	if actorID != "" {
		in.ActorID = &actorID
	}
	if resourceType != "" {
		in.ResourceType = &resourceType
	}
	if resourceID != "" {
		in.ResourceID = &resourceID
	}
	if decisionID != "" {
		in.DecisionID = &decisionID
	}
	b, _ := json.Marshal(in) // fixed struct order; payload already canonical
	return b
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
