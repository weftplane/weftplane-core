package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Canonical event catalog (§5.6). All Core-owned types are io.weftplane.*
// with major version 1.
const (
	EventWorkspaceCreated  = "io.weftplane.workspace.created"
	EventWorkspaceUpdated  = "io.weftplane.workspace.updated"
	EventWorkspaceDeleted  = "io.weftplane.workspace.deleted"
	EventProjectCreated    = "io.weftplane.project.created"
	EventArtifactPublished = "io.weftplane.artifact.published"
	EventReleaseCreated    = "io.weftplane.release.created"
	EventReleaseReconciled = "io.weftplane.release.reconciled"
	EventReleaseFailed     = "io.weftplane.release.failed"
	EventPolicyDecided     = "io.weftplane.policy.decided"
	EventApprovalRequested = "io.weftplane.approval.requested"
	EventApprovalDecided   = "io.weftplane.approval.decided"
	EventAgentConnected    = "io.weftplane.agent.connected"
	EventAgentDisconnected = "io.weftplane.agent.disconnected"
	EventClusterRegistered = "io.weftplane.cluster.registered"
	EventAuditAnchored     = "io.weftplane.audit.anchored"
	EventAuditVerifyFailed = "io.weftplane.audit.verification_failed"
	EventGatewayDecision   = "io.weftplane.gateway.decision"

	// MaxEventDataBytes caps event data at ingest (§5.6: 256 KiB).
	MaxEventDataBytes = 256 << 10
	// MaxDeliveryBytes caps a rendered delivery body (§5.6: 1 MiB).
	MaxDeliveryBytes = 1 << 20
)

var (
	ErrEventDataTooLarge = errors.New("store: event data exceeds 256 KiB")
	ErrEventTooLarge     = errors.New("store: event delivery exceeds 1 MiB")
)

// Event is one durable CloudEvents 1.0 envelope.
type Event struct {
	ID              string
	Source          string
	Type            string
	Subject         string
	DataSchema      string
	WefEventVersion int
	Time            time.Time
	WorkspaceID     string
	Data            json.RawMessage
}

// EventEnvelope renders the CloudEvents 1.0 structured-mode JSON payload.
func (e Event) Envelope() ([]byte, error) {
	src := e.Source
	if src == "" {
		src = "weftplane://core"
	}
	ver := e.WefEventVersion
	if ver == 0 {
		ver = 1
	}
	data := e.Data
	if len(data) == 0 {
		data = json.RawMessage("{}")
	}
	t := e.Time
	if t.IsZero() {
		t = time.Now().UTC()
	}
	obj := map[string]any{
		"specversion":      "1.0",
		"id":               e.ID,
		"source":           src,
		"type":             e.Type,
		"dataschema":       e.DataSchema,
		"wefteventversion": ver,
		"time":             t.UTC().Format(time.RFC3339Nano),
		"data":             data,
	}
	if e.Subject != "" {
		obj["subject"] = e.Subject
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxDeliveryBytes {
		return nil, ErrEventTooLarge
	}
	return b, nil
}

// EmitEvent durably records an event and fans it out to matching active
// subscriptions in one transaction (§6.7). The NOTIFY wake-up fires on
// commit; workers may also poll.
func (s *Store) EmitEvent(ctx context.Context, ev Event) (Event, error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Event{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	out, err := EmitEventTx(ctx, tx, ev)
	if err != nil {
		return Event{}, err
	}
	return out, tx.Commit(ctx)
}

// EmitEventTx emits inside the caller's mutation transaction so the event
// commits atomically with the state change it describes.
func EmitEventTx(ctx context.Context, tx pgx.Tx, ev Event) (Event, error) {
	if ev.ID == "" {
		ev.ID = UUIDv7()
	}
	if !uuidShape(ev.ID) {
		return Event{}, fmt.Errorf("store: event id must be a uuid")
	}
	if ev.Source == "" {
		ev.Source = "weftplane://core"
	}
	if ev.WefEventVersion == 0 {
		ev.WefEventVersion = 1
	}
	if ev.WefEventVersion != 1 {
		return Event{}, fmt.Errorf("store: unsupported wefteventversion %d", ev.WefEventVersion)
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		ev.Time = ev.Time.UTC().Truncate(time.Microsecond)
	}
	if len(ev.Data) == 0 {
		ev.Data = json.RawMessage("{}")
	}
	if len(ev.Data) > MaxEventDataBytes {
		return Event{}, ErrEventDataTooLarge
	}
	if ev.DataSchema == "" {
		ev.DataSchema = fmt.Sprintf("https://weftplane.io/schemas/events/%s/%d.json", ev.Type, ev.WefEventVersion)
	}
	canonical, err := CanonicalJSON(ev.Data)
	if err != nil {
		return Event{}, fmt.Errorf("store: event data: %w", err)
	}
	ev.Data = canonical
	var ws *string
	if ev.WorkspaceID != "" {
		ws = &ev.WorkspaceID
	}
	if _, err := tx.Exec(ctx, `
		insert into events.events
		  (id, source, type, subject, dataschema, weft_event_version, event_time, workspace_id, data)
		values ($1, $2, $3, $4, $5, $6, $7, $8::uuid, $9)`,
		ev.ID, ev.Source, ev.Type, ev.Subject, ev.DataSchema, ev.WefEventVersion, ev.Time, ws, ev.Data); err != nil {
		return Event{}, fmt.Errorf("store: event insert: %w", err)
	}
	if _, err := tx.Exec(ctx, `select pg_notify('weftplane_events', $1)`, ev.ID); err != nil {
		return Event{}, fmt.Errorf("store: event notify: %w", err)
	}

	payload, err := ev.Envelope()
	if err != nil {
		return Event{}, err
	}
	rows, err := tx.Query(ctx, `
		select id::text from events.webhook_subscriptions s
		 where s.deleted_at is null and s.status = 'active'
		   and ($1::uuid is null and s.workspace_id is null
		        or $1::uuid is not null and (s.workspace_id is null or s.workspace_id = $1::uuid))
		   and $2 = any(s.schema_versions)
		   and ((coalesce(array_length(s.event_types, 1), 0) = 0
		         and coalesce(array_length(s.event_types_prefix, 1), 0) = 0)
		        or $3 = any(s.event_types)
		        or exists (select 1 from unnest(s.event_types_prefix) p where starts_with($3, p)))
		 order by s.created_at`, ws, ev.WefEventVersion, ev.Type)
	if err != nil {
		return Event{}, fmt.Errorf("store: webhook match: %w", err)
	}
	var subs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return Event{}, err
		}
		subs = append(subs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Event{}, err
	}
	for _, sub := range subs {
		// Per-subscription delivery ids are deterministic per event so a
		// replayed emit is a no-op under the unique constraint.
		did := deliveryID(sub, ev.Source, ev.ID)
		if _, err := tx.Exec(ctx, `
			insert into events.webhook_deliveries
			  (id, subscription_id, event_id, event_source, event_type, workspace_id, payload)
			values ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid, $7::jsonb)
			on conflict (subscription_id, event_source, event_id) do nothing`,
			did, sub, ev.ID, ev.Source, ev.Type, ws, string(payload)); err != nil {
			return Event{}, fmt.Errorf("store: webhook delivery insert: %w", err)
		}
	}
	return ev, nil
}

// GetEvent reads one event by id.
func (s *Store) GetEvent(ctx context.Context, id string) (Event, error) {
	var ev Event
	err := s.Pool.QueryRow(ctx, `
		select id, source, type, subject, dataschema, weft_event_version, event_time,
		       coalesce(workspace_id::text, ''), data
		  from events.events where id = $1`, id).
		Scan(&ev.ID, &ev.Source, &ev.Type, &ev.Subject, &ev.DataSchema, &ev.WefEventVersion,
			&ev.Time, &ev.WorkspaceID, &ev.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	return ev, err
}

// EventFilter scopes the events feed.
type EventFilter struct {
	WorkspaceID string
	Type        string
	TypePrefix  string
	Since       time.Time
	Cursor      string
	Limit       int
}

// ListEvents pages events newest-first, keyset on (event_time, id) desc.
func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]Event, string, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	has := f.Cursor != ""
	var ct *time.Time
	var cid *string
	if has {
		t, id, err := decodePageCursor(f.Cursor)
		if err != nil {
			return nil, "", 0, err
		}
		ct, cid = &t, &id
	}
	var ws *string
	if f.WorkspaceID != "" {
		ws = &f.WorkspaceID
	}
	var since *time.Time
	if !f.Since.IsZero() {
		since = &f.Since
	}
	where := `($1::uuid is null or workspace_id = $1::uuid)
		and ($2 = '' or type = $2)
		and ($3 = '' or starts_with(type, $3))
		and ($4::timestamptz is null or event_time >= $4::timestamptz)`
	rows, err := s.Pool.Query(ctx, `
		select id, source, type, subject, dataschema, weft_event_version, event_time,
		       coalesce(workspace_id::text, ''), data
		  from events.events
		 where `+where+`
		   and (not $5 or (event_time, id) < ($6::timestamptz, $7::text))
		 order by event_time desc, id desc
		 limit $8`,
		ws, f.Type, f.TypePrefix, since, has, ct, cid, limit)
	if err != nil {
		return nil, "", 0, fmt.Errorf("store: events list: %w", err)
	}
	defer rows.Close()
	items := []Event{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		var ev Event
		if err := rows.Scan(&ev.ID, &ev.Source, &ev.Type, &ev.Subject, &ev.DataSchema,
			&ev.WefEventVersion, &ev.Time, &ev.WorkspaceID, &ev.Data); err != nil {
			return nil, "", 0, err
		}
		items = append(items, ev)
		lastT, lastID = ev.Time, ev.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `
		select count(*) from events.events where `+where,
		ws, f.Type, f.TypePrefix, since).Scan(&total); err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(select 1 from events.events where `+where+`
			   and (event_time, id) < ($5::timestamptz, $6::text))`,
			ws, f.Type, f.TypePrefix, since, lastT, lastID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}
