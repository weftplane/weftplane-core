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

// WebhookSubscription is one events.webhook_subscriptions row. Secrets are
// stored as opaque ciphertext; Core encrypts/decrypts with the configured
// key.
type WebhookSubscription struct {
	ID                        string
	WorkspaceID               string
	EndpointURL               string
	Description               string
	EventTypes                []string
	EventTypesPrefix          []string
	SchemaVersions            []int
	Status                    string
	DisabledReason            string
	HandshakeCompletedAt      *time.Time
	HandshakeEndpointURL      string
	SecretCiphertext          []byte
	PrimarySecretCiphertext   []byte
	SecondarySecretCiphertext []byte
	SecondaryExpiresAt        *time.Time
	RotatedAt                 *time.Time
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
}

// WebhookDeliveryJob is a claimed delivery plus the subscription endpoint
// and secrets needed to sign it.
type WebhookDeliveryJob struct {
	ID                 string
	SubscriptionID     string
	EventID            string
	EventSource        string
	EventType          string
	WorkspaceID        string
	Payload            []byte
	AttemptCount       int
	EndpointURL        string
	PrimarySecret      []byte
	SecondarySecret    []byte
	SecondaryExpiresAt *time.Time
	SubscriptionStatus string
	EventCreatedAt     time.Time
}

const webhookCols = `id::text, coalesce(workspace_id::text, ''), endpoint_url, description,
	event_types, event_types_prefix, schema_versions, status, disabled_reason,
	handshake_completed_at, handshake_endpoint_url,
	secret_ciphertext, primary_secret_ciphertext, secondary_secret_ciphertext,
	secondary_expires_at, rotated_at, created_at, updated_at`

func scanWebhookSubscription(row interface{ Scan(...any) error }) (WebhookSubscription, error) {
	var w WebhookSubscription
	err := row.Scan(&w.ID, &w.WorkspaceID, &w.EndpointURL, &w.Description,
		&w.EventTypes, &w.EventTypesPrefix, &w.SchemaVersions, &w.Status, &w.DisabledReason,
		&w.HandshakeCompletedAt, &w.HandshakeEndpointURL,
		&w.SecretCiphertext, &w.PrimarySecretCiphertext, &w.SecondarySecretCiphertext,
		&w.SecondaryExpiresAt, &w.RotatedAt, &w.CreatedAt, &w.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return WebhookSubscription{}, ErrNotFound
	}
	return w, err
}

// CreateWebhookSubscription inserts a subscription.
func (s *Store) CreateWebhookSubscription(ctx context.Context, w WebhookSubscription) (WebhookSubscription, error) {
	if w.ID == "" {
		w.ID = UUIDv7()
	}
	if w.Status == "" {
		w.Status = "pending_handshake"
	}
	if len(w.SchemaVersions) == 0 {
		w.SchemaVersions = []int{1}
	}
	if w.EventTypes == nil {
		w.EventTypes = []string{}
	}
	if w.EventTypesPrefix == nil {
		w.EventTypesPrefix = []string{}
	}
	if len(w.PrimarySecretCiphertext) == 0 {
		w.PrimarySecretCiphertext = w.SecretCiphertext
	}
	if len(w.SecretCiphertext) == 0 {
		w.SecretCiphertext = w.PrimarySecretCiphertext
	}
	var ws *string
	if w.WorkspaceID != "" {
		ws = &w.WorkspaceID
	}
	row := s.Pool.QueryRow(ctx, `
		insert into events.webhook_subscriptions
		  (id, workspace_id, endpoint_url, description, event_types, event_types_prefix,
		   schema_versions, status, disabled_reason, secret_ciphertext,
		   primary_secret_ciphertext, secondary_secret_ciphertext, secondary_expires_at, rotated_at)
		values ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		returning `+webhookCols,
		w.ID, ws, w.EndpointURL, w.Description, w.EventTypes, w.EventTypesPrefix,
		w.SchemaVersions, w.Status, w.DisabledReason, w.SecretCiphertext,
		w.PrimarySecretCiphertext, w.SecondarySecretCiphertext, w.SecondaryExpiresAt, w.RotatedAt)
	return scanWebhookSubscription(row)
}

// GetWebhookSubscription resolves a live subscription by id.
func (s *Store) GetWebhookSubscription(ctx context.Context, id string) (WebhookSubscription, error) {
	row := s.Pool.QueryRow(ctx, `select `+webhookCols+`
		from events.webhook_subscriptions where id = $1::uuid and deleted_at is null`, id)
	return scanWebhookSubscription(row)
}

// GetWebhookSubscriptionInWorkspace scopes lookup to the path workspace;
// platform subscriptions use workspaceID "" and match NULL workspace_id.
func (s *Store) GetWebhookSubscriptionInWorkspace(ctx context.Context, workspaceID, id string) (WebhookSubscription, error) {
	if workspaceID == "" {
		row := s.Pool.QueryRow(ctx, `select `+webhookCols+`
			from events.webhook_subscriptions
			where id = $1::uuid and workspace_id is null and deleted_at is null`, id)
		return scanWebhookSubscription(row)
	}
	row := s.Pool.QueryRow(ctx, `select `+webhookCols+`
		from events.webhook_subscriptions
		where id = $1::uuid and workspace_id = $2::uuid and deleted_at is null`, id, workspaceID)
	return scanWebhookSubscription(row)
}

func (s *Store) listWebhookSubscriptions(ctx context.Context, workspaceID string, platform bool, cursor string, limit int) ([]WebhookSubscription, string, int, error) {
	limit = clampLimit(limit)
	has, ct, cid, err := pageBounds(cursor)
	if err != nil {
		return nil, "", 0, err
	}
	var ws *string
	if !platform && workspaceID != "" {
		ws = &workspaceID
	}
	var rows pgx.Rows
	if platform {
		rows, err = s.Pool.Query(ctx, `select `+webhookCols+`
			from events.webhook_subscriptions
			where deleted_at is null and workspace_id is null
			  and (not $1 or (created_at, id) < ($2::timestamptz, $3::uuid))
			order by created_at desc, id desc limit $4`, has, ct, cid, limit)
	} else {
		rows, err = s.Pool.Query(ctx, `select `+webhookCols+`
			from events.webhook_subscriptions
			where deleted_at is null and workspace_id = $1::uuid
			  and (not $2 or (created_at, id) < ($3::timestamptz, $4::uuid))
			order by created_at desc, id desc limit $5`, ws, has, ct, cid, limit)
	}
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	items := []WebhookSubscription{}
	var lastT time.Time
	var lastID string
	for rows.Next() {
		w, err := scanWebhookSubscription(rows)
		if err != nil {
			return nil, "", 0, err
		}
		items = append(items, w)
		lastT, lastID = w.CreatedAt, w.ID
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	var total int
	if platform {
		err = s.Pool.QueryRow(ctx, `select count(*) from events.webhook_subscriptions
			where deleted_at is null and workspace_id is null`).Scan(&total)
	} else {
		err = s.Pool.QueryRow(ctx, `select count(*) from events.webhook_subscriptions
			where deleted_at is null and workspace_id = $1::uuid`, ws).Scan(&total)
	}
	if err != nil {
		return nil, "", 0, err
	}
	next := ""
	if len(items) > 0 {
		var more bool
		if platform {
			err = s.Pool.QueryRow(ctx, `select exists(select 1 from events.webhook_subscriptions
				where deleted_at is null and workspace_id is null
				  and (created_at, id) < ($1::timestamptz, $2::uuid))`, lastT, lastID).Scan(&more)
		} else {
			err = s.Pool.QueryRow(ctx, `select exists(select 1 from events.webhook_subscriptions
				where deleted_at is null and workspace_id = $1::uuid
				  and (created_at, id) < ($2::timestamptz, $3::uuid))`, ws, lastT, lastID).Scan(&more)
		}
		if err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(lastT, lastID)
		}
	}
	return items, next, total, nil
}

// ListWorkspaceWebhookSubscriptions pages a workspace's subscriptions.
func (s *Store) ListWorkspaceWebhookSubscriptions(ctx context.Context, workspaceID, cursor string, limit int) ([]WebhookSubscription, string, int, error) {
	return s.listWebhookSubscriptions(ctx, workspaceID, false, cursor, limit)
}

// ListPlatformWebhookSubscriptions pages platform-scope subscriptions.
func (s *Store) ListPlatformWebhookSubscriptions(ctx context.Context, cursor string, limit int) ([]WebhookSubscription, string, int, error) {
	return s.listWebhookSubscriptions(ctx, "", true, cursor, limit)
}

// UpdateWebhookSubscription patches editable fields (nil = unchanged).
func (s *Store) UpdateWebhookSubscription(ctx context.Context, id string, endpointURL, description *string,
	eventTypes, eventTypesPrefix []string, schemaVersions []int, status, disabledReason *string) (WebhookSubscription, error) {
	var et, ep *[]string
	if eventTypes != nil {
		et = &eventTypes
	}
	if eventTypesPrefix != nil {
		ep = &eventTypesPrefix
	}
	var sv *[]int
	if schemaVersions != nil {
		sv = &schemaVersions
	}
	row := s.Pool.QueryRow(ctx, `
		update events.webhook_subscriptions set
		  endpoint_url = coalesce($2, endpoint_url),
		  description = coalesce($3, description),
		  event_types = coalesce($4::text[], event_types),
		  event_types_prefix = coalesce($5::text[], event_types_prefix),
		  schema_versions = coalesce($6::int[], schema_versions),
		  status = coalesce($7, status),
		  disabled_reason = coalesce($8, disabled_reason),
		  handshake_completed_at = case
		    when $2::text is not null and $2::text <> endpoint_url then null
		    when $7::text is not null and $7::text <> 'active' then null
		    else handshake_completed_at end,
		  handshake_endpoint_url = case
		    when $2::text is not null and $2::text <> endpoint_url then ''
		    when $7::text is not null and $7::text <> 'active' then ''
		    else handshake_endpoint_url end,
		  updated_at = now()
		 where id = $1::uuid and deleted_at is null
		returning `+webhookCols, id, endpointURL, description, et, ep, sv, status, disabledReason)
	return scanWebhookSubscription(row)
}

// DeleteWebhookSubscription soft-deletes the subscription.
func (s *Store) DeleteWebhookSubscription(ctx context.Context, id string) error {
	tag, err := s.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set deleted_at = now(), status = 'paused', disabled_reason = '',
		       handshake_completed_at = null, handshake_endpoint_url = '', updated_at = now()
		 where id = $1::uuid and deleted_at is null`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateWebhookSecrets promotes the new secret to primary and keeps the old
// primary as secondary for 24h overlap (§6.7).
func (s *Store) RotateWebhookSecrets(ctx context.Context, id string, newCipher []byte) (WebhookSubscription, error) {
	row := s.Pool.QueryRow(ctx, `
		update events.webhook_subscriptions set
		  primary_secret_ciphertext = $2,
		  secondary_secret_ciphertext = primary_secret_ciphertext,
		  secondary_expires_at = now() + interval '24 hours',
		  secret_ciphertext = $2,
		  rotated_at = now(),
		  updated_at = now()
		 where id = $1::uuid and deleted_at is null
		returning `+webhookCols, id, newCipher)
	return scanWebhookSubscription(row)
}

// CompleteWebhookHandshake activates a subscription only when it is still
// pending_handshake and its endpoint still equals the endpoint that proved
// ownership. A paused/deleted/URL-changed row loses the conditional update.
func (s *Store) CompleteWebhookHandshake(ctx context.Context, id, endpointURL string) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set status = 'active', disabled_reason = '',
		       handshake_completed_at = now(), handshake_endpoint_url = endpoint_url,
		       updated_at = now()
		 where id = $1::uuid and deleted_at is null
		   and status = 'pending_handshake' and endpoint_url = $2`, id, endpointURL)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// SetWebhookStatus flips subscription state (active/paused/auto_paused/pending_handshake).
// Any transition away from active clears the durable handshake proof.
func (s *Store) SetWebhookStatus(ctx context.Context, id, status, reason string) error {
	_, err := s.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set status = $2, disabled_reason = $3,
		       handshake_completed_at = case when $2 = 'active' then handshake_completed_at else null end,
		       handshake_endpoint_url = case when $2 = 'active' then handshake_endpoint_url else '' end,
		       updated_at = now()
		 where id = $1::uuid and deleted_at is null`, id, status, reason)
	return err
}

// PendingHandshakeSubscriptions returns subscriptions waiting for the
// endpoint-ownership proof, oldest first.
func (s *Store) PendingHandshakeSubscriptions(ctx context.Context, limit int) ([]WebhookSubscription, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.Pool.Query(ctx, `select `+webhookCols+`
		from events.webhook_subscriptions
		where deleted_at is null and status = 'pending_handshake'
		order by updated_at, created_at limit $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebhookSubscription{}
	for rows.Next() {
		w, err := scanWebhookSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// PurgeExpiredWebhookSecrets drops secondaries past their overlap.
func (s *Store) PurgeExpiredWebhookSecrets(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set secondary_secret_ciphertext = null, secondary_expires_at = null, updated_at = now()
		 where secondary_secret_ciphertext is not null
		   and secondary_expires_at is not null and secondary_expires_at < now()`)
	return err
}

// ClaimDueDelivery atomically claims the next due delivery whose
// subscription has no earlier pending delivery (§6.7 per-subscription serial
// ordering), pushing its next_attempt_at forward to lease it to this worker.
func (s *Store) ClaimDueDelivery(ctx context.Context) (*WebhookDeliveryJob, error) {
	var (
		job          WebhookDeliveryJob
		payload      []byte
		secondary    []byte
		secondaryExp *time.Time
		subStatus    string
		eventCreated time.Time
		primary      []byte
	)
	err := s.Pool.QueryRow(ctx, `
		with head as (
			select d.id
			  from events.webhook_deliveries d
			  join events.webhook_subscriptions s on s.id = d.subscription_id
			 where d.status = 'pending' and d.next_attempt_at <= now()
			   and s.status = 'active' and s.deleted_at is null
			   and not exists (
			     select 1 from events.webhook_deliveries e
			      where e.subscription_id = d.subscription_id and e.status = 'pending'
			        and (e.created_at, e.id) < (d.created_at, d.id))
			 order by d.created_at, d.id
			 limit 1
			 for update of d skip locked
		)
		update events.webhook_deliveries d
		   set next_attempt_at = now() + interval '30 seconds', updated_at = now()
		  from head, events.webhook_subscriptions s
		 where d.id = head.id and s.id = d.subscription_id
		returning d.id::text, d.subscription_id::text, d.event_id, d.event_source,
		          d.event_type, coalesce(d.workspace_id::text, ''), d.payload, d.attempt_count,
		          s.endpoint_url, s.primary_secret_ciphertext, s.secondary_secret_ciphertext,
		          s.secondary_expires_at, s.status, d.created_at`).
		Scan(&job.ID, &job.SubscriptionID, &job.EventID, &job.EventSource,
			&job.EventType, &job.WorkspaceID, &payload, &job.AttemptCount,
			&job.EndpointURL, &primary, &secondary, &secondaryExp, &subStatus,
			&eventCreated)
	job.EventCreatedAt = eventCreated
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: claim webhook delivery: %w", err)
	}
	job.Payload = payload
	job.PrimarySecret = primary
	job.SecondarySecret = secondary
	job.SecondaryExpiresAt = secondaryExp
	job.SubscriptionStatus = subStatus
	return &job, nil
}

// MarkDeliveryDelivered records a 2xx outcome.
func (s *Store) MarkDeliveryDelivered(ctx context.Context, id string, statusCode int) error {
	_, err := s.Pool.Exec(ctx, `
		update events.webhook_deliveries set
		  status = 'delivered', attempt_count = attempt_count + 1,
		  last_status_code = $2, last_error = '', delivered_at = now(), updated_at = now()
		 where id = $1::uuid`, id, statusCode)
	return err
}

// MarkDeliveryRetry schedules the next attempt (stays pending).
func (s *Store) MarkDeliveryRetry(ctx context.Context, id string, statusCode int, errText string, next time.Time) error {
	_, err := s.Pool.Exec(ctx, `
		update events.webhook_deliveries set
		  attempt_count = attempt_count + 1, next_attempt_at = $4,
		  last_status_code = $2, last_error = $3, updated_at = now()
		 where id = $1::uuid and status = 'pending'`, id, statusCode, errText, next)
	return err
}

// MarkDeliveryDead dead-letters the delivery (24h exhausted, or 410 Gone).
func (s *Store) MarkDeliveryDead(ctx context.Context, id string, statusCode int, errText string) error {
	_, err := s.Pool.Exec(ctx, `
		update events.webhook_deliveries set
		  status = 'dead', attempt_count = attempt_count + 1,
		  last_status_code = $2, last_error = $3, updated_at = now()
		 where id = $1::uuid and status = 'pending'`, id, statusCode, errText)
	return err
}

// DeadLetterExhausted dead-letters pending deliveries older than 24h.
func (s *Store) DeadLetterExhausted(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `
		update events.webhook_deliveries set
		  status = 'dead', last_error = case when last_error = '' then 'retry window exhausted (24h)' else last_error end,
		  updated_at = now()
		 where status = 'pending' and created_at < now() - interval '24 hours'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// PendingDeliveryCount is the core_webhook_delivery_backlog gauge.
func (s *Store) PendingDeliveryCount(ctx context.Context) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `
		select count(*) from events.webhook_deliveries
		 where status = 'pending' and created_at >= now() - interval '24 hours'`).Scan(&n)
	return n, err
}

// EnqueueDelivery inserts a single pending delivery (used by :test).
func (s *Store) EnqueueDelivery(ctx context.Context, subID, eventID, eventSource, eventType, workspaceID string, payload []byte) error {
	var ws *string
	if workspaceID != "" {
		ws = &workspaceID
	}
	if !json.Valid(payload) {
		return fmt.Errorf("store: delivery payload not json")
	}
	_, err := s.Pool.Exec(ctx, `
		insert into events.webhook_deliveries
		  (id, subscription_id, event_id, event_source, event_type, workspace_id, payload)
		values ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid, $7::jsonb)
		on conflict (subscription_id, event_source, event_id) do nothing`,
		UUIDv7(), subID, eventID, eventSource, eventType, ws, string(payload))
	return err
}

// deliveryID deterministically derives a UUID-shaped id for one
// (subscription, event) delivery so repeated emits never duplicate rows.
func deliveryID(subscriptionID, source, eventID string) string {
	sum := sha256.Sum256([]byte(subscriptionID + "\x00" + source + "\x00" + eventID))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
