package store

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// §5.1/§4.1 idempotency: unsafe methods carrying Idempotency-Key replay the
// original result for 24 h; the key is scoped to (principal, method, path
// and query) — the workspace segment lives in the path in this API's route
// layout and query parameters (for example ?workspace=) distinguish targets.
// The claim row's response_status=0 marks in-flight; completion is a
// conditional UPDATE so a replay race cannot overwrite a settled result.

var (
	// ErrKeyReuse: same key, different request body.
	ErrKeyReuse = errors.New("store: idempotency key reused with different request")
	// ErrInFlight: the key is claimed by a request that has not settled.
	ErrInFlight = errors.New("store: idempotency request in flight")
)

// Replay is the stored result of the request that first held the key.
type Replay struct {
	Status      int
	Body        []byte
	ContentType string
}

// IdempotencyTTL is the §5.1 replay window.
const IdempotencyTTL = 24 * time.Hour

// ClaimIdempotent inserts the in-flight claim for the scoped key and
// returns nil when this request owns it. A live existing claim replays
// (matching request_hash) or refuses (mismatch / still in flight); an
// expired claim is reclaimed atomically by the upsert's guard.
func (s *Store) ClaimIdempotent(ctx context.Context, keyHash, requestHash []byte) (*Replay, error) {
	var status int
	var body []byte
	var contentType string
	var held []byte
	err := s.Pool.QueryRow(ctx, `
		insert into iam.idempotency_keys (key_hash, request_hash, response_status, response_body, expires_at)
		values ($1, $2, 0, 'null'::jsonb, now() + make_interval(secs => $3))
		on conflict (key_hash) do update
		  set request_hash = $2, response_status = 0,
		      response_body = 'null'::jsonb,
		      response_content_type = 'application/json',
		      expires_at = now() + make_interval(secs => $3)
		  where iam.idempotency_keys.expires_at < now()
		returning response_status, response_body`,
		keyHash, requestHash, IdempotencyTTL.Seconds(),
	).Scan(&status, &body)
	if err == nil {
		// We own the key (fresh or reclaimed): no prior result.
		return nil, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	// Lost the insert: someone else holds the key. §5.1: the same key with
	// a different request_hash is a reuse refusal, never a replay.
	err = s.Pool.QueryRow(ctx, `
		select request_hash, response_status, response_body, response_content_type
		  from iam.idempotency_keys where key_hash = $1`,
		keyHash).Scan(&held, &status, &body, &contentType)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInFlight // reclaimed concurrently; treat as unsettled
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(held, requestHash) {
		return nil, ErrKeyReuse
	}
	if status == 0 {
		return nil, ErrInFlight
	}
	return &Replay{Status: status, Body: body, ContentType: contentType}, nil
}

// ReleaseIdempotent drops an in-flight claim whose response cannot be
// persisted (for example a non-JSON body), so retries are not wedged at 409.
func (s *Store) ReleaseIdempotent(ctx context.Context, keyHash []byte) error {
	_, err := s.Pool.Exec(ctx, `
		delete from iam.idempotency_keys
		 where key_hash = $1 and response_status = 0`, keyHash)
	return err
}

// CompleteIdempotent settles the claim; a replay that raced the completion
// is ignored (the stored result stands).
func (s *Store) CompleteIdempotent(ctx context.Context, keyHash []byte, status int, body []byte, contentType string) error {
	if contentType == "" {
		contentType = "application/json"
	}
	tag, err := s.Pool.Exec(ctx, `
		update iam.idempotency_keys
		   set response_status = $2, response_body = $3, response_content_type = $4
		 where key_hash = $1 and response_status = 0`,
		keyHash, status, body, contentType)
	if err != nil {
		return err
	}
	_ = tag.RowsAffected() // zero: a concurrent replay settled first
	return nil
}
