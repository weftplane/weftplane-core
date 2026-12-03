package store

// Hub state (design-core.md §4.3): cluster identity + agent credentials in
// iam, delivery bookkeeping in events. C7 semantics are design-fleet.md §5
// — this layer persists facts; the hub service derives behavior.

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrRevisionNotMonotonic: revisions are monotonic per cluster (§5.5) — a
// non-monotonic append (stale assigner, duplicate, or gap-fill) is
// refused; corrections ship as new revisions (payloads immutable).
var ErrRevisionNotMonotonic = errors.New("store: revision not monotonic for cluster")

// ErrDesiredStateTooLarge: the rendered set exceeds the §5.6 rule 1 quota
// (1 MiB max per desired-state message, hub-enforced); the assigner
// re-derives. The cap is the wire size of the manifest.
var ErrDesiredStateTooLarge = errors.New("store: desired-state manifest exceeds the 1 MiB quota")

// MaxDesiredStateBytes is the §5.6 rule 1 per-message quota.
const MaxDesiredStateBytes = 1 << 20

// Bounds on the Fleet envelope's side fields: without them the per-message
// quota is bypassable through digestSet/signatureRef, which ride the row
// and the push frame verbatim.
const (
	MaxDigestSetBytes    = 16 << 10
	MaxSignatureRefBytes = 16 << 10
)

// ErrFleetEnvelopeTooLarge: the digest/signature envelope exceeds its
// bound — the manifest cap is ErrDesiredStateTooLarge.
var ErrFleetEnvelopeTooLarge = errors.New("store: fleet digest/signature envelope exceeds its bound")

// Cluster is the iam.clusters row (§4.3): connection registry + agent
// identity, Core-owned.
type Cluster struct {
	ID                    string
	Name                  string
	Status                string
	AgentVersion          *string
	Wefteventversion      int32
	Capabilities          []string
	LastSeenAt            *time.Time
	LastAckedRevision     int64
	ActiveCertFingerprint *string
	PrevCertFingerprint   *string
	PrevCertAcceptedUntil *time.Time
	RevokedAt             *time.Time
	CreatedAt             time.Time
}

// RegisterCluster creates the cluster row (POST /v1/clusters, F-fleet-1).
func (s *Store) RegisterCluster(ctx context.Context, name string, labels json.RawMessage) (Cluster, error) {
	var c Cluster
	err := s.Pool.QueryRow(ctx, `
		insert into iam.clusters (id, name, labels)
		values ($1::uuid, $2, coalesce($3, '{}'::jsonb))
		returning id::text, name, status, agent_version, wefteventversion, capabilities,
		          last_seen_at, last_acked_revision, active_cert_fingerprint,
		          prev_cert_fingerprint, prev_cert_accepted_until, revoked_at, created_at`,
		UUIDv7(), name, labels,
	).Scan(&c.ID, &c.Name, &c.Status, &c.AgentVersion, &c.Wefteventversion, &c.Capabilities,
		&c.LastSeenAt, &c.LastAckedRevision, &c.ActiveCertFingerprint,
		&c.PrevCertFingerprint, &c.PrevCertAcceptedUntil, &c.RevokedAt, &c.CreatedAt)
	return c, err
}

// RegisterClusterWithBootstrapToken registers the cluster and stages its
// one-time bootstrap token in a single transaction (POST /v1/clusters,
// F-fleet-1). The raw token never returns from the store; only the hash
// is persisted (§7.1). Atomic because a row-without-token register would
// 409 every retry with no delete route to recover through.
func (s *Store) RegisterClusterWithBootstrapToken(ctx context.Context, name string, labels json.RawMessage, tokenHash []byte, tokenPrefix, issuedBy string, tokenTTL time.Duration) (Cluster, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Cluster{}, err
	}
	defer tx.Rollback(ctx)
	var c Cluster
	err = tx.QueryRow(ctx, `
		insert into iam.clusters (id, name, labels)
		values ($1::uuid, $2, coalesce($3, '{}'::jsonb))
		returning id::text, name, status, agent_version, wefteventversion, capabilities,
		          last_seen_at, last_acked_revision, active_cert_fingerprint,
		          prev_cert_fingerprint, prev_cert_accepted_until, revoked_at, created_at`,
		UUIDv7(), name, labels,
	).Scan(&c.ID, &c.Name, &c.Status, &c.AgentVersion, &c.Wefteventversion, &c.Capabilities,
		&c.LastSeenAt, &c.LastAckedRevision, &c.ActiveCertFingerprint,
		&c.PrevCertFingerprint, &c.PrevCertAcceptedUntil, &c.RevokedAt, &c.CreatedAt)
	if err != nil {
		return Cluster{}, err
	}
	if _, err := tx.Exec(ctx, `
		insert into iam.agent_bootstrap_tokens (id, cluster_id, token_hash, token_prefix, issued_by, expires_at)
		values ($1::uuid, $2::uuid, $3, $4, $5::uuid, now() + make_interval(secs => $6))`,
		UUIDv7(), c.ID, tokenHash, tokenPrefix, issuedBy, tokenTTL.Seconds()); err != nil {
		return Cluster{}, err
	}
	return c, tx.Commit(ctx)
}

const clusterCols = `id::text, name, status, agent_version, wefteventversion, capabilities,
		           last_seen_at, last_acked_revision, active_cert_fingerprint,
		           prev_cert_fingerprint, prev_cert_accepted_until, revoked_at, created_at`

// GetClusterByName resolves the citext-unique cluster name.
func (s *Store) GetClusterByName(ctx context.Context, name string) (Cluster, error) {
	return scanCluster(s.Pool.QueryRow(ctx,
		`select `+clusterCols+` from iam.clusters where name = $1`, name))
}

// GetClusterByID resolves a cluster by id.
func (s *Store) GetClusterByID(ctx context.Context, id string) (Cluster, error) {
	return scanCluster(s.Pool.QueryRow(ctx,
		`select `+clusterCols+` from iam.clusters where id = $1::uuid`, id))
}

// ListClusters returns every non-revoked cluster in name order — the
// projector's refresh population (pulls per registered
// cluster; retired/connected/registered all hold delivery state).
func (s *Store) ListClusters(ctx context.Context) ([]Cluster, error) {
	rows, err := s.Pool.Query(ctx,
		`select `+clusterCols+` from iam.clusters where revoked_at is null order by name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Cluster
	for rows.Next() {
		var c Cluster
		if err := rows.Scan(&c.ID, &c.Name, &c.Status, &c.AgentVersion, &c.Wefteventversion, &c.Capabilities,
			&c.LastSeenAt, &c.LastAckedRevision, &c.ActiveCertFingerprint,
			&c.PrevCertFingerprint, &c.PrevCertAcceptedUntil, &c.RevokedAt, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanCluster(row pgx.Row) (Cluster, error) {
	var c Cluster
	err := row.Scan(&c.ID, &c.Name, &c.Status, &c.AgentVersion, &c.Wefteventversion, &c.Capabilities,
		&c.LastSeenAt, &c.LastAckedRevision, &c.ActiveCertFingerprint,
		&c.PrevCertFingerprint, &c.PrevCertAcceptedUntil, &c.RevokedAt, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Cluster{}, ErrNotFound
	}
	return c, err
}

// MintAgentBootstrapToken stages a one-time agent bootstrap token (§5.2,
// ≤ 30 d validity); only the hash is stored — the raw token reaches the
// operator out of band, mirroring the admin bootstrap flow.
func (s *Store) MintAgentBootstrapToken(ctx context.Context, clusterID string, tokenHash []byte, tokenPrefix, issuedBy string, ttl time.Duration) (time.Time, error) {
	var exp time.Time
	err := s.Pool.QueryRow(ctx, `
		insert into iam.agent_bootstrap_tokens (id, cluster_id, token_hash, token_prefix, issued_by, expires_at)
		values ($1::uuid, $2::uuid, $3, $4, $5::uuid, now() + make_interval(secs => $6))
		returning expires_at`,
		UUIDv7(), clusterID, tokenHash, tokenPrefix, issuedBy, ttl.Seconds()).Scan(&exp)
	return exp, err
}

// BurnAgentBootstrapToken consumes the one-time token: the
// used_at-is-null guard makes two concurrent registrations resolve to
// exactly one winner; burned, revoked, expired tokens — and tokens of a
// revoked cluster — are uniformly unknown.
func (s *Store) BurnAgentBootstrapToken(ctx context.Context, tokenHash []byte) (string, error) {
	var clusterID string
	err := s.Pool.QueryRow(ctx, `
		update iam.agent_bootstrap_tokens t set used_at = now()
		 from iam.clusters c
		 where t.token_hash = $1 and t.used_at is null and t.revoked_at is null
		   and t.expires_at > now() and c.id = t.cluster_id and c.revoked_at is null
		returning t.cluster_id::text`, tokenHash).Scan(&clusterID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnknownToken
	}
	return clusterID, err
}

// TokenCluster resolves a usable bootstrap token's cluster row for the
// §5.2 pre-burn validation (unburned, unexpired, unrevoked token of an
// unrevoked cluster). The burn itself is the single-winner point.
func (s *Store) TokenCluster(ctx context.Context, tokenHash []byte) (Cluster, error) {
	return scanCluster(s.Pool.QueryRow(ctx, `
		select c.id::text, c.name, c.status, c.agent_version, c.wefteventversion, c.capabilities,
		       c.last_seen_at, c.last_acked_revision, c.active_cert_fingerprint,
		       c.prev_cert_fingerprint, c.prev_cert_accepted_until, c.revoked_at, c.created_at
		  from iam.agent_bootstrap_tokens t
		  join iam.clusters c on c.id = t.cluster_id
		 where t.token_hash = $1 and t.used_at is null and t.revoked_at is null
		   and t.expires_at > now() and c.revoked_at is null`, tokenHash))
}

// RotateAgentCert records a mid-stream cert renewal (§5.10): `to` becomes
// the active fingerprint and the replaced cert (`from` — the one the agent
// authenticated with) stays acceptable until now()+grace, the 24 h
// dual-cert window so a renewal frame lost to a disconnect cannot brick
// the agent (the reconnect re-requests renewal). A failed rotation leaves
// the old state intact, so the hub must not send the frame past it.
func (s *Store) RotateAgentCert(ctx context.Context, clusterID, from, to string, grace time.Duration) error {
	_, err := s.Pool.Exec(ctx, `
		update iam.clusters set active_cert_fingerprint = $3,
		       prev_cert_fingerprint = $2, prev_cert_accepted_until = now() + make_interval(secs => $4)
		 where id = $1::uuid`, clusterID, from, to, grace.Seconds())
	return err
}

// RevokeClusterAtomically is the atomic path: delete/retire sets revoked_at
// and revokes all its bootstrap tokens in one transaction — a revoked
// agent can neither re-register nor renew, and the per-message revocation
// check sees revoked_at on the next frame.
func (s *Store) RevokeClusterAtomically(ctx context.Context, clusterID string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx,
		`update iam.clusters set revoked_at = now(), status = 'retired' where id = $1::uuid`, clusterID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`update iam.agent_bootstrap_tokens set revoked_at = now() where cluster_id = $1::uuid and revoked_at is null`, clusterID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ClusterConnected records the connection-registry transition: agent
// version, active cert fingerprint, and the agent-declared stream
// attributes (§5.2 rules 2-3, §6.6 step 4). A fresh bootstrap kills the
// previous cert outright (§5.10: the previous cert is revoked when the
// new one issues) — no grace window survives a re-registration.
func (s *Store) ClusterConnected(ctx context.Context, clusterID, agentVersion, certFingerprint string, wefteventversion int32, capabilities []string) error {
	_, err := s.Pool.Exec(ctx, `
		update iam.clusters set status = 'connected', agent_version = $2,
		       active_cert_fingerprint = $3, prev_cert_fingerprint = null,
		       prev_cert_accepted_until = null, wefteventversion = $4, capabilities = $5,
		       last_seen_at = now()
		 where id = $1::uuid and revoked_at is null`,
		clusterID, agentVersion, certFingerprint, wefteventversion, capabilities)
	return err
}

// AckThrough records a durable-watermark sync (§5.6 rule 4): the agent
// applied through N, so every unacked row ≤ N is acked and the watermark
// advances to N. Only meaningful for applied state — the hub treats the
// watermark frame as an applied claim.
func (s *Store) AckThrough(ctx context.Context, clusterID string, revision int64) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		update events.agent_desired_state set acked_at = now()
		 where cluster_id = $1::uuid and revision <= $2 and acked_at is null`,
		clusterID, revision); err != nil {
		return err
	}
	// The advance is bounded by the highest real revision ≤ N: a
	// speculative N above all history must not strand later failed
	// revisions below it (the watermark is load-bearing for the replay
	// pool), while a claim over already-acked rows still settles them.
	// greatest() makes a post-GC backward advance impossible: if GC has
	// deleted applied rows above the remaining ones, least() alone could
	// move the watermark below its current value and re-open the pool.
	if _, err := tx.Exec(ctx, `
		update iam.clusters c set last_acked_revision = greatest(c.last_acked_revision, least($2, (
			select max(d.revision) from events.agent_desired_state d
			 where d.cluster_id = c.id and d.revision <= $2)))
		 where c.id = $1::uuid and c.last_acked_revision < $2
		   and exists (select 1 from events.agent_desired_state d
						where d.cluster_id = c.id and d.revision <= $2)`, clusterID, revision); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ClusterHeartbeat refreshes last_seen_at (15 s cadence, §5.4) and
// recovers an unreachable cluster to connected.
func (s *Store) ClusterHeartbeat(ctx context.Context, clusterID string) error {
	_, err := s.Pool.Exec(ctx, `
		update iam.clusters set last_seen_at = now(),
		       status = case when status = 'unreachable' then 'connected' else status end
		 where id = $1::uuid and revoked_at is null`, clusterID)
	return err
}

// ClusterUnreachable marks the 45 s heartbeat loss (§5.6 rule 1);
// last_seen_at keeps the last genuinely-seen instant.
func (s *Store) ClusterUnreachable(ctx context.Context, clusterID string) error {
	_, err := s.Pool.Exec(ctx,
		`update iam.clusters set status = 'unreachable' where id = $1::uuid`, clusterID)
	return err
}

// AppendDesiredState appends one per-cluster revision (§5.5). Monotonicity
// is enforced against the current max, not just the PK: a stale-append
// race that skips the guard still loses to on-conflict and resolves to
// the same error. Revision 0 is never valid (counter starts at 1). The
// §5.6 rule 1 per-message quota (1 MiB, hub-enforced) is checked on the
// wire-size manifest before anything is stored.
func (s *Store) AppendDesiredState(ctx context.Context, clusterID string, revision int64, manifest json.RawMessage) error {
	if len(manifest) > MaxDesiredStateBytes {
		return ErrDesiredStateTooLarge
	}
	tag, err := s.Pool.Exec(ctx, `
		insert into events.agent_desired_state (cluster_id, revision, manifest)
		select $1::uuid, $2, $3
		 where $2 > coalesce((select max(revision) from events.agent_desired_state
		                       where cluster_id = $1::uuid), 0)
		on conflict (cluster_id, revision) do nothing`,
		clusterID, revision, manifest)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrRevisionNotMonotonic
	}
	return nil
}

// fleetManifest is the jsonb shape of a Fleet-produced desired-state row:
// manifest_set arrives rendered+gzip'd (binary, §5.9) and
// jsonb holds text, so the wire bytes ride base64 under a discriminated
// key. The §5.6 rule 1 quota is enforced on the wire size
// (len(manifestSet)), not the stored envelope. The hub decodes at push
// time — the manifest_set itself is delivered verbatim (§5.5).
type fleetManifest struct {
	ManifestSet  []byte `json:"manifestSet"`
	DigestSet    string `json:"digestSet"`
	SignatureRef string `json:"signatureRef"`
}

const fleetManifestKey = "$fleet"

// AppendFleetDesiredState appends one revision pulled from Fleet's
// DesiredState.GetCurrent: the same monotonic per-cluster
// guard as AppendDesiredState, with the quota on the wire-size set and
// the envelope wrapping done here so callers pass the raw payload.
func (s *Store) AppendFleetDesiredState(ctx context.Context, clusterID string, revision int64, manifestSet []byte, digestSet, signatureRef string) error {
	if len(manifestSet) > MaxDesiredStateBytes {
		return ErrDesiredStateTooLarge
	}
	if len(digestSet) > MaxDigestSetBytes || len(signatureRef) > MaxSignatureRefBytes {
		return ErrFleetEnvelopeTooLarge
	}
	wrapped, err := json.Marshal(map[string]fleetManifest{fleetManifestKey: {
		ManifestSet: manifestSet, DigestSet: digestSet, SignatureRef: signatureRef,
	}})
	if err != nil {
		return err
	}
	tag, err := s.Pool.Exec(ctx, `
		insert into events.agent_desired_state (cluster_id, revision, manifest)
		select $1::uuid, $2, $3
		 where $2 > coalesce((select max(revision) from events.agent_desired_state
		                       where cluster_id = $1::uuid), 0)
		on conflict (cluster_id, revision) do nothing`,
		clusterID, revision, wrapped)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrRevisionNotMonotonic
	}
	return nil
}

// DecodeFleetManifest unwraps a Fleet-produced row for the push path. ok
// is false for anything that is not exactly the well-formed envelope —
// rows from other producers (and corrupted ones) are delivered verbatim.
func DecodeFleetManifest(m json.RawMessage) (manifestSet []byte, digestSet, signatureRef string, ok bool) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(m, &envelope); err != nil {
		return nil, "", "", false
	}
	raw, present := envelope[fleetManifestKey]
	if !present {
		return nil, "", "", false
	}
	var fm fleetManifest
	if err := json.Unmarshal(raw, &fm); err != nil {
		return nil, "", "", false
	}
	return fm.ManifestSet, fm.DigestSet, fm.SignatureRef, true
}

// DesiredStateRow is one events.agent_desired_state row.
type DesiredStateRow struct {
	Revision     int64
	Manifest     json.RawMessage
	CreatedAt    time.Time
	DispatchedAt *time.Time
}

// redeliverablePredicate is the replay pool: rows never acked, plus rows
// acked with a non-applied outcome above the applied watermark — a failed
// apply must redeliver, while anything at or
// below last_acked_revision is superseded (redelivering it would only
// earn rejected:stale_revision churn). Pre-migration acked rows have a
// NULL outcome, which is distinct from 'applied' — they re-enter the
// pool, un-stranding rows acked under the old semantics.
const redeliverablePredicate = `
	(acked_at is null
	 or (ack_outcome is distinct from 'applied'
	     and revision > (select last_acked_revision from iam.clusters where id = $1::uuid)))`

// UnackedDesiredState returns the rows to replay on (re)connect, in
// revision order (§5.6 rule 4).
func (s *Store) UnackedDesiredState(ctx context.Context, clusterID string) ([]DesiredStateRow, error) {
	rows, err := s.Pool.Query(ctx, `
		select revision, manifest, created_at, dispatched_at
		  from events.agent_desired_state
		 where cluster_id = $1::uuid and `+redeliverablePredicate+`
		 order by revision`, clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DesiredStateRow
	for rows.Next() {
		var r DesiredStateRow
		if err := rows.Scan(&r.Revision, &r.Manifest, &r.CreatedAt, &r.DispatchedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UnackedDesiredStateAfter pages the unacked backlog past a cursor, in
// revision order, capped at limit — the replay primitive: the hub
// fetches pages instead of re-SELECTing the whole unacked backlog.
func (s *Store) UnackedDesiredStateAfter(ctx context.Context, clusterID string, after int64, limit int) ([]DesiredStateRow, error) {
	rows, err := s.Pool.Query(ctx, `
		select revision, manifest, created_at, dispatched_at
		  from events.agent_desired_state
		 where cluster_id = $1::uuid and `+redeliverablePredicate+` and revision > $2
		 order by revision
		 limit $3`, clusterID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DesiredStateRow
	for rows.Next() {
		var r DesiredStateRow
		if err := rows.Scan(&r.Revision, &r.Manifest, &r.CreatedAt, &r.DispatchedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// HighestDesiredRevision is the cluster's current watermark (§5.2 rule 4).
func (s *Store) HighestDesiredRevision(ctx context.Context, clusterID string) (int64, error) {
	var rev int64
	err := s.Pool.QueryRow(ctx,
		`select coalesce(max(revision), 0) from events.agent_desired_state where cluster_id = $1::uuid`,
		clusterID).Scan(&rev)
	return rev, err
}

// MarkDispatched stamps first shipment (§3.3 delivery bookkeeping).
func (s *Store) MarkDispatched(ctx context.Context, clusterID string, revision int64) error {
	_, err := s.Pool.Exec(ctx, `
		update events.agent_desired_state set dispatched_at = now()
		 where cluster_id = $1::uuid and revision = $2 and dispatched_at is null`,
		clusterID, revision)
	return err
}

// AckDesiredState records the ack outcome and — for "applied" only
// (§5.5) — advances iam.clusters.last_acked_revision monotonically. The
// outcome is persisted per row: non-applied revisions must stay
// redeliverable (a rejected apply is retried on the next replay).
func (s *Store) AckDesiredState(ctx context.Context, clusterID string, revision int64, outcome string) error {
	outcome = sanitizeAckOutcome(outcome)
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `
		update events.agent_desired_state set acked_at = now(), ack_outcome = $3
		 where cluster_id = $1::uuid and revision = $2`, clusterID, revision, outcome)
	if err != nil {
		return err
	}
	// The advance requires the ack to have matched a row: an ack for a
	// nonexistent revision must not raise the redelivery cutoff — the
	// watermark is load-bearing for the replay pool (a speculative applied
	// ack would strand every later failed revision below it).
	if outcome == "applied" && tag.RowsAffected() == 1 {
		if _, err := tx.Exec(ctx, `
			update iam.clusters set last_acked_revision = $2
			 where id = $1::uuid and last_acked_revision < $2`, clusterID, revision); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// maxAckOutcomeBytes bounds the agent-supplied ack_outcome value. The
// documented taxonomy is 'applied' and 'rejected:<reason>' — cap and
// charset are hygiene, deliberately NOT a hard enum: an agent
// newer than the hub must be able to record an unknown outcome without
// stranding (the redeliverable predicate keys only on the literal
// 'applied', so any non-applied value behaves identically).
const maxAckOutcomeBytes = 64

// sanitizeAckOutcome keeps the taxonomy charset and truncates past the
// cap; novel outcomes from newer agents survive round-trip modulo
// out-of-charset bytes. A filtered value that collapses to the literal
// "applied" (a garbled "applied " or "applied!") is refused as "": the
// strip must not mint a watermark-advancing outcome the agent never
// sent — empty is acked-but-still-redeliverable (fail-safe).
func sanitizeAckOutcome(outcome string) string {
	if len(outcome) <= maxAckOutcomeBytes && isAckOutcomeCharset(outcome) {
		return outcome
	}
	b := make([]byte, 0, min(len(outcome), maxAckOutcomeBytes))
	for i := 0; i < len(outcome) && len(b) < maxAckOutcomeBytes; i++ {
		if isAckOutcomeByte(outcome[i]) {
			b = append(b, outcome[i])
		}
	}
	if filtered := string(b); filtered == "applied" && outcome != "applied" {
		return ""
	}
	return string(b)
}

func isAckOutcomeCharset(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAckOutcomeByte(s[i]) {
			return false
		}
	}
	return true
}

func isAckOutcomeByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == ':' || c == '_' || c == '-'
}

// GCAckedDesiredState drops acked rows past the retention window (§5.6
// rule 6: GC acked rows after 7 d — this also bounds how long a
// non-applied revision keeps being retried); returns rows deleted.
func (s *Store) GCAckedDesiredState(ctx context.Context, keepFor time.Duration) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `
		delete from events.agent_desired_state
		 where acked_at is not null and acked_at < now() - make_interval(secs => $1)`,
		keepFor.Seconds())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// RefreshLease renews the shard-ring membership (§3.3: TTL 15 s,
// refreshed every 5 s).
func (s *Store) RefreshLease(ctx context.Context, replicaID string, ttl time.Duration) error {
	_, err := s.Pool.Exec(ctx, `
		insert into events.replica_leases (replica_id, expires_at)
		values ($1, now() + make_interval(secs => $2))
		on conflict (replica_id) do update set expires_at = now() + make_interval(secs => $2)`,
		replicaID, ttl.Seconds())
	return err
}

// PruneExpiredLeases drops replica leases whose TTL lapsed (§3.3); the
// maintenance pass runs it alongside the acked-row GC. Returns rows
// deleted.
func (s *Store) PruneExpiredLeases(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `delete from events.replica_leases where expires_at < now()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
