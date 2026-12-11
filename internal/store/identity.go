package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Identity and token stores (§7.1). All statements are parameterized; every
// state transition is a conditional write (WHERE guard + rows-affected or
// RETURNING) so replay/rotation/burn races resolve to exactly one winner
// (parameterized query discipline). DB-backed tests land with the
// testcontainers harness.

var (
	// ErrUserDisabled: JIT upsert refused because the account is not active.
	ErrUserDisabled = errors.New("store: user account is disabled")
	// ErrUnknownToken: hash matched nothing usable (never issued, expired,
	// burned, or older than the immediately-prior rotation).
	ErrUnknownToken = errors.New("store: unknown, expired, or burned token")
	// ErrReuseDetected: a superseded refresh token was presented outside the
	// one-time grace window; the whole token family has been revoked.
	ErrReuseDetected = errors.New("store: refresh token reuse detected; token family revoked")
)

// GraceWindow bounds the one-time refresh reuse-grace (<= 30 s).
const GraceWindow = 30 * time.Second

// BootstrapTTL is the one-time admin token lifetime.
const BootstrapTTL = 24 * time.Hour

type User struct {
	ID          string
	Issuer      string
	Subject     string
	Email       *string
	DisplayName *string
	Status      string
	LastLoginAt *time.Time
	CreatedAt   time.Time
}

// UpsertUser JIT-provisions the user at session creation (§7.1: ID tokens
// are accepted only there). The update path is guarded on status='active',
// so a disabled account yields ErrUserDisabled and its last_login_at is
// never advanced.
func (s *Store) UpsertUser(ctx context.Context, issuer, subject string, email, displayName *string) (User, error) {
	var u User
	err := s.Pool.QueryRow(ctx, `
		insert into iam.users (id, issuer, subject, email, display_name, last_login_at)
		values ($1::uuid, $2, $3, $4, $5, now())
		on conflict (issuer, subject) do update
		  set email = coalesce(excluded.email, iam.users.email),
		      display_name = coalesce(excluded.display_name, iam.users.display_name),
		      last_login_at = now()
		where iam.users.status = 'active'
		returning id::text, issuer, subject, email, display_name, status`,
		UUIDv7(), issuer, subject, email, displayName,
	).Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUserDisabled
	}
	return u, err
}

type Session struct {
	ID        string
	UserID    string
	FamilyID  string
	Client    string
	Device    *string
	ExpiresAt time.Time
}

// CreateSession opens a session with a fresh refresh-token family. The
// caller mints the wfp_srt_ token and passes only its SHA-256 hash. Groups
// is the §6.1 session snapshot: group-derived access is evaluated at
// session creation only.
func (s *Store) CreateSession(ctx context.Context, userID, client string, device *string, groups []string, refreshHash []byte, refreshTTL time.Duration) (Session, error) {
	var sess Session
	err := s.Pool.QueryRow(ctx, `
		insert into iam.sessions (id, user_id, client, device_label, groups, token_family_id, refresh_token_hash, expires_at)
		values ($1::uuid, $2::uuid, $3, $4, coalesce($5::uuid[], '{}'), $6::uuid, $7, now() + make_interval(secs => $8))
		returning id::text, user_id::text, token_family_id::text, client, device_label, expires_at`,
		UUIDv7(), userID, client, device, groups, UUIDv7(), refreshHash, refreshTTL.Seconds(),
	).Scan(&sess.ID, &sess.UserID, &sess.FamilyID, &sess.Client, &sess.Device, &sess.ExpiresAt)
	return sess, err
}

// SessionRow is one listed session (§5.2 listSessions): the display fields
// the authn Session type doesn't carry.
type SessionRow struct {
	ID              string
	Client          string
	Device          *string
	CreatedAt       time.Time
	LastRefreshedAt time.Time
	ExpiresAt       time.Time
}

// ListUserSessions returns the user's sessions newest-first (§5.2
// listSessions: own only, caller-supplied principal). Bounded to the 100
// newest rows — the list is a session-management view, not a warehouse
// query, and an unbounded page is a memory lever. A1 renders a page plus
// a null cursor; cursor pagination lands with the §5.1 milestone.
func (s *Store) ListUserSessions(ctx context.Context, userID string) ([]SessionRow, error) {
	rows, err := s.Pool.Query(ctx, `
		select id::text, client, device_label, created_at, last_refreshed_at, expires_at
		  from iam.sessions
		 where user_id = $1::uuid
		 order by created_at desc
		 limit 100`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SessionRow
	for rows.Next() {
		var sess SessionRow
		if err := rows.Scan(&sess.ID, &sess.Client, &sess.Device,
			&sess.CreatedAt, &sess.LastRefreshedAt, &sess.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// SessionGroups reads the session's §6.1 group snapshot; revoked or unknown
// sessions are ErrUnknownToken.
func (s *Store) SessionGroups(ctx context.Context, sessionID string) ([]string, error) {
	var groups []string
	err := s.Pool.QueryRow(ctx, `
		select groups::text[] from iam.sessions
		 where id = $1::uuid and revoked_at is null`,
		sessionID).Scan(&groups)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnknownToken
	}
	return groups, err
}

// RevokedSessionIDs returns sessions revoked inside the window, for the
// §7.1 access-JWT sid-denylist cache (10 s staleness bound).
func (s *Store) RevokedSessionIDs(ctx context.Context, window time.Duration) (map[string]struct{}, error) {
	rows, err := s.Pool.Query(ctx, `
		select id::text from iam.sessions
		 where revoked_at is not null
		   and revoked_at > now() - make_interval(secs => $1)`,
		window.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = struct{}{}
	}
	return out, rows.Err()
}

type Rotation struct {
	SessionID string
	UserID    string
	FamilyID  string
	// Grace is true when the presented token was the immediately-superseded
	// one inside the one-time reuse-grace window (racing retry).
	Grace bool
}

// RotateRefresh performs the rotating refresh (§7.1): the presented hash
// must be the family's current token (normal rotation) or the
// immediately-superseded token inside the one-time grace window. A
// superseded token whose grace was already spent — or presented after the
// window closed — is theft: the whole token family is revoked (persisted
// even though the call fails) and ErrReuseDetected returned. Detection
// horizon is the immediately-prior token only; anything older is
// ErrUnknownToken. The leading UPDATE is the serialization point: on a
// concurrent rotation Postgres re-evaluates the WHERE guard against the
// updated tuple, so the loser falls through to the grace/theft path.
func (s *Store) RotateRefresh(ctx context.Context, oldHash, newHash []byte, refreshTTL time.Duration) (Rotation, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Rotation{}, err
	}
	defer tx.Rollback(ctx)

	var r Rotation
	err = tx.QueryRow(ctx, `
		update iam.sessions
		   set refresh_token_hash = $2,
		       prev_refresh_token_hash = $1,
		       grace_used_at = null,
		       last_refreshed_at = now(),
		       expires_at = now() + make_interval(secs => $3)
		 where refresh_token_hash = $1
		   and revoked_at is null
		   and expires_at > now()
		returning id::text, user_id::text, token_family_id::text`,
		oldHash, newHash, refreshTTL.Seconds(),
	).Scan(&r.SessionID, &r.UserID, &r.FamilyID)
	if err == nil {
		return r, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Rotation{}, err
	}

	var (
		id, userID, familyID string
		lastRefreshed        time.Time
		graceUsed            *time.Time
		expiresAt            time.Time
		revoked              bool
	)
	err = tx.QueryRow(ctx, `
		select id::text, user_id::text, token_family_id::text,
		       last_refreshed_at, grace_used_at, expires_at, revoked_at is not null
		  from iam.sessions
		 where prev_refresh_token_hash = $1`,
		oldHash,
	).Scan(&id, &userID, &familyID, &lastRefreshed, &graceUsed, &expiresAt, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return Rotation{}, ErrUnknownToken
	}
	if err != nil {
		return Rotation{}, err
	}

	windowClosed := time.Since(lastRefreshed) > GraceWindow
	switch {
	case revoked || graceUsed != nil || windowClosed:
		// Theft signal: kill the family and persist the kill before failing.
		if _, err := tx.Exec(ctx, `
			update iam.sessions
			   set revoked_at = now(), revoke_reason = 'refresh_reuse'
			 where token_family_id = $1::uuid and revoked_at is null`,
			familyID); err != nil {
			return Rotation{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Rotation{}, err
		}
		return Rotation{}, ErrReuseDetected
	case !expiresAt.After(time.Now()):
		return Rotation{}, ErrUnknownToken
	}

	// One-time grace: re-rotate from the superseded token. The grace_used_at
	// guard keeps it single-use even if two replays race.
	err = tx.QueryRow(ctx, `
		update iam.sessions
		   set refresh_token_hash = $2,
		       grace_used_at = now(),
		       last_refreshed_at = now(),
		       expires_at = now() + make_interval(secs => $3)
		 where id = $1::uuid
		   and prev_refresh_token_hash = $4
		   and grace_used_at is null
		   and revoked_at is null
		returning id::text, user_id::text, token_family_id::text`,
		id, newHash, refreshTTL.Seconds(), oldHash,
	).Scan(&r.SessionID, &r.UserID, &r.FamilyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Rotation{}, ErrUnknownToken
	}
	if err != nil {
		return Rotation{}, err
	}
	r.Grace = true
	return r, tx.Commit(ctx)
}

// RevokeSession disables a session (§7.1 DELETE /v1/auth/sessions/{id});
// reports false when it was already revoked.
func (s *Store) RevokeSession(ctx context.Context, sessionID, reason string) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `
		update iam.sessions set revoked_at = now(), revoke_reason = $2
		 where id = $1::uuid and revoked_at is null`,
		sessionID, reason)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// SessionOwner returns the session's user id for the revoke-endpoint
// ownership check; a session that does not exist is ErrNotFound. The
// revoked state is deliberately not consulted — an already-revoked session
// still answers 204 on DELETE (idempotent), never an existence hint.
func (s *Store) SessionOwner(ctx context.Context, sessionID string) (string, error) {
	var userID string
	err := s.Pool.QueryRow(ctx,
		`select user_id::text from iam.sessions where id = $1::uuid`, sessionID).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return userID, err
}

// RevokeFamily revokes every live session sharing the token family
// (refresh-theft response, logout-all); returns rows revoked.
func (s *Store) RevokeFamily(ctx context.Context, familyID, reason string) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `
		update iam.sessions set revoked_at = now(), revoke_reason = $2
		 where token_family_id = $1::uuid and revoked_at is null`,
		familyID, reason)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

type APIToken struct {
	TokenID            string
	ServiceAccountID   string
	WorkspaceID        string
	ServiceAccountName string
	ExpiresAt          time.Time
}

// LookupAPIToken resolves a wfp_ api token by hash (the authn path): the
// token and its owning service account must both be live; last_used_at is
// touched in the same statement. Anything else is ErrUnknownToken — the
// reason never distinguishes revoked from expired (§7.1 uniform rejection).
func (s *Store) LookupAPIToken(ctx context.Context, tokenHash []byte) (APIToken, error) {
	var t APIToken
	err := s.Pool.QueryRow(ctx, `
		with touched as (
		  update iam.api_tokens
		     set last_used_at = now()
		   where token_hash = $1
		     and revoked_at is null
		     and expires_at > now()
		  returning id::text, service_account_id, expires_at
		)
		select touched.id, touched.service_account_id::text, touched.expires_at,
		       sa.workspace_id::text, sa.name
		  from touched
		  join iam.service_accounts sa
		    on sa.id = touched.service_account_id and sa.status = 'active'`,
		tokenHash,
	).Scan(&t.TokenID, &t.ServiceAccountID, &t.ExpiresAt, &t.WorkspaceID, &t.ServiceAccountName)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIToken{}, ErrUnknownToken
	}
	return t, err
}

// CreateAPIToken stores only the token hash and a display prefix
// (§831: tokens never logged in full).
func (s *Store) CreateAPIToken(ctx context.Context, serviceAccountID, name string, tokenHash []byte, tokenPrefix string, expiresAt time.Time) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `
		insert into iam.api_tokens (id, service_account_id, name, token_hash, token_prefix, expires_at)
		values ($1::uuid, $2::uuid, $3, $4, $5, $6)
		returning id::text`,
		UUIDv7(), serviceAccountID, name, tokenHash, tokenPrefix, expiresAt).Scan(&id)
	return id, err
}

// RevokeAPIToken reports false when the token was already revoked.
func (s *Store) RevokeAPIToken(ctx context.Context, tokenID string) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `
		update iam.api_tokens set revoked_at = now()
		 where id = $1::uuid and revoked_at is null`,
		tokenID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// CreateBootstrapToken stages the one-time admin token (24 h by
// default): only its hash is stored; the raw token goes to the
// weftplane-core-bootstrap K8s Secret out of band.
func (s *Store) CreateBootstrapToken(ctx context.Context, tokenHash []byte, ttl time.Duration) (string, time.Time, error) {
	var id string
	var exp time.Time
	err := s.Pool.QueryRow(ctx, `
		insert into iam.bootstrap_tokens (id, token_hash, expires_at)
		values ($1::uuid, $2, now() + make_interval(secs => $3))
		returning id::text, expires_at`,
		UUIDv7(), tokenHash, ttl.Seconds()).Scan(&id, &exp)
	return id, exp, err
}

// BootstrapState reports the two §7.5.1 boot conditions in one query:
// whether any user exists (an installed system never re-mints) and how
// many unused, unexpired bootstrap tokens are staged.
func (s *Store) BootstrapState(ctx context.Context) (users, activeTokens int, err error) {
	err = s.Pool.QueryRow(ctx, `
		select (select count(*) from iam.users),
		       (select count(*) from iam.bootstrap_tokens
		         where used_at is null and expires_at > now())`).
		Scan(&users, &activeTokens)
	return users, activeTokens, err
}

// BootstrapTokenState is a staged token row's lifecycle state.
type BootstrapTokenState struct {
	Staged    bool
	UsedAt    *time.Time
	ExpiresAt time.Time
}

// BootstrapTokenStaged reports whether a row for this exact hash exists in
// any state — the WEFT_BOOTSTRAP_TOKEN restart idempotence — with its
// lifecycle fields so the caller can warn on an expired-never-used token.
// Active-only staging would be wrong: after a burn the row remains, and
// re-staging the same secret would violate token_hash's UNIQUE (and re-arm
// a spent credential).
func (s *Store) BootstrapTokenStaged(ctx context.Context, tokenHash []byte) (BootstrapTokenState, error) {
	var st BootstrapTokenState
	err := s.Pool.QueryRow(ctx, `
		select used_at, expires_at from iam.bootstrap_tokens where token_hash = $1`, tokenHash).
		Scan(&st.UsedAt, &st.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return BootstrapTokenState{}, nil
	}
	if err != nil {
		return BootstrapTokenState{}, err
	}
	st.Staged = true
	return st, nil
}

// BurnBootstrapToken consumes the one-time token: the used_at-is-null guard
// makes two concurrent first uses resolve to exactly one winner.
func (s *Store) BurnBootstrapToken(ctx context.Context, tokenHash []byte) error {
	tag, err := s.Pool.Exec(ctx, `
		update iam.bootstrap_tokens set used_at = now()
		 where token_hash = $1 and used_at is null and expires_at > now()`,
		tokenHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUnknownToken
	}
	return nil
}

// bootstrapIssuer is synthetic — never a real IdP — so the bootstrap admin
// cannot collide with an OIDC identity.
const bootstrapIssuer = "https://bootstrap.weftplane.internal"

const bootstrapSubject = "bootstrap-admin"

// BootstrapSession performs §7.5 atomically: burn the one-time token
// (single-use guarantee), provision the platform-admin user, grant the
// platform-scope admin binding (§7.5.3 — the session "holds a
// platform-admin binding but no other powers"), and open the session. Any
// failure rolls the burn back, so a crashed first run can retry. A disabled
// bootstrap account is refused before a session opens (ErrUserDisabled), as
// on the provisioning path. The returned audit is the write-ahead
// binding.create row a newly created platform grant appended (nil when the
// grant already existed); the handler settles it after commit.
func (s *Store) BootstrapSession(ctx context.Context, tokenHash []byte, client string, device *string, refreshHash []byte, refreshTTL time.Duration, requestID string) (User, Session, *AuditEntry, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return User{}, Session{}, nil, err
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx, `
		update iam.bootstrap_tokens set used_at = now()
		 where token_hash = $1 and used_at is null and expires_at > now()`,
		tokenHash)
	if err != nil {
		return User{}, Session{}, nil, err
	}
	if tag.RowsAffected() == 0 {
		return User{}, Session{}, nil, ErrUnknownToken
	}

	var u User
	err = tx.QueryRow(ctx, `
		insert into iam.users (id, issuer, subject, last_login_at)
		values ($1::uuid, $2, $3, now())
		on conflict (issuer, subject) do update set last_login_at = now()
		returning id::text, issuer, subject, email, display_name, status`,
		UUIDv7(), bootstrapIssuer, bootstrapSubject,
	).Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Status)
	if err != nil {
		return User{}, Session{}, nil, err
	}
	// A disabled bootstrap account must not receive a session; returning
	// here rolls the token burn back with the rest of the transaction.
	if u.Status != "active" {
		return User{}, Session{}, nil, ErrUserDisabled
	}

	// Lock-order invariant: every RBAC write path takes the rbac_version
	// row lock (BumpRBACVersionTx) before the audit-chain advisory lock
	// (AppendTx). Reversing the order here would deadlock (40P01) against
	// concurrent binding/user mutations that bump→append. The bump is
	// unconditional and harmless when no binding is created.
	if err := BumpRBACVersionTx(ctx, tx); err != nil {
		return User{}, Session{}, nil, err
	}

	// Idempotent grant: exactly one platform-admin binding per bootstrap
	// user. A created grant gets its own write-ahead audit row; the
	// NOT-EXISTS guard yields no RETURNING row when it already exists.
	var platformBindingID string
	err = tx.QueryRow(ctx, `
		insert into iam.role_bindings (id, scope, role_name, subject_type, subject_id, created_by)
		select $1::uuid, 'platform', 'admin', 'user', $2::uuid, $2::uuid
		 where not exists (
		   select 1 from iam.role_bindings
		    where scope = 'platform' and subject_type = 'user'
		      and subject_id = $2::uuid and role_name = 'admin')
		returning id::text`,
		UUIDv7(), u.ID).Scan(&platformBindingID)
	var audit *AuditEntry
	switch {
	case err == nil:
		audit = &AuditEntry{
			ActorType: "user", ActorID: u.ID, RequestID: requestID,
			Action: "binding.create", ResourceType: "role_binding",
			ResourceID: platformBindingID,
			Payload: mustJSON(map[string]any{
				"scope":   "platform",
				"role":    map[string]any{"name": "admin"},
				"subject": map[string]any{"type": "user", "id": u.ID},
			}),
		}
		if err := AppendTx(ctx, tx, audit); err != nil {
			return User{}, Session{}, nil, err
		}
	case errors.Is(err, pgx.ErrNoRows):
		// Binding already present: nothing created, nothing audited.
	default:
		return User{}, Session{}, nil, err
	}

	var sess Session
	err = tx.QueryRow(ctx, `
		insert into iam.sessions (id, user_id, client, device_label, groups, token_family_id, refresh_token_hash, expires_at)
		values ($1::uuid, $2::uuid, $3, $4, '{}'::uuid[], $5::uuid, $6, now() + make_interval(secs => $7))
		returning id::text, user_id::text, token_family_id::text, client, device_label, expires_at`,
		UUIDv7(), u.ID, client, device, UUIDv7(), refreshHash, refreshTTL.Seconds(),
	).Scan(&sess.ID, &sess.UserID, &sess.FamilyID, &sess.Client, &sess.Device, &sess.ExpiresAt)
	if err != nil {
		return User{}, Session{}, nil, err
	}
	return u, sess, audit, tx.Commit(ctx)
}

// ProvisionedResource is one resource a bootstrap run created or adopted:
// status is "created" on first run and "existing" when adopted idempotently.
type ProvisionedResource struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Status string `json:"status"`
}

// ProvisionedBinding is the workspace-scope admin grant outcome. ID is the
// binding row id used by the write-ahead audit; the Console contract does
// not carry it on the wire.
type ProvisionedBinding struct {
	ID     string `json:"-"`
	Role   string `json:"role"`
	Scope  string `json:"scope"`
	Status string `json:"status"`
}

// BootstrapProvision is the provisioning outcome of one bootstrap run.
// The handler renders it as the `provisioned` response object; Audits
// carries the write-ahead rows the handler completes after the transaction
// commits (nil when nothing was created).
type BootstrapProvision struct {
	Workspace ProvisionedResource `json:"workspace"`
	Project   ProvisionedResource `json:"project"`
	Binding   ProvisionedBinding  `json:"binding"`
	Report    []string            `json:"report"`
	Audits    []*AuditEntry       `json:"-"`
}

// BootstrapSessionProvisioned is §7.5 with first-run provisioning in one
// transaction: burn the one-time token, upsert the bootstrap admin, ensure
// the platform admin binding, adopt-or-create workspace "default",
// adopt-or-create project "default", grant workspace-scope admin to the
// bootstrap user, append write-ahead audit rows for each creation, and
// open the session. Any failure rolls back the burn, so a crashed first
// run can retry with the same token.
func (s *Store) BootstrapSessionProvisioned(ctx context.Context, tokenHash []byte, client string, device *string, refreshHash []byte, refreshTTL time.Duration, requestID string) (User, Session, BootstrapProvision, error) {
	prov := BootstrapProvision{Report: []string{}}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return User{}, Session{}, prov, err
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx, `
		update iam.bootstrap_tokens set used_at = now()
		 where token_hash = $1 and used_at is null and expires_at > now()`,
		tokenHash)
	if err != nil {
		return User{}, Session{}, prov, err
	}
	if tag.RowsAffected() == 0 {
		return User{}, Session{}, prov, ErrUnknownToken
	}

	var u User
	err = tx.QueryRow(ctx, `
		insert into iam.users (id, issuer, subject, last_login_at)
		values ($1::uuid, $2, $3, now())
		on conflict (issuer, subject) do update set last_login_at = now()
		returning id::text, issuer, subject, email, display_name, status`,
		UUIDv7(), bootstrapIssuer, bootstrapSubject,
	).Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Status)
	if err != nil {
		return User{}, Session{}, prov, err
	}
	// A disabled bootstrap account must not receive a session. Returning
	// here rolls the token burn back with the rest of the transaction.
	if u.Status != "active" {
		return User{}, Session{}, prov, ErrUserDisabled
	}

	// Lock-order invariant (same as BootstrapSession): bump rbac_version
	// before the first AppendTx — every RBAC write path locks bump→append,
	// and append→bump would ABBA-deadlock (40P01) with concurrent binding
	// or user mutations. Unconditional, harmless when nothing is created.
	if err := BumpRBACVersionTx(ctx, tx); err != nil {
		return User{}, Session{}, prov, err
	}

	// Idempotent platform grant (§7.5.3): exactly one platform-admin binding
	// per bootstrap user. The NOT-EXISTS guard yields no RETURNING row when
	// the binding already exists; a created grant gets its own write-ahead
	// audit row like the workspace/project/binding below.
	var platformBindingID string
	err = tx.QueryRow(ctx, `
		insert into iam.role_bindings (id, scope, role_name, subject_type, subject_id, created_by)
		select $1::uuid, 'platform', 'admin', 'user', $2::uuid, $2::uuid
		 where not exists (
		   select 1 from iam.role_bindings
		    where scope = 'platform' and subject_type = 'user'
		      and subject_id = $2::uuid and role_name = 'admin')
		returning id::text`,
		UUIDv7(), u.ID).Scan(&platformBindingID)
	switch {
	case err == nil:
		a := &AuditEntry{
			ActorType: "user", ActorID: u.ID, RequestID: requestID,
			Action: "binding.create", ResourceType: "role_binding",
			ResourceID: platformBindingID,
			Payload: mustJSON(map[string]any{
				"scope":   "platform",
				"role":    map[string]any{"name": "admin"},
				"subject": map[string]any{"type": "user", "id": u.ID},
			}),
		}
		if err := AppendTx(ctx, tx, a); err != nil {
			return User{}, Session{}, prov, err
		}
		prov.Audits = append(prov.Audits, a)
	case errors.Is(err, pgx.ErrNoRows):
		// Binding already present: nothing created, nothing audited.
	default:
		return User{}, Session{}, prov, err
	}

	wsID, wsStatus, err := provisionWorkspaceTx(ctx, tx)
	if err != nil {
		return User{}, Session{}, prov, err
	}
	prov.Workspace = ProvisionedResource{Name: "default", ID: wsID, Status: wsStatus}
	prov.Report = append(prov.Report, "workspace default "+wsStatus)
	if wsStatus == "created" {
		a := &AuditEntry{
			ActorType: "user", ActorID: u.ID, RequestID: requestID,
			WorkspaceID: wsID, Action: "workspace.create",
			ResourceType: "workspace", ResourceID: wsID,
			Payload: mustJSON(map[string]any{"name": "default"}),
		}
		if err := AppendTx(ctx, tx, a); err != nil {
			return User{}, Session{}, prov, err
		}
		prov.Audits = append(prov.Audits, a)
	}

	projID, namespace, projStatus, err := provisionProjectTx(ctx, tx, wsID)
	if err != nil {
		return User{}, Session{}, prov, err
	}
	prov.Project = ProvisionedResource{Name: "default", ID: projID, Status: projStatus}
	prov.Report = append(prov.Report, "project default "+projStatus)
	if projStatus == "created" {
		a := &AuditEntry{
			ActorType: "user", ActorID: u.ID, RequestID: requestID,
			WorkspaceID: wsID, Action: "project.create",
			ResourceType: "project", ResourceID: projID,
			Payload: mustJSON(map[string]any{"name": "default", "namespace": namespace}),
		}
		if err := AppendTx(ctx, tx, a); err != nil {
			return User{}, Session{}, prov, err
		}
		prov.Audits = append(prov.Audits, a)
	}

	bindingID, bindStatus, err := provisionWorkspaceAdminBindingTx(ctx, tx, wsID, u.ID)
	if err != nil {
		return User{}, Session{}, prov, err
	}
	prov.Binding = ProvisionedBinding{ID: bindingID, Role: "admin", Scope: "workspace", Status: bindStatus}
	prov.Report = append(prov.Report, "workspace admin binding "+bindStatus)
	if bindStatus == "created" {
		a := &AuditEntry{
			ActorType: "user", ActorID: u.ID, RequestID: requestID,
			WorkspaceID: wsID, Action: "binding.create",
			ResourceType: "role_binding", ResourceID: bindingID,
			Payload: mustJSON(map[string]any{
				"scope":   "workspace",
				"role":    map[string]any{"name": "admin"},
				"subject": map[string]any{"type": "user", "id": u.ID},
			}),
		}
		if err := AppendTx(ctx, tx, a); err != nil {
			return User{}, Session{}, prov, err
		}
		prov.Audits = append(prov.Audits, a)
	}

	var sess Session
	err = tx.QueryRow(ctx, `
		insert into iam.sessions (id, user_id, client, device_label, groups, token_family_id, refresh_token_hash, expires_at)
		values ($1::uuid, $2::uuid, $3, $4, '{}'::uuid[], $5::uuid, $6, now() + make_interval(secs => $7))
		returning id::text, user_id::text, token_family_id::text, client, device_label, expires_at`,
		UUIDv7(), u.ID, client, device, UUIDv7(), refreshHash, refreshTTL.Seconds(),
	).Scan(&sess.ID, &sess.UserID, &sess.FamilyID, &sess.Client, &sess.Device, &sess.ExpiresAt)
	if err != nil {
		return User{}, Session{}, prov, err
	}
	return u, sess, prov, tx.Commit(ctx)
}

// provisionWorkspaceTx adopts-or-creates the bootstrap workspace. A
// soft-deleted or suspended (status != active) "default" is revived:
// bootstrap must land on a live workspace, and the alternative (leaving it
// deleted/suspended) would strand the project below it.
func provisionWorkspaceTx(ctx context.Context, tx pgx.Tx) (id, status string, err error) {
	tag, err := tx.Exec(ctx, `
		insert into iam.workspaces (id, name, display_name, quota, settings)
		values ($1::uuid, 'default', 'Default', '{}', '{}')
		on conflict (name) do nothing`, UUIDv7())
	if err != nil {
		return "", "", err
	}
	created := tag.RowsAffected() > 0
	if !created {
		if _, err := tx.Exec(ctx, `
			update iam.workspaces set status = 'active', deleted_at = null, updated_at = now()
			 where name = 'default' and (deleted_at is not null or status <> 'active')`); err != nil {
			return "", "", err
		}
	}
	if err := tx.QueryRow(ctx,
		`select id::text from iam.workspaces where name = 'default'`).Scan(&id); err != nil {
		return "", "", err
	}
	if created {
		return id, "created", nil
	}
	return id, "existing", nil
}

// provisionProjectTx adopts-or-creates project "default" in the workspace.
// The namespace is the deterministic §4.1 mint, so a same-name recreate
// resolves to the same row; a soft-deleted or suspended row is revived for
// the same reason as the workspace.
func provisionProjectTx(ctx context.Context, tx pgx.Tx, workspaceID string) (id, namespace, status string, err error) {
	var wsName string
	if err := tx.QueryRow(ctx,
		`select name from iam.workspaces where id = $1::uuid`, workspaceID).Scan(&wsName); err != nil {
		return "", "", "", err
	}
	namespace = ProjectNamespace(wsName, "default")
	tag, err := tx.Exec(ctx, `
		insert into iam.projects (id, workspace_id, name, namespace)
		values ($1::uuid, $2::uuid, 'default', $3)
		on conflict do nothing`, UUIDv7(), workspaceID, namespace)
	if err != nil {
		return "", "", "", err
	}
	created := tag.RowsAffected() > 0
	if !created {
		if _, err := tx.Exec(ctx, `
			update iam.projects set status = 'active', deleted_at = null
			 where workspace_id = $1::uuid and name = 'default'
			   and (deleted_at is not null or status <> 'active')`,
			workspaceID); err != nil {
			return "", "", "", err
		}
	}
	if err := tx.QueryRow(ctx, `
		select id::text, namespace from iam.projects
		 where workspace_id = $1::uuid and name = 'default'`, workspaceID).Scan(&id, &namespace); err != nil {
		return "", "", "", err
	}
	if created {
		return id, namespace, "created", nil
	}
	return id, namespace, "existing", nil
}

// provisionWorkspaceAdminBindingTx grants workspace-scope admin to the
// bootstrap user, skipping an identical binding (the §5.2 idempotent
// grant). The insert's RETURNING yields no row when the NOT-EXISTS guard
// suppresses it, which is how "exists" is distinguished without a second
// probe in the common case.
func provisionWorkspaceAdminBindingTx(ctx context.Context, tx pgx.Tx, workspaceID, userID string) (id, status string, err error) {
	err = tx.QueryRow(ctx, `
		insert into iam.role_bindings
		  (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		select $1::uuid, $2::uuid, 'workspace', 'admin', 'user', $3::uuid, $3::uuid
		 where not exists (
		   select 1 from iam.role_bindings
		    where scope = 'workspace' and workspace_id = $2::uuid
		      and role_name = 'admin' and subject_type = 'user' and subject_id = $3::uuid)
		returning id::text`, UUIDv7(), workspaceID, userID).Scan(&id)
	if err == nil {
		return id, "created", nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", "", err
	}
	if err := tx.QueryRow(ctx, `
		select id::text from iam.role_bindings
		 where scope = 'workspace' and workspace_id = $1::uuid
		   and role_name = 'admin' and subject_type = 'user' and subject_id = $2::uuid`,
		workspaceID, userID).Scan(&id); err != nil {
		return "", "", err
	}
	return id, "existing", nil
}

// SyncGroups syncs the user's OIDC claim groups (§6.1 step 2): upserts
// groups (source oidc, external_id = claim name), replaces the user's
// oidc-group memberships with the claim set, and returns the claim groups'
// ids for the session snapshot. A membership-sync is a set replacement, not
// a state transition — no conditional-write guard applies.
func (s *Store) SyncGroups(ctx context.Context, userID string, groups []string) ([]string, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	ids := make([]string, 0, len(groups))
	for _, name := range groups {
		var id string
		err := tx.QueryRow(ctx, `
			insert into iam.groups (id, source, external_id, name)
			values ($1::uuid, 'oidc', $2, $2)
			on conflict (source, external_id) do update set name = excluded.name
			returning id::text`,
			UUIDv7(), name).Scan(&id)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if _, err := tx.Exec(ctx, `
		delete from iam.group_members
		 where user_id = $1::uuid
		   and group_id in (select id from iam.groups where source = 'oidc' and external_id != all($2::text[]))`,
		userID, groups); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		insert into iam.group_members (group_id, user_id)
		select id, $1::uuid from iam.groups
		 where source = 'oidc' and external_id = any($2::text[])
		on conflict do nothing`,
		userID, groups); err != nil {
		return nil, err
	}
	return ids, tx.Commit(ctx)
}

// ListUsers pages every account platform-wide (§5.2 listUsers, PA),
// D2-cursored (§5.1 keyset on (created_at, id) desc, default 50 / max 500).
// nextCursor is handed only when a successor row actually exists. Returns
// the page, the next cursor ("" = end), and the total.
func (s *Store) ListUsers(ctx context.Context, cursor string, limit int) ([]User, string, int, error) {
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
		select id::text, issuer, subject, email, display_name, status, last_login_at, created_at
		  from iam.users
		 where (not $1 or (created_at, id) < ($2::timestamptz, $3::uuid))
		 order by created_at desc, id desc
		 limit $4`,
		hasCursor, curTime, curID, limit)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()

	items := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Status, &u.LastLoginAt, &u.CreatedAt); err != nil {
			return nil, "", 0, err
		}
		items = append(items, u)
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}

	var total int
	if err := s.Pool.QueryRow(ctx, `select count(*) from iam.users`).Scan(&total); err != nil {
		return nil, "", 0, err
	}

	next := ""
	if len(items) > 0 {
		last := items[len(items)-1]
		var more bool
		if err := s.Pool.QueryRow(ctx, `
			select exists(
				select 1 from iam.users
				 where (created_at, id) < ($1::timestamptz, $2::uuid))`,
			last.CreatedAt, last.ID).Scan(&more); err != nil {
			return nil, "", 0, err
		}
		if more {
			next = encodePageCursor(last.CreatedAt, last.ID)
		}
	}
	return items, next, total, nil
}

// SetUserStatus disables/reenables an account. Disabling revokes every live
// session in the same transaction — a disabled principal loses access at
// the next check, not at its next refresh. Write-audited.
func (s *Store) SetUserStatus(ctx context.Context, userID, status string, audit *AuditEntry) (User, error) {
	var u User
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return u, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		update iam.users set status = $2
		 where id = $1::uuid
		returning id::text, issuer, subject, email, display_name, status, last_login_at, created_at`,
		userID, status,
	).Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Status, &u.LastLoginAt, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return u, err
	}
	if status == "disabled" {
		if _, err := tx.Exec(ctx, `
			update iam.sessions set revoked_at = now(), revoke_reason = 'user_disabled'
			 where user_id = $1::uuid and revoked_at is null`, userID); err != nil {
			return u, err
		}
	}

	audit.Action = "user.update"
	audit.ResourceType = "user"
	audit.ResourceID = u.ID
	audit.Payload = mustJSON(map[string]any{"fields": []string{"status"}, "status": status})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return u, err
	}
	return u, tx.Commit(ctx)
}

type Group struct {
	ID         string
	Source     string
	ExternalID *string
	Name       string
	CreatedAt  time.Time
}

// ListGroups returns the newest 500 groups (§5.2 listGroups, PA — the route
// carries no cursor).
func (s *Store) ListGroups(ctx context.Context, limit int) ([]Group, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, source, external_id, name, created_at
		  from iam.groups
		 order by created_at desc, id desc
		 limit $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Source, &g.ExternalID, &g.Name, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// CreateGroup inserts a local group. The external_id mirrors the name — the
// §4.1 unique (source, external_id) then makes same-name creates a real
// constraint violation instead of a probe race. Write-audited.
func (s *Store) CreateGroup(ctx context.Context, name string, audit *AuditEntry) (Group, error) {
	var g Group
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return g, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		insert into iam.groups (id, source, external_id, name)
		values ($1::uuid, 'local', $2, $2)
		returning id::text, source, external_id, name, created_at`,
		UUIDv7(), name,
	).Scan(&g.ID, &g.Source, &g.ExternalID, &g.Name, &g.CreatedAt)
	if err != nil {
		return g, err
	}

	audit.Action = "group.create"
	audit.ResourceType = "group"
	audit.ResourceID = g.ID
	audit.Payload = mustJSON(map[string]any{"name": name})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return g, err
	}
	return g, tx.Commit(ctx)
}

// AddGroupMember links a user into a group (204-idempotent: an existing
// membership inserts nothing and writes no audit). Unknown group or user is
// ErrNotFound. Write-audited on the actual insert.
func (s *Store) AddGroupMember(ctx context.Context, groupID, userID string, audit *AuditEntry) error {
	var one int
	if err := s.Pool.QueryRow(ctx,
		`select 1 from iam.groups where id = $1::uuid`, groupID).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if err := s.Pool.QueryRow(ctx,
		`select 1 from iam.users where id = $1::uuid`, userID).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		insert into iam.group_members (group_id, user_id)
		values ($1::uuid, $2::uuid)
		on conflict do nothing`,
		groupID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}

	audit.ResourceType = "group"
	audit.ResourceID = groupID
	audit.Payload = mustJSON(map[string]any{"userId": userID})
	audit.Action = "group.member.add"
	if err := AppendTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RemoveGroupMember deletes the membership (§5.2: 204 either way — an
// absent member removes nothing and writes no audit). Write-audited on the
// actual delete. Returns whether a row was removed.
func (s *Store) RemoveGroupMember(ctx context.Context, groupID, userID string, audit *AuditEntry) (bool, error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		delete from iam.group_members
		 where group_id = $1::uuid and user_id = $2::uuid`,
		groupID, userID)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}

	audit.ResourceType = "group"
	audit.ResourceID = groupID
	audit.Payload = mustJSON(map[string]any{"userId": userID})
	audit.Action = "group.member.remove"
	if err := AppendTx(ctx, tx, audit); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

type ServiceAccount struct {
	ID          string
	WorkspaceID string
	Name        string
	Description *string
	Status      string
	LastUsedAt  *time.Time
	CreatedAt   time.Time
}

// CreateServiceAccount inserts the account (no default bindings — §5.2
// least privilege; admins bind explicitly). Write-audited.
func (s *Store) CreateServiceAccount(ctx context.Context, workspaceID, name string, description *string, createdBy string, audit *AuditEntry) (ServiceAccount, error) {
	var sa ServiceAccount
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return sa, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		insert into iam.service_accounts (id, workspace_id, name, description, created_by)
		values ($1::uuid, $2::uuid, $3, $4, $5::uuid)
		returning id::text, workspace_id::text, name, description, status, last_used_at, created_at`,
		UUIDv7(), workspaceID, name, description, createdBy,
	).Scan(&sa.ID, &sa.WorkspaceID, &sa.Name, &sa.Description, &sa.Status, &sa.LastUsedAt, &sa.CreatedAt)
	if err != nil {
		return sa, err
	}

	audit.WorkspaceID = sa.WorkspaceID
	audit.Action = "service_account.create"
	audit.ResourceType = "service_account"
	audit.ResourceID = sa.ID
	audit.Payload = mustJSON(map[string]any{"name": name})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return sa, err
	}
	return sa, tx.Commit(ctx)
}

// getServiceAccountRow is the shared render for the workspace-contained
// lookups; an SA outside the path workspace is ErrNotFound (no leak).
func (s *Store) getServiceAccountRow(ctx context.Context, workspaceID, saID string) (ServiceAccount, error) {
	var sa ServiceAccount
	err := s.Pool.QueryRow(ctx, `
		select id::text, workspace_id::text, name, description, status, last_used_at, created_at
		  from iam.service_accounts
		 where id = $1::uuid and workspace_id = $2::uuid`,
		saID, workspaceID,
	).Scan(&sa.ID, &sa.WorkspaceID, &sa.Name, &sa.Description, &sa.Status, &sa.LastUsedAt, &sa.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ServiceAccount{}, ErrNotFound
	}
	return sa, err
}

// GetServiceAccount resolves the workspace's service account by id.
func (s *Store) GetServiceAccount(ctx context.Context, workspaceID, saID string) (ServiceAccount, error) {
	return s.getServiceAccountRow(ctx, workspaceID, saID)
}

// ListServiceAccounts returns the workspace's accounts newest-first,
// bounded to the newest 500 (the §5.2 list carries no cursor).
func (s *Store) ListServiceAccounts(ctx context.Context, workspaceID string, limit int) ([]ServiceAccount, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, workspace_id::text, name, description, status, last_used_at, created_at
		  from iam.service_accounts
		 where workspace_id = $1::uuid
		 order by created_at desc, id desc
		 limit $2`, workspaceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServiceAccount{}
	for rows.Next() {
		var sa ServiceAccount
		if err := rows.Scan(&sa.ID, &sa.WorkspaceID, &sa.Name, &sa.Description, &sa.Status, &sa.LastUsedAt, &sa.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, sa)
	}
	return out, rows.Err()
}

// PatchServiceAccount updates description and/or status (§5.2
// ServiceAccountPatch). A disabled SA's tokens stop authenticating via the
// LookupAPIToken status join — no token revoke needed. Write-audited.
func (s *Store) PatchServiceAccount(ctx context.Context, workspaceID, saID string, description *string, status *string, audit *AuditEntry) (ServiceAccount, error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return ServiceAccount{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		update iam.service_accounts set
		  description = coalesce($3, description),
		  status = coalesce($4, status)
		 where id = $1::uuid and workspace_id = $2::uuid`,
		saID, workspaceID, description, status)
	if err != nil {
		return ServiceAccount{}, err
	}
	if tag.RowsAffected() == 0 {
		return ServiceAccount{}, ErrNotFound
	}
	// Re-read inside the tx: a pool read here would race the uncommitted
	// update and return the stale row.
	var sa ServiceAccount
	if err := tx.QueryRow(ctx, `
		select id::text, workspace_id::text, name, description, status, last_used_at, created_at
		  from iam.service_accounts
		 where id = $1::uuid and workspace_id = $2::uuid`,
		saID, workspaceID,
	).Scan(&sa.ID, &sa.WorkspaceID, &sa.Name, &sa.Description, &sa.Status, &sa.LastUsedAt, &sa.CreatedAt); err != nil {
		return ServiceAccount{}, err
	}

	audit.WorkspaceID = sa.WorkspaceID
	audit.Action = "service_account.update"
	audit.ResourceType = "service_account"
	audit.ResourceID = sa.ID
	audit.Payload = mustJSON(map[string]any{
		"fields": auditFields("description", description, "status", status),
	})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return sa, err
	}
	return sa, tx.Commit(ctx)
}

// DeleteServiceAccount removes the account and everything that hangs off
// it in one transaction: revoke then delete its tokens (the FK has no
// cascade), drop its bindings (subject_id has no FK — dangling rows would
// grant nothing but still render), and delete the row. Bumps the snapshot
// stamp (bindings changed). Write-audited.
func (s *Store) DeleteServiceAccount(ctx context.Context, workspaceID, saID string, audit *AuditEntry) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var name string
	err = tx.QueryRow(ctx, `
		select name from iam.service_accounts
		 where id = $1::uuid and workspace_id = $2::uuid`,
		saID, workspaceID).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		update iam.api_tokens set revoked_at = now()
		 where service_account_id = $1::uuid and revoked_at is null`, saID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`delete from iam.api_tokens where service_account_id = $1::uuid`, saID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		delete from iam.role_bindings
		 where subject_type = 'service_account' and subject_id = $1::uuid`, saID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`delete from iam.service_accounts where id = $1::uuid`, saID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// Lost the race with a concurrent delete: nothing changed, so the
		// write-ahead audit row must not commit (phantom-revoke class).
		return ErrNotFound
	}
	if err := BumpRBACVersionTx(ctx, tx); err != nil {
		return err
	}

	audit.WorkspaceID = workspaceID
	audit.Action = "service_account.delete"
	audit.ResourceType = "service_account"
	audit.ResourceID = saID
	audit.Payload = mustJSON(map[string]any{"name": name})
	if err := AppendTx(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SATokenRow is one listed api token (§5.2 ApiTokenList item): metadata
// only — the hash and the secret never render.
type SATokenRow struct {
	ID          string
	Name        string
	TokenPrefix string
	ExpiresAt   time.Time
	LastUsedAt  *time.Time
	CreatedAt   time.Time
}

// ListSATokens returns the account's live (unrevoked) tokens newest-first,
// bounded to the newest 500 (the §5.2 list carries no cursor).
func (s *Store) ListSATokens(ctx context.Context, saID string, limit int) ([]SATokenRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `
		select id::text, name, token_prefix, expires_at, last_used_at, created_at
		  from iam.api_tokens
		 where service_account_id = $1::uuid and revoked_at is null
		 order by created_at desc, id desc
		 limit $2`, saID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SATokenRow{}
	for rows.Next() {
		var t SATokenRow
		if err := rows.Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeServiceAccountToken revokes the account's token. A token that does
// not exist or belongs to another SA is ErrNotFound (no existence leak);
// an already-revoked own token is (false, nil) → 204. Write-audited on the
// actual revoke.
func (s *Store) RevokeServiceAccountToken(ctx context.Context, saID, tokenID string, audit *AuditEntry) (bool, error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var mine, live bool
	err = tx.QueryRow(ctx, `
		select service_account_id = $2::uuid, revoked_at is null
		  from iam.api_tokens where id = $1::uuid`,
		tokenID, saID).Scan(&mine, &live)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if !mine {
		return false, ErrNotFound
	}
	if !live {
		return false, nil
	}
	tag, err := tx.Exec(ctx, `
		update iam.api_tokens set revoked_at = now()
		 where id = $1::uuid and service_account_id = $2::uuid and revoked_at is null`,
		tokenID, saID)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		// Lost the race with a concurrent revoke: nothing changed, no audit.
		return false, nil
	}

	audit.ResourceType = "api_token"
	audit.ResourceID = tokenID
	audit.Payload = mustJSON(map[string]any{"serviceAccountId": saID})
	audit.Action = "token.revoke"
	if err := AppendTx(ctx, tx, audit); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}
