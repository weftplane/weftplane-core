package store

// DB-backed integration tests (design-core.md §880: real SQL, real
// constraints). One postgres testcontainer per package run; individual
// tests must use unique names/ids so they stay independent of order.
// Skipped (not failed) when no docker daemon is reachable, so the unit
// suite still runs anywhere; migrations failing on a started container is
// a hard error.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// tokenHash mirrors the caller-side §7.1 hashing (auth.TokenHash): the
// store only ever sees digests.
func tokenHash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

var pgState struct {
	sync.Mutex
	st       *Store
	startErr error // docker/container unavailable → skip
	fatalErr error // container up but migrate failed → fail
	failed   bool
}

// testStore returns the shared store, starting the container on first use.
func testStore(t *testing.T) *Store {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: skipped with -short")
	}
	pgState.Lock()
	defer pgState.Unlock()
	if !pgState.failed {
		pgState.failed = true
		pgState.st, pgState.startErr, pgState.fatalErr = startPG()
	}
	switch {
	case pgState.fatalErr != nil:
		t.Fatalf("postgres integration: %v", pgState.fatalErr)
	case pgState.startErr != nil:
		t.Skipf("postgres testcontainer unavailable: %v", pgState.startErr)
	}
	return pgState.st
}

func startPG() (st *Store, startErr, fatalErr error) {
	// Local fallback when the testcontainers reaper cannot start (Docker
	// Desktop Mac): point WEFTPLANE_TEST_PG_DSN at a plain docker postgres
	// and the harness connects + migrates it directly. Unset in CI.
	if dsn := os.Getenv("WEFTPLANE_TEST_PG_DSN"); dsn != "" {
		st, err := New(context.Background(), dsn)
		if err != nil {
			return nil, fmt.Errorf("external dsn connect: %w", err), nil
		}
		if err := st.Migrate(context.Background()); err != nil {
			return nil, nil, fmt.Errorf("external dsn migrate: %w", err)
		}
		return st, nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pgc, err := postgres.Run(ctx, "postgres:17-alpine",
		postgres.WithDatabase("weftplane_test"),
		postgres.WithUsername("weft"),
		postgres.WithPassword("weft"),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		return nil, fmt.Errorf("container start: %w", err), nil
	}
	dsn, err := pgc.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return nil, nil, fmt.Errorf("container dsn: %w", err)
	}
	st, err = New(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	if err := st.Migrate(ctx); err != nil {
		return nil, nil, fmt.Errorf("migrate: %w", err)
	}
	return st, nil, nil
}

func uniqueName(prefix string) string {
	return prefix + "-" + strings.ReplaceAll(UUIDv7(), "-", "")[:20]
}

func TestPGAuditWriteAheadAndChain(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	var audit AuditEntry
	audit.ActorType = "user"
	wsName := uniqueName("audit-ws")
	ws, err := st.CreateWorkspace(ctx, wsName, "Audit WS", "user", "", "req_pg1", nil, nil, &audit)
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	// §6.8: the pending decision record committed with the mutation.
	var outcome string
	if err := st.Pool.QueryRow(ctx,
		`select outcome from events.audit_log where id = $1::uuid`, audit.ID).Scan(&outcome); err != nil {
		t.Fatalf("pending audit row missing: %v", err)
	}
	if outcome != "pending" {
		t.Errorf("outcome = %q, want pending", outcome)
	}

	if err := st.Complete(ctx, audit.ID, "success", []byte(`{}`)); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if err := st.Complete(ctx, audit.ID, "failure", []byte(`{}`)); !errors.Is(err, ErrAlreadyCompleted) {
		t.Errorf("second complete = %v, want ErrAlreadyCompleted", err)
	}

	res, err := st.Verify(ctx)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.Valid || res.VerifiedRows == 0 {
		t.Errorf("verify: %+v", res)
	}

	// Failed mutations leave no decision record: the pending entry rolls
	// back with the tx it guarded (§6.8 atomicity).
	a2 := &AuditEntry{ActorType: "user"}
	if _, err := st.CreateWorkspace(ctx, ws.Name, "dup", "user", "", "req_pg2", nil, nil, a2); err != nil {
		// unique violation expected; the audit row must not exist (the
		// entry is staged only after the insert succeeds — and would roll
		// back with the tx regardless, §6.8 atomicity).
		if a2.ID != "" {
			var n int
			if err := st.Pool.QueryRow(ctx,
				`select count(*) from events.audit_log where id = $1::uuid`, a2.ID).Scan(&n); err != nil || n != 0 {
				t.Errorf("failed mutation left %d audit rows (err %v)", n, err)
			}
		}
	} else {
		t.Fatal("duplicate workspace creation succeeded")
	}
}

func TestPGRotateRefreshGraceAndTheft(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	u, err := st.UpsertUser(ctx, "https://test.example", "rot-"+UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	const ttl = 30 * 24 * time.Hour
	h1, h2, h3 := tokenHash("t1"), tokenHash("t2"), tokenHash("t3")
	sess, err := st.CreateSession(ctx, u.ID, "cli", nil, nil, h1, ttl)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Normal rotation.
	if _, err := st.RotateRefresh(ctx, h1, h2, ttl); err != nil {
		t.Fatalf("rotate 1: %v", err)
	}
	// Superseded token inside the grace window: one-time re-rotation.
	g, err := st.RotateRefresh(ctx, h1, h3, ttl)
	if err != nil {
		t.Fatalf("grace re-rotation: %v", err)
	}
	if !g.Grace {
		t.Error("grace flag not set")
	}
	// Grace spent: replaying the superseded token is theft — family killed.
	if _, err := st.RotateRefresh(ctx, h1, tokenHash("t4"), ttl); !errors.Is(err, ErrReuseDetected) {
		t.Fatalf("replay after grace = %v, want ErrReuseDetected", err)
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.sessions where token_family_id = $1::uuid and revoked_at is not null`,
		sess.FamilyID).Scan(&n); err != nil || n == 0 {
		t.Errorf("family not revoked after theft (n=%d, err=%v)", n, err)
	}

	// Window closed without grace: replay of the aged-out prior token is
	// also theft.
	u2, _ := st.UpsertUser(ctx, "https://test.example", "rot2-"+UUIDv7(), nil, nil)
	sess2, err := st.CreateSession(ctx, u2.ID, "cli", nil, nil, h1, ttl)
	if err != nil {
		t.Fatalf("create session 2: %v", err)
	}
	if _, err := st.RotateRefresh(ctx, h1, h2, ttl); err != nil {
		t.Fatalf("rotate 2: %v", err)
	}
	if _, err := st.Pool.Exec(ctx,
		`update iam.sessions set last_refreshed_at = now() - interval '31 seconds' where id = $1::uuid`,
		sess2.ID); err != nil {
		t.Fatalf("age out: %v", err)
	}
	if _, err := st.RotateRefresh(ctx, h1, h3, ttl); !errors.Is(err, ErrReuseDetected) {
		t.Fatalf("aged-out replay = %v, want ErrReuseDetected", err)
	}

	// A hash matching nothing at all is uniform unknown.
	if _, err := st.RotateRefresh(ctx, tokenHash("nope"), h2, ttl); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("unknown token = %v, want ErrUnknownToken", err)
	}
}

func TestPGBootstrapSession(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	var before int
	if err := st.Pool.QueryRow(ctx, `select version from iam.rbac_version`).Scan(&before); err != nil && !errors.Is(err, ErrUnknownToken) {
		t.Logf("rbac_version read: %v", err)
	}

	hash := tokenHash("boot-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, hash, time.Hour); err != nil {
		t.Fatalf("create token: %v", err)
	}
	u, _, _, err := st.BootstrapSession(ctx, hash, "cli", nil, tokenHash("brt"), time.Hour, "")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if u.Issuer != "https://bootstrap.weftplane.internal" || u.Subject != "bootstrap-admin" {
		t.Errorf("bootstrap user = %s/%s", u.Issuer, u.Subject)
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.role_bindings where scope = 'platform' and role_name = 'admin' and subject_type = 'user' and subject_id = $1::uuid`,
		u.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("platform-admin binding count = %d (err %v)", n, err)
	}
	var after int
	if err := st.Pool.QueryRow(ctx, `select version from iam.rbac_version`).Scan(&after); err == nil && before != 0 && after <= before {
		t.Errorf("rbac_version not bumped: %d -> %d", before, after)
	}

	// Single-use: the burned token is refused and grants nothing further.
	if _, _, _, err := st.BootstrapSession(ctx, hash, "cli", nil, tokenHash("brt2"), time.Hour, ""); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("reused bootstrap token = %v, want ErrUnknownToken", err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.role_bindings where subject_id = $1::uuid and role_name = 'admin'`,
		u.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("binding count after reuse = %d (err %v)", n, err)
	}

	// An expired token burns nothing (guard ordering — the burn never lands).
	expired := tokenHash("boot-expired-" + UUIDv7())
	if _, _, err := st.CreateBootstrapToken(ctx, expired, -time.Minute); err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	if _, _, _, err := st.BootstrapSession(ctx, expired, "cli", nil, tokenHash("brt3"), time.Hour, ""); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("expired bootstrap = %v, want ErrUnknownToken", err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.bootstrap_tokens where token_hash = $1 and used_at is not null`,
		expired).Scan(&n); err != nil || n != 0 {
		t.Errorf("expired token was burned (n=%d, err=%v)", n, err)
	}
}

func TestPGSyncGroupsReplacesSet(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	u, err := st.UpsertUser(ctx, "https://test.example", "grp-"+UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	if _, err := st.SyncGroups(ctx, u.ID, nil); err != nil {
		t.Fatalf("empty sync: %v", err)
	}

	ids, err := st.SyncGroups(ctx, u.ID, []string{"team-a", "team-b"})
	if err != nil || len(ids) != 2 {
		t.Fatalf("sync 1: ids=%v err=%v", ids, err)
	}
	ids2, err := st.SyncGroups(ctx, u.ID, []string{"team-b", "team-c"})
	if err != nil || len(ids2) != 2 {
		t.Fatalf("sync 2: ids=%v err=%v", ids2, err)
	}

	rows, err := st.Pool.Query(ctx, `
		select g.external_id from iam.group_members m
		  join iam.groups g on g.id = m.group_id
		 where m.user_id = $1::uuid and g.source = 'oidc'`, u.ID)
	if err != nil {
		t.Fatalf("membership query: %v", err)
	}
	defer rows.Close()
	got := map[string]bool{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got[s] = true
	}
	if len(got) != 2 || !got["team-b"] || !got["team-c"] {
		t.Errorf("memberships after replacement = %v, want {team-b, team-c}", got)
	}

	// The returned ids feed the §6.1 session snapshot.
	sess, err := st.CreateSession(ctx, u.ID, "cli", nil, ids2, tokenHash("grp-sess"), time.Hour)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	groups, err := st.SessionGroups(ctx, sess.ID)
	if err != nil || fmt.Sprint(groups) != fmt.Sprint(ids2) {
		t.Errorf("session groups = %v want %v (err %v)", groups, ids2, err)
	}
}

func TestPGLookupAPIToken(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	audit := &AuditEntry{ActorType: "user"}
	ws, err := st.CreateWorkspace(ctx, uniqueName("sa-ws"), "SA WS", "user", "", "req_sa", nil, nil, audit)
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	st.Complete(ctx, audit.ID, "success", []byte(`{}`))

	saID := UUIDv7()
	if _, err := st.Pool.Exec(ctx, `
		insert into iam.service_accounts (id, workspace_id, name, created_by, status)
		values ($1::uuid, $2::uuid, $3, $4::uuid, 'active')`,
		saID, ws.ID, "sa-"+UUIDv7(), UUIDv7()); err != nil {
		t.Fatalf("insert sa: %v", err)
	}
	hash := tokenHash("wfp_" + UUIDv7())
	tokID, err := st.CreateAPIToken(ctx, saID, "ci", hash, "wfp_abcd", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	got, err := st.LookupAPIToken(ctx, hash)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if got.TokenID != tokID || got.ServiceAccountID != saID || got.WorkspaceID != ws.ID {
		t.Errorf("lookup = %+v", got)
	}
	var used *time.Time
	if err := st.Pool.QueryRow(ctx, `select last_used_at from iam.api_tokens where id = $1::uuid`, tokID).Scan(&used); err != nil || used == nil {
		t.Errorf("last_used_at not touched (err %v)", err)
	}

	// Disabled SA: the CTE joins status='active' — uniform unknown.
	if _, err := st.Pool.Exec(ctx, `update iam.service_accounts set status = 'disabled' where id = $1::uuid`, saID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LookupAPIToken(ctx, hash); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("disabled-sa lookup = %v, want ErrUnknownToken", err)
	}
	// Revoked token likewise.
	if ok, err := st.RevokeAPIToken(ctx, tokID); err != nil || !ok {
		t.Fatalf("revoke: ok=%v err=%v", ok, err)
	}
	if _, err := st.LookupAPIToken(ctx, hash); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("revoked lookup = %v, want ErrUnknownToken", err)
	}
}

func TestPGClaimIdempotent(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	key := []byte("idem-" + UUIDv7())
	req1, req2 := []byte(`{"a":1}`), []byte(`{"a":2}`)

	r, err := st.ClaimIdempotent(ctx, key, req1)
	if err != nil || r != nil {
		t.Fatalf("first claim = %v, %v; want nil,nil", r, err)
	}
	if _, err := st.ClaimIdempotent(ctx, key, req1); !errors.Is(err, ErrInFlight) {
		t.Fatalf("in-flight claim = %v, want ErrInFlight", err)
	}
	// §5.1: same key, different body — refuse before the request runs.
	if _, err := st.ClaimIdempotent(ctx, key, req2); !errors.Is(err, ErrKeyReuse) {
		t.Fatalf("reused key = %v, want ErrKeyReuse", err)
	}

	if err := st.CompleteIdempotent(ctx, key, 201, []byte(`{"id":"x"}`), "application/json"); err != nil {
		t.Fatalf("complete: %v", err)
	}
	r, err = st.ClaimIdempotent(ctx, key, req1)
	if err != nil || r == nil || r.Status != 201 {
		t.Fatalf("replay = %+v, %v", r, err)
	}
	var body map[string]any
	if err := json.Unmarshal(r.Body, &body); err != nil || body["id"] != "x" {
		t.Errorf("replay body = %s (%v)", r.Body, err)
	}

	// Expired claims are reclaimable (the upsert's expires_at guard).
	if _, err := st.Pool.Exec(ctx,
		`update iam.idempotency_keys set expires_at = now() - interval '1 s' where key_hash = $1`, key); err != nil {
		t.Fatal(err)
	}
	r, err = st.ClaimIdempotent(ctx, key, req2)
	if err != nil || r != nil {
		t.Fatalf("reclaim = %+v, %v; want nil,nil", r, err)
	}
}
