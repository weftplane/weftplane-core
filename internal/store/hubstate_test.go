package store

// Hub-state integration tests (design-core.md §4.3, design-fleet.md §5):
// monotonic desired-state appends, one-time token burn semantics,
// revocation atomicity, ack watermark rules.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPGClusterRegisterAndGet(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("cluster"), json.RawMessage(`{"env":"test"}`))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if c.Status != "registered" || c.LastAckedRevision != 0 {
		t.Errorf("fresh cluster = %+v", c)
	}
	byID, err := st.GetClusterByID(ctx, c.ID)
	if err != nil || byID.Name != c.Name {
		t.Errorf("by id = %+v, %v", byID, err)
	}
	byName, err := st.GetClusterByName(ctx, c.Name)
	if err != nil || byID.ID != byName.ID {
		t.Errorf("by name = %+v, %v", byName, err)
	}
	if _, err := st.GetClusterByName(ctx, uniqueName("absent")); !errors.Is(err, ErrNotFound) {
		t.Errorf("absent cluster = %v, want ErrNotFound", err)
	}
}

func TestPGAgentBootstrapTokenBurn(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("burn"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	hash := tokenHash("wfpag_" + UUIDv7())
	if _, err := st.MintAgentBootstrapToken(ctx, c.ID, hash, "wfpag_abcd", c.ID, 30*24*time.Hour); err != nil {
		t.Fatalf("mint: %v", err)
	}

	// First burn wins and resolves the cluster; the loser is uniform unknown.
	id, err := st.BurnAgentBootstrapToken(ctx, hash)
	if err != nil || id != c.ID {
		t.Fatalf("burn = %q, %v; want %q", id, err, c.ID)
	}
	if _, err := st.BurnAgentBootstrapToken(ctx, hash); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("re-burn = %v, want ErrUnknownToken", err)
	}

	// Expired tokens burn nothing.
	h2 := tokenHash("wfpag_" + UUIDv7())
	if _, err := st.MintAgentBootstrapToken(ctx, c.ID, h2, "wfpag_exp", c.ID, -time.Minute); err != nil {
		t.Fatalf("mint expired: %v", err)
	}
	if _, err := st.BurnAgentBootstrapToken(ctx, h2); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("expired burn = %v, want ErrUnknownToken", err)
	}

	// A token of a revoked cluster is refused.
	c2, err := st.RegisterCluster(ctx, uniqueName("revoked"), nil)
	if err != nil {
		t.Fatalf("register 2: %v", err)
	}
	h3 := tokenHash("wfpag_" + UUIDv7())
	if _, err := st.MintAgentBootstrapToken(ctx, c2.ID, h3, "wfpag_rev", c2.ID, time.Hour); err != nil {
		t.Fatalf("mint 3: %v", err)
	}
	if err := st.RevokeClusterAtomically(ctx, c2.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := st.BurnAgentBootstrapToken(ctx, h3); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("revoked-cluster burn = %v, want ErrUnknownToken", err)
	}
	got, err := st.GetClusterByID(ctx, c2.ID)
	if err != nil || got.RevokedAt == nil || got.Status != "retired" {
		t.Errorf("revoked cluster = %+v, %v", got, err)
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.agent_bootstrap_tokens where cluster_id = $1::uuid and revoked_at is not null`,
		c2.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("revoked tokens = %d (err %v)", n, err)
	}
}

func TestPGDesiredStateMonotonicAndReplay(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("ds"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	manifest := json.RawMessage(`{"crs":[]}`)

	// Revision 0 is never valid; 1 is; 2 is; a duplicate or lower is not.
	if err := st.AppendDesiredState(ctx, c.ID, 0, manifest); !errors.Is(err, ErrRevisionNotMonotonic) {
		t.Errorf("revision 0 = %v, want ErrRevisionNotMonotonic", err)
	}
	for _, rev := range []int64{1, 2, 3} {
		if err := st.AppendDesiredState(ctx, c.ID, rev, manifest); err != nil {
			t.Fatalf("append %d: %v", rev, err)
		}
	}
	if err := st.AppendDesiredState(ctx, c.ID, 2, manifest); !errors.Is(err, ErrRevisionNotMonotonic) {
		t.Errorf("duplicate = %v, want ErrRevisionNotMonotonic", err)
	}
	if err := st.AppendDesiredState(ctx, c.ID, 1, manifest); !errors.Is(err, ErrRevisionNotMonotonic) {
		t.Errorf("stale = %v, want ErrRevisionNotMonotonic", err)
	}

	if hi, err := st.HighestDesiredRevision(ctx, c.ID); err != nil || hi != 3 {
		t.Errorf("watermark = %d, %v; want 3", hi, err)
	}

	// Mark 1 dispatched, ack 1 applied, 2 rejected — the rejected revision
	// stays redeliverable, and last_acked_revision
	// advances for "applied" only (§5.5).
	if err := st.MarkDispatched(ctx, c.ID, 1); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 1, "applied"); err != nil {
		t.Fatalf("ack 1: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 2, "rejected:schema"); err != nil {
		t.Fatalf("ack 2: %v", err)
	}

	rows, err := st.UnackedDesiredState(ctx, c.ID)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(rows) != 2 || rows[0].Revision != 2 || rows[1].Revision != 3 || rows[0].DispatchedAt != nil {
		t.Fatalf("replay rows = %+v, want rejected 2 + undispached 3", rows)
	}

	got, err := st.GetClusterByID(ctx, c.ID)
	if err != nil || got.LastAckedRevision != 1 {
		t.Errorf("last_acked_revision = %+v, %v; want 1", got, err)
	}

	// A rejected outcome never advances the watermark, even for a higher rev.
	if err := st.AppendDesiredState(ctx, c.ID, 4, manifest); err != nil {
		t.Fatalf("append 4: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 4, "rejected:signature"); err != nil {
		t.Fatalf("ack 4: %v", err)
	}
	if got, err := st.GetClusterByID(ctx, c.ID); err != nil || got.LastAckedRevision != 1 {
		t.Errorf("watermark advanced on reject = %+v, %v", got, err)
	}

	// GC drops only acked rows past the window (§5.6 rule 6).
	if n, err := st.GCAckedDesiredState(ctx, 7*24*time.Hour); err != nil || n != 0 {
		t.Fatalf("gc fresh = %d, %v; want 0", n, err)
	}
	if _, err := st.Pool.Exec(ctx,
		`update events.agent_desired_state set acked_at = now() - interval '8 days' where cluster_id = $1::uuid and revision = 1`,
		c.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := st.GCAckedDesiredState(ctx, 7*24*time.Hour); err != nil || n != 1 {
		t.Errorf("gc = %d, %v; want 1", n, err)
	}
}

// The replay pages strictly past the cursor, capped at the limit —
// the hub fetches windows instead of re-SELECTing the whole backlog.
func TestPGUnackedDesiredStateAfterPages(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("ds-page"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	manifest := json.RawMessage(`{"crs":[]}`)
	for rev := int64(1); rev <= 5; rev++ {
		if err := st.AppendDesiredState(ctx, c.ID, rev, manifest); err != nil {
			t.Fatalf("append %d: %v", rev, err)
		}
	}

	page, err := st.UnackedDesiredStateAfter(ctx, c.ID, 0, 2)
	if err != nil || len(page) != 2 || page[0].Revision != 1 || page[1].Revision != 2 {
		t.Fatalf("page 1 = %+v, %v; want [1 2]", page, err)
	}
	page, err = st.UnackedDesiredStateAfter(ctx, c.ID, 2, 2)
	if err != nil || len(page) != 2 || page[0].Revision != 3 || page[1].Revision != 4 {
		t.Fatalf("page 2 = %+v, %v; want [3 4]", page, err)
	}
	page, err = st.UnackedDesiredStateAfter(ctx, c.ID, 4, 2)
	if err != nil || len(page) != 1 || page[0].Revision != 5 {
		t.Fatalf("page 3 = %+v, %v; want [5]", page, err)
	}
	if page, err = st.UnackedDesiredStateAfter(ctx, c.ID, 5, 2); err != nil || len(page) != 0 {
		t.Fatalf("past watermark = %+v, %v; want empty", page, err)
	}

	// Acked rows are excluded from every page.
	if err := st.AckDesiredState(ctx, c.ID, 1, "applied"); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if page, err = st.UnackedDesiredStateAfter(ctx, c.ID, 0, 1); err != nil || len(page) != 1 || page[0].Revision != 2 {
		t.Fatalf("page past ack = %+v, %v; want [2]", page, err)
	}
}

// Lapsed leases are prunable; live leases survive the pass.
func TestPGReplicaLeaseRefreshAndPrune(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	live := uniqueName("lease-live")
	if err := st.RefreshLease(ctx, live, time.Minute); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	stale := uniqueName("lease-stale")
	if err := st.RefreshLease(ctx, stale, -time.Minute); err != nil {
		t.Fatalf("refresh stale: %v", err)
	}
	if _, err := st.PruneExpiredLeases(ctx); err != nil {
		t.Fatalf("prune: %v", err)
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from events.replica_leases where replica_id = $1`, stale).Scan(&n); err != nil || n != 0 {
		t.Errorf("stale lease survived prune (n=%d, err=%v)", n, err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from events.replica_leases where replica_id = $1 and expires_at > now()`, live).Scan(&n); err != nil || n != 1 {
		t.Errorf("live lease lost (n=%d, err=%v)", n, err)
	}
}

func TestPGClusterConnectionStates(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("conn"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := st.ClusterConnected(ctx, c.ID, "agent-0.1.0", "sha256:fp", 1, []string{"log-proxy"}); err != nil {
		t.Fatalf("connected: %v", err)
	}
	got, _ := st.GetClusterByID(ctx, c.ID)
	if got.Wefteventversion != 1 || len(got.Capabilities) != 1 || got.Capabilities[0] != "log-proxy" {
		t.Errorf("stream attributes = %+v", got)
	}
	if got.Status != "connected" || got.AgentVersion == nil || *got.AgentVersion != "agent-0.1.0" || got.ActiveCertFingerprint == nil {
		t.Errorf("after connect = %+v", got)
	}
	if err := st.ClusterHeartbeat(ctx, c.ID); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if err := st.ClusterUnreachable(ctx, c.ID); err != nil {
		t.Fatalf("unreachable: %v", err)
	}
	got, _ = st.GetClusterByID(ctx, c.ID)
	if got.Status != "unreachable" {
		t.Errorf("after unreachable = %s", got.Status)
	}
	// Heartbeat recovers an unreachable cluster; last_seen_at never moves
	// on the unreachable transition (§5.6 rule 1).
	if err := st.ClusterHeartbeat(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetClusterByID(ctx, c.ID)
	if got.Status != "connected" {
		t.Errorf("after recovery = %s", got.Status)
	}
	if err := st.RefreshLease(ctx, "replica-"+UUIDv7(), 15*time.Second); err != nil {
		t.Fatalf("lease: %v", err)
	}
}

func TestPGFleetDesiredStateAppendAndDecode(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("fleetds"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	// The §5.6 rule 1 quota is on the wire-size set, not the stored
	// envelope: a set just under the cap appends fine.
	manifestSet := bytes.Repeat([]byte{0x1f, 0x8b, 0x00}, 300000) // 900 KiB, non-UTF8
	if err := st.AppendFleetDesiredState(ctx, c.ID, 1, manifestSet, "sha256:abc", "kms://d"); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.AppendFleetDesiredState(ctx, c.ID, 1, manifestSet, "sha256:abc", "kms://d"); !errors.Is(err, ErrRevisionNotMonotonic) {
		t.Errorf("duplicate = %v, want ErrRevisionNotMonotonic", err)
	}
	oversize := make([]byte, MaxDesiredStateBytes+1)
	if err := st.AppendFleetDesiredState(ctx, c.ID, 2, oversize, "", ""); !errors.Is(err, ErrDesiredStateTooLarge) {
		t.Errorf("oversize = %v, want ErrDesiredStateTooLarge", err)
	}
	// The envelope's side fields are bounded too — the quota is not
	// bypassable through digestSet/signatureRef.
	if err := st.AppendFleetDesiredState(ctx, c.ID, 2, []byte("m"), strings.Repeat("d", MaxDigestSetBytes+1), ""); !errors.Is(err, ErrFleetEnvelopeTooLarge) {
		t.Errorf("oversize digest = %v, want ErrFleetEnvelopeTooLarge", err)
	}
	if err := st.AppendFleetDesiredState(ctx, c.ID, 2, []byte("m"), "", strings.Repeat("s", MaxSignatureRefBytes+1)); !errors.Is(err, ErrFleetEnvelopeTooLarge) {
		t.Errorf("oversize signature = %v, want ErrFleetEnvelopeTooLarge", err)
	}
	if hi, err := st.HighestDesiredRevision(ctx, c.ID); err != nil || hi != 1 {
		t.Fatalf("watermark = %d, %v; want 1 (oversize and duplicate must not land)", hi, err)
	}

	rows, err := st.UnackedDesiredState(ctx, c.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d, %v; want 1", len(rows), err)
	}
	got, digest, sigRef, ok := DecodeFleetManifest(rows[0].Manifest)
	if !ok {
		t.Fatal("fleet row did not decode as the $fleet envelope")
	}
	if !bytes.Equal(got, manifestSet) || digest != "sha256:abc" || sigRef != "kms://d" {
		t.Fatalf("round-trip mismatch: %d bytes, digest %q, sig %q", len(got), digest, sigRef)
	}

	// Rows from other producers are not wrapped: verbatim delivery.
	if err := st.AppendDesiredState(ctx, c.ID, 2, json.RawMessage(`{"crs":[]}`)); err != nil {
		t.Fatalf("append plain: %v", err)
	}
	rows, err = st.UnackedDesiredState(ctx, c.ID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows = %d, %v; want 2", len(rows), err)
	}
	if _, _, _, ok := DecodeFleetManifest(rows[1].Manifest); ok {
		t.Error("plain manifest decoded as a $fleet envelope")
	}
}

func TestDecodeFleetManifestShape(t *testing.T) {
	if _, _, _, ok := DecodeFleetManifest(json.RawMessage(`not json`)); ok {
		t.Error("non-JSON decoded")
	}
	if _, _, _, ok := DecodeFleetManifest(json.RawMessage(`[]`)); ok {
		t.Error("non-object decoded")
	}
	if _, _, _, ok := DecodeFleetManifest(json.RawMessage(`{"$fleet": "not-an-object"}`)); ok {
		t.Error("malformed envelope decoded")
	}
	got, digest, sigRef, ok := DecodeFleetManifest(json.RawMessage(`{"$fleet":{"manifestSet":"AQQ=","digestSet":"d1","signatureRef":"s1"}}`))
	if !ok || !bytes.Equal(got, []byte{0x01, 0x04}) || digest != "d1" || sigRef != "s1" {
		t.Fatalf("decode = %v/%v/%q/%q", got, ok, digest, sigRef)
	}
}

func TestPGDesiredStateRejectedAckRedelivers(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("redeliv"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	manifest := json.RawMessage(`{"crs":["rd"]}`)
	for rev := int64(1); rev <= 2; rev++ {
		if err := st.AppendDesiredState(ctx, c.ID, rev, manifest); err != nil {
			t.Fatalf("append %d: %v", rev, err)
		}
	}

	// Agent applies 1, rejects 2: the rejection must not strand 2.
	if err := st.AckDesiredState(ctx, c.ID, 1, "applied"); err != nil {
		t.Fatalf("ack 1: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 2, "rejected:schema"); err != nil {
		t.Fatalf("ack 2: %v", err)
	}
	pool, err := st.UnackedDesiredState(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 1 || pool[0].Revision != 2 {
		t.Fatalf("pool after reject = %d rows (want [2])", len(pool))
	}
	paged, err := st.UnackedDesiredStateAfter(ctx, c.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(paged) != 1 || paged[0].Revision != 2 {
		t.Fatalf("paged after reject = %d rows (want [2])", len(paged))
	}

	// Retry succeeds: applied re-ack clears the pool.
	if err := st.AckDesiredState(ctx, c.ID, 2, "applied"); err != nil {
		t.Fatalf("re-ack 2: %v", err)
	}
	pool, err = st.UnackedDesiredState(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 0 {
		t.Fatalf("pool after applied = %d rows, want 0", len(pool))
	}
}

// A bogus applied ack for a revision that matches no row must not raise
// the redelivery cutoff: last_acked_revision is load-bearing for the
// replay pool, so a speculative advance would strand later failed
// revisions below it (fork MED-1).
func TestPGDesiredStateBogusAppliedAckDoesNotAdvance(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("bogusack"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	manifest := json.RawMessage(`{"crs":["rd"]}`)
	if err := st.AckDesiredState(ctx, c.ID, 999999, "applied"); err != nil {
		t.Fatalf("bogus ack: %v", err)
	}
	if err := st.AckThrough(ctx, c.ID, 999999); err != nil {
		t.Fatalf("bogus ack-through: %v", err)
	}
	if err := st.AppendDesiredState(ctx, c.ID, 1, manifest); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 1, "rejected:schema"); err != nil {
		t.Fatalf("reject: %v", err)
	}
	pool, err := st.UnackedDesiredState(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 1 || pool[0].Revision != 1 {
		t.Fatalf("pool = %d rows, want the rejected 1 still redeliverable", len(pool))
	}
	var wm int64
	if err := st.Pool.QueryRow(ctx,
		`select last_acked_revision from iam.clusters where id = $1::uuid`, c.ID).Scan(&wm); err != nil {
		t.Fatal(err)
	}
	if wm != 0 {
		t.Fatalf("last_acked_revision = %d after bogus acks, want 0", wm)
	}

	// A speculative AckThrough above real history advances only to the
	// highest existing revision — a later failed revision stays
	// redeliverable instead of stranding below the claim.
	if err := st.AppendDesiredState(ctx, c.ID, 2, manifest); err != nil {
		t.Fatalf("append 2: %v", err)
	}
	if err := st.AckThrough(ctx, c.ID, 999999); err != nil {
		t.Fatalf("speculative ack-through: %v", err)
	}
	if err := st.AppendDesiredState(ctx, c.ID, 3, manifest); err != nil {
		t.Fatalf("append 3: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 3, "rejected:schema"); err != nil {
		t.Fatalf("reject 3: %v", err)
	}
	if err := st.Pool.QueryRow(ctx,
		`select last_acked_revision from iam.clusters where id = $1::uuid`, c.ID).Scan(&wm); err != nil {
		t.Fatal(err)
	}
	if wm != 2 {
		t.Fatalf("last_acked_revision = %d after AckThrough 999999, want 2 (highest real revision)", wm)
	}
	pool, err = st.UnackedDesiredState(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 1 || pool[0].Revision != 3 {
		t.Fatalf("pool = %d rows, want the rejected 3 still redeliverable", len(pool))
	}
}

// The charset strip must not MINT the literal "applied" from garbled
// input: a collapsed "applied " would advance the watermark and kill
// redeliverability for a revision that never cleanly applied. Refused
// outcomes sanitize to "" — acked, but still redeliverable.
func TestSanitizeAckOutcome(t *testing.T) {
	cases := []struct{ in, want string }{
		{"applied", "applied"},
		{"applied ", ""},  // mint refused
		{"applied\n", ""}, // mint refused
		{"applied!", ""},  // mint refused
		{"rejected:schema", "rejected:schema"},
		{"rejected:schema ", "rejected:schema"},          // plain strip, non-applied
		{"rejected:future-rule", "rejected:future-rule"}, // novel outcomes survive (no hard enum)
		{"rejected:" + strings.Repeat("x", 100), "rejected:" + strings.Repeat("x", 55)},
		{"rejected:Ünicode", "rejected:nicode"},
		{"", ""},
	}
	for _, c := range cases {
		if got := sanitizeAckOutcome(c.in); got != c.want {
			t.Errorf("sanitizeAckOutcome(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := sanitizeAckOutcome("rejected:" + strings.Repeat("x", 100)); len(got) > maxAckOutcomeBytes {
		t.Errorf("cap exceeded: %d bytes", len(got))
	}
}

// A post-GC AckThrough must not move the watermark backward: with the
// applied rows above the remaining ones deleted, least() alone clamps to
// the remaining max and re-opens the pool (fork INFO).
func TestPGDesiredStateAckThroughNeverBackward(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("nobackward"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	manifest := json.RawMessage(`{"crs":["nb"]}`)
	for rev := int64(1); rev <= 5; rev++ {
		if err := st.AppendDesiredState(ctx, c.ID, rev, manifest); err != nil {
			t.Fatalf("append %d: %v", rev, err)
		}
	}
	if err := st.AckThrough(ctx, c.ID, 5); err != nil {
		t.Fatalf("ack through 5: %v", err)
	}
	if _, err := st.Pool.Exec(ctx,
		`delete from events.agent_desired_state where cluster_id = $1::uuid and revision > 2`, c.ID); err != nil {
		t.Fatalf("gc-style delete: %v", err)
	}
	if err := st.AckThrough(ctx, c.ID, 6); err != nil {
		t.Fatalf("ack through 6: %v", err)
	}
	var wm int64
	if err := st.Pool.QueryRow(ctx,
		`select last_acked_revision from iam.clusters where id = $1::uuid`, c.ID).Scan(&wm); err != nil {
		t.Fatal(err)
	}
	if wm != 5 {
		t.Fatalf("last_acked_revision = %d after post-GC AckThrough(6), want 5 (never backward)", wm)
	}
}

func TestPGDesiredStateSupersededRejectNotRedelivered(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("supersede"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	manifest := json.RawMessage(`{"crs":["sp"]}`)
	for rev := int64(1); rev <= 2; rev++ {
		if err := st.AppendDesiredState(ctx, c.ID, rev, manifest); err != nil {
			t.Fatalf("append %d: %v", rev, err)
		}
	}
	// Reject 1, then apply 2: the watermark supersedes the stale reject —
	// redelivering it would only earn rejected:stale_revision churn.
	if err := st.AckDesiredState(ctx, c.ID, 1, "rejected:schema"); err != nil {
		t.Fatalf("ack 1: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 2, "applied"); err != nil {
		t.Fatalf("ack 2: %v", err)
	}
	pool, err := st.UnackedDesiredState(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 0 {
		t.Fatalf("pool with stale reject = %d rows, want 0", len(pool))
	}
}

func TestPGDesiredStateAckThroughStillSettles(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	c, err := st.RegisterCluster(ctx, uniqueName("ackthr"), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	manifest := json.RawMessage(`{"crs":["at"]}`)
	if err := st.AppendDesiredState(ctx, c.ID, 1, manifest); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := st.AckDesiredState(ctx, c.ID, 1, "rejected:schema"); err != nil {
		t.Fatalf("ack: %v", err)
	}
	// The connect-frame/status watermark path settles everything through N
	// regardless of stored outcomes.
	if err := st.AckThrough(ctx, c.ID, 1); err != nil {
		t.Fatalf("ack through: %v", err)
	}
	pool, err := st.UnackedDesiredState(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 0 {
		t.Fatalf("pool after ack-through = %d rows, want 0", len(pool))
	}
}
