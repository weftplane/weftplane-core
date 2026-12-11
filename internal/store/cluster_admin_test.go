package store

// §6.6 cluster lifecycle + identity mappings: detail read, retire
// (revoke unused tokens), token rotation, and the PA mapping surface.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestPGClusterDetailAndRevoke(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	name := uniqueName("detail")
	hash := tokenHash("wfpag_" + UUIDv7())
	createAudit := &AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}
	c, err := st.RegisterClusterWithBootstrapToken(ctx, name, json.RawMessage(`{"env":"prod"}`), hash, "wfpag_x", UUIDv7(), time.Hour, createAudit)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if createAudit.ID == "" || createAudit.Action != "cluster.create" || createAudit.ResourceID != c.ID {
		t.Errorf("cluster.create audit not appended: %+v", createAudit)
	}

	d, err := st.GetClusterDetailByName(ctx, name)
	if err != nil {
		t.Fatalf("detail: %v", err)
	}
	if d.ID != c.ID || d.Status != "registered" || d.LastSeenAt != nil || d.RevokedAt != nil {
		t.Errorf("detail = %+v", d)
	}
	if string(d.Labels) != `{"env": "prod"}` && string(d.Labels) != `{"env":"prod"}` {
		t.Errorf("labels = %s", d.Labels)
	}
	if _, err := st.GetClusterDetailByName(ctx, uniqueName("absent")); !errors.Is(err, ErrNotFound) {
		t.Errorf("absent detail = %v, want ErrNotFound", err)
	}

	audit := &AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}
	id, already, err := st.RevokeClusterByName(ctx, name, audit)
	if err != nil || already {
		t.Fatalf("revoke = %q already=%v err=%v", id, already, err)
	}
	if id != c.ID {
		t.Errorf("revoke id = %q, want %q", id, c.ID)
	}
	if audit.ID == "" {
		t.Errorf("revoke audit row was not appended")
	}

	d, err = st.GetClusterDetailByName(ctx, name)
	if err != nil || d.Status != "retired" || d.RevokedAt == nil {
		t.Errorf("retired detail = %+v, %v", d, err)
	}
	// The unused token is dead.
	if _, err := st.BurnAgentBootstrapToken(ctx, hash); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("token after revoke = %v, want ErrUnknownToken", err)
	}

	// Idempotent: already retired is (already=true), no second audit row.
	audit2 := &AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}
	_, already, err = st.RevokeClusterByName(ctx, name, audit2)
	if err != nil || !already {
		t.Errorf("second revoke = already=%v err=%v, want already=true", already, err)
	}
	if audit2.ID != "" {
		t.Errorf("second revoke appended an audit row")
	}

	if _, _, err := st.RevokeClusterByName(ctx, uniqueName("absent"), &AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("absent revoke = %v, want ErrNotFound", err)
	}
}

func TestPGRotateClusterBootstrapToken(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	name := uniqueName("rotate")
	oldHash := tokenHash("wfpag_" + UUIDv7())
	c, err := st.RegisterClusterWithBootstrapToken(ctx, name, nil, oldHash, "wfpag_old", UUIDv7(), time.Hour, &AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	newHash := tokenHash("wfpag_" + UUIDv7())
	audit := &AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}
	id, expiresAt, err := st.RotateClusterBootstrapToken(ctx, name, newHash, "wfpag_new", UUIDv7(), 30*24*time.Hour, audit)
	if err != nil || id != c.ID {
		t.Fatalf("rotate = %q %v, want %q", id, err, c.ID)
	}
	if audit.ID == "" {
		t.Errorf("rotate audit row was not appended")
	}
	if until := time.Until(expiresAt); until < 29*24*time.Hour || until > 31*24*time.Hour {
		t.Errorf("expiresAt = %v (in %v), want ~30d", expiresAt, until)
	}

	// Old credential dies exactly when the new one lands.
	if _, err := st.BurnAgentBootstrapToken(ctx, oldHash); !errors.Is(err, ErrUnknownToken) {
		t.Errorf("old token = %v, want ErrUnknownToken", err)
	}
	if got, err := st.BurnAgentBootstrapToken(ctx, newHash); err != nil || got != c.ID {
		t.Errorf("new token burn = %q %v, want %q", got, err, c.ID)
	}

	// Missing and retired clusters have no token to rotate.
	if _, _, err := st.RotateClusterBootstrapToken(ctx, uniqueName("absent"), tokenHash("x-"+UUIDv7()), "wfpag_x", UUIDv7(), time.Hour, &AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("absent rotate = %v, want ErrNotFound", err)
	}
	if _, _, err := st.RevokeClusterByName(ctx, name, &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, _, err := st.RotateClusterBootstrapToken(ctx, name, tokenHash("y-"+UUIDv7()), "wfpag_y", UUIDv7(), time.Hour, &AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("retired rotate = %v, want ErrNotFound", err)
	}
}

func TestPGIdentityMappings(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	cluster := uniqueName("idmap")
	if _, err := st.RegisterCluster(ctx, cluster, nil); err != nil {
		t.Fatalf("register: %v", err)
	}
	cluster2 := uniqueName("idmap2")
	if _, err := st.RegisterCluster(ctx, cluster2, nil); err != nil {
		t.Fatalf("register cluster2: %v", err)
	}
	alice, err := st.UpsertUser(ctx, "https://idmap.example", "alice-"+UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("user alice: %v", err)
	}
	bob, err := st.UpsertUser(ctx, "https://idmap.example", "bob-"+UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("user bob: %v", err)
	}

	// Mappings are global by principal, so each test needs its own principal
	// string (a shared one would collide with other tests' rows).
	principal := "system:serviceaccount:default:demo-" + UUIDv7()
	audit := &AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}
	m, err := st.UpsertIdentityMapping(ctx, cluster, principal, alice.ID, UUIDv7(), audit)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if m.K8sPrincipal != principal || m.PrincipalID == nil || *m.PrincipalID != alice.ID {
		t.Errorf("mapping = %+v", m)
	}
	if audit.ID == "" {
		t.Errorf("upsert audit row was not appended")
	}

	// Same user on another cluster is idempotent: the Gate lookup ignores
	// cluster_name, so one principal may be recorded per cluster for one user.
	m, err = st.UpsertIdentityMapping(ctx, cluster2, principal, alice.ID, UUIDv7(), &AuditEntry{ActorType: "user", ActorID: UUIDv7()})
	if err != nil || m.PrincipalID == nil || *m.PrincipalID != alice.ID {
		t.Errorf("cross-cluster same user = %+v %v, want success", m, err)
	}

	// A different user is a global conflict, on the same cluster or another.
	if _, err := st.UpsertIdentityMapping(ctx, cluster, principal, bob.ID, UUIDv7(), &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); !errors.Is(err, ErrIdentityMappingConflict) {
		t.Errorf("same-cluster different user = %v, want ErrIdentityMappingConflict", err)
	}
	if _, err := st.UpsertIdentityMapping(ctx, cluster2, principal, bob.ID, UUIDv7(), &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); !errors.Is(err, ErrIdentityMappingConflict) {
		t.Errorf("cross-cluster different user = %v, want ErrIdentityMappingConflict", err)
	}

	rows, err := st.ListIdentityMappings(ctx, cluster)
	if err != nil || len(rows) != 1 || rows[0].K8sPrincipal != principal {
		t.Errorf("list = %+v %v", rows, err)
	}

	// Only an active iam.users row is mappable.
	if _, err := st.UpsertIdentityMapping(ctx, cluster, "nobody-"+UUIDv7(), UUIDv7(), UUIDv7(), &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); !errors.Is(err, ErrInvalidPrincipal) {
		t.Errorf("unknown principal = %v, want ErrInvalidPrincipal", err)
	}
	if _, err := st.SetUserStatus(ctx, bob.ID, "disabled", &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); err != nil {
		t.Fatalf("disable bob: %v", err)
	}
	if _, err := st.UpsertIdentityMapping(ctx, cluster, principal, bob.ID, UUIDv7(), &AuditEntry{ActorType: "user", ActorID: UUIDv7()}); !errors.Is(err, ErrInvalidPrincipal) {
		t.Errorf("disabled principal = %v, want ErrInvalidPrincipal", err)
	}

	// Global delete removes every cluster's row for the principal and audits
	// the removed clusters and user id.
	delAudit := &AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}
	deleted, err := st.DeleteIdentityMapping(ctx, cluster, principal, delAudit)
	if err != nil || !deleted {
		t.Fatalf("delete = %v %v, want true", deleted, err)
	}
	if delAudit.ID == "" {
		t.Errorf("delete audit row was not appended")
	}
	if !bytes.Contains(delAudit.Payload, []byte(alice.ID)) {
		t.Errorf("delete payload %s must carry the removed user id %s", delAudit.Payload, alice.ID)
	}
	if !bytes.Contains(delAudit.Payload, []byte(cluster)) || !bytes.Contains(delAudit.Payload, []byte(cluster2)) {
		t.Errorf("delete payload %s must name both clusters", delAudit.Payload)
	}
	if rows, err := st.ListIdentityMappings(ctx, cluster); err != nil || len(rows) != 0 {
		t.Errorf("list after delete = %+v %v", rows, err)
	}
	if rows, err := st.ListIdentityMappings(ctx, cluster2); err != nil || len(rows) != 0 {
		t.Errorf("cluster2 list after delete = %+v %v", rows, err)
	}
	if deleted, err := st.DeleteIdentityMapping(ctx, cluster, principal, &AuditEntry{}); err != nil || deleted {
		t.Errorf("second delete = %v %v, want false", deleted, err)
	}
}

// TestPGIdentityMappingDenyRowConflict proves a pre-existing explicit deny
// row (NULL principal_id) for the principal on another cluster blocks an
// allow upsert: Gate resolves the principal globally, so an allow row
// beside a deny row is ambiguous. The deny row must be deleted first.
func TestPGIdentityMappingDenyRowConflict(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	cluster := uniqueName("denymap")
	if _, err := st.RegisterCluster(ctx, cluster, nil); err != nil {
		t.Fatalf("register: %v", err)
	}
	cluster2 := uniqueName("denymap2")
	if _, err := st.RegisterCluster(ctx, cluster2, nil); err != nil {
		t.Fatalf("register cluster2: %v", err)
	}
	alice, err := st.UpsertUser(ctx, "https://denymap.example", "alice-"+UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("user: %v", err)
	}
	principal := "system:serviceaccount:default:deny-" + UUIDv7()

	// Seed an explicit deny row on the *other* cluster.
	if _, err := st.Pool.Exec(ctx, `
		insert into iam.k8s_identity_mappings (cluster_name, k8s_principal, principal_id, created_by)
		values ($1, $2, null, $3::uuid)`, cluster2, principal, alice.ID); err != nil {
		t.Fatalf("seed deny row: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from iam.k8s_identity_mappings where k8s_principal = $1`, principal)
	})

	if _, err := st.UpsertIdentityMapping(ctx, cluster, principal, alice.ID, alice.ID,
		&AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}); !errors.Is(err, ErrIdentityMappingConflict) {
		t.Errorf("upsert over deny row = %v, want ErrIdentityMappingConflict", err)
	}
}

// TestPGIdentityMappingLockSerialization is a concurrency smoke test for the
// delete advisory lock: a delete blocks while another connection holds the
// principal's pg_advisory_xact_lock, then completes once released — deletes
// and upserts serialize on the same lock.
func TestPGIdentityMappingLockSerialization(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	cluster := uniqueName("lockmap")
	if _, err := st.RegisterCluster(ctx, cluster, nil); err != nil {
		t.Fatalf("register: %v", err)
	}
	alice, err := st.UpsertUser(ctx, "https://lockmap.example", "alice-"+UUIDv7(), nil, nil)
	if err != nil {
		t.Fatalf("user: %v", err)
	}
	principal := "system:serviceaccount:default:lock-" + UUIDv7()
	if _, err := st.UpsertIdentityMapping(ctx, cluster, principal, alice.ID, alice.ID,
		&AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()}); err != nil {
		t.Fatalf("seed mapping: %v", err)
	}

	// Hold the principal's advisory lock on a second pooled connection.
	conn, err := st.Pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		conn.Release()
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, principal); err != nil {
		_ = tx.Rollback(ctx)
		conn.Release()
		t.Fatalf("hold lock: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := st.DeleteIdentityMapping(context.Background(), cluster, principal,
			&AuditEntry{ActorType: "user", ActorID: UUIDv7(), RequestID: "req-" + UUIDv7()})
		done <- err
	}()
	select {
	case err := <-done:
		_ = tx.Rollback(ctx)
		conn.Release()
		t.Fatalf("delete did not block on the advisory lock: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		conn.Release()
		t.Fatalf("release lock: %v", err)
	}
	conn.Release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("delete after release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("delete still blocked after the lock was released")
	}
	if rows, err := st.ListIdentityMappings(ctx, cluster); err != nil || len(rows) != 0 {
		t.Errorf("rows after serialized delete = %+v %v, want none", rows, err)
	}
}
