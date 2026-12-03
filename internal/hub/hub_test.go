package hub

// weftplane.core.v1 server tests over a real store (testcontainers PG)
// and the generated Connect wire: each case round-trips the generated
// client against the mounted handler, so the wire contract itself is
// under test. Skipped when docker is unavailable.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	hubv1 "github.com/weftplane/weftplane-core/internal/hub/hubv1"
	hubv1connect "github.com/weftplane/weftplane-core/internal/hub/hubv1/hubv1connect"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/store"
)

var hubState struct {
	sync.Mutex
	st       *store.Store
	startErr error
	fatalErr error
	done     bool
}

func hubStore(t *testing.T) *store.Store {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: skipped with -short")
	}
	hubState.Lock()
	defer hubState.Unlock()
	if !hubState.done {
		hubState.done = true
		hubState.st, hubState.startErr, hubState.fatalErr = startHubPG()
	}
	switch {
	case hubState.fatalErr != nil:
		t.Fatalf("hub postgres: %v", hubState.fatalErr)
	case hubState.startErr != nil:
		t.Skipf("postgres testcontainer unavailable: %v", hubState.startErr)
	}
	return hubState.st
}

func startHubPG() (st *store.Store, startErr, fatalErr error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pgc, err := postgres.Run(ctx, "postgres:17-alpine",
		postgres.WithDatabase("weftplane_hub_test"),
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
	st, err = store.New(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	if err := st.Migrate(ctx); err != nil {
		return nil, nil, fmt.Errorf("migrate: %w", err)
	}
	return st, nil, nil
}

// hubClient mounts the server on an httptest mux and returns a generated
// client over it — the exact wire path the gate exercises.
func hubClient(t *testing.T, s *Server) hubv1connect.InternalServiceClient {
	t.Helper()
	path, h := hubv1connect.NewInternalServiceHandler(s)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	return hubv1connect.NewInternalServiceClient(hs.Client(), hs.URL)
}

// fakeCounter is the ReleaseCounter fake: releases per namespace.
type fakeCounter struct {
	byNS map[string]int
}

func (f fakeCounter) ListReleases(_ context.Context, namespace string) ([]kube.AgentRelease, error) {
	return make([]kube.AgentRelease, f.byNS[namespace]), nil
}

// Seeding helpers: raw inserts (fixture data, not API behavior), each
// uniquified so the shared DB tolerates parallel test data.

func hubUser(t *testing.T, st *store.Store, status string) string {
	t.Helper()
	id := store.UUIDv7()
	if status == "" {
		status = "active"
	}
	_, err := st.Pool.Exec(context.Background(),
		`insert into iam.users (id, issuer, subject, status) values ($1::uuid, 'hub-test', $2, $3)`,
		id, "subject-"+id, status)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return id
}

func hubMapping(t *testing.T, st *store.Store, cluster, principal, userID string) {
	t.Helper()
	_, err := st.Pool.Exec(context.Background(),
		`insert into iam.k8s_identity_mappings (cluster_name, k8s_principal, principal_id, created_by)
		 values ($1, $2, nullif($3, '')::uuid, $4::uuid)`,
		cluster, principal, userID, store.UUIDv7())
	if err != nil {
		t.Fatalf("seed mapping: %v", err)
	}
}

func hubWorkspace(t *testing.T, st *store.Store, quota json.RawMessage) (id, name string) {
	t.Helper()
	id = store.UUIDv7()
	name = "hub-ws-" + store.UUIDv7()
	if quota == nil {
		quota = json.RawMessage(`{}`)
	}
	if _, err := st.Pool.Exec(context.Background(),
		`insert into iam.workspaces (id, name, display_name, quota) values ($1::uuid, $2, $3, $4)`,
		id, name, "Hub WS", []byte(quota)); err != nil {
		t.Fatalf("seed workspace: %v", err)
	}
	return id, name
}

func hubProject(t *testing.T, st *store.Store, wsID, namespace string) {
	t.Helper()
	_, err := st.Pool.Exec(context.Background(),
		`insert into iam.projects (id, workspace_id, name, namespace) values ($1::uuid, $2::uuid, $3, $4)`,
		store.UUIDv7(), wsID, "proj-"+namespace, namespace)
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}
}

func hubBinding(t *testing.T, st *store.Store, wsID, role, subjectID string) {
	t.Helper()
	_, err := st.Pool.Exec(context.Background(),
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid, $2::uuid, 'workspace', $3, 'user', $4::uuid, $4::uuid)`,
		store.UUIDv7(), wsID, role, subjectID)
	if err != nil {
		t.Fatalf("seed binding: %v", err)
	}
	if err := st.BumpRBACVersion(context.Background()); err != nil {
		t.Fatalf("bump rbac version: %v", err)
	}
}

func TestResolveIdentityHappy(t *testing.T) {
	st := hubStore(t)
	ctx := context.Background()
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, nil)
	hubBinding(t, st, wsID, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:ci-bot", userID)

	s := New(st, fakeCounter{})
	res, err := hubClient(t, s).ResolveIdentity(ctx, connect.NewRequest(&hubv1.ResolveIdentityRequest{
		Principal: "system:serviceaccount:acme:ci-bot",
	}))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	id := res.Msg.GetIdentity()
	if id.GetPrincipal() != userID {
		t.Errorf("principal = %q, want %q", id.GetPrincipal(), userID)
	}
	if id.GetWorkspace() != wsID {
		t.Errorf("workspace = %q, want %q", id.GetWorkspace(), wsID)
	}
	if id.GetEffectiveRole() != "deployer" {
		t.Errorf("effective_role = %q, want deployer", id.GetEffectiveRole())
	}
	if id.GetRequestedPrincipal() != "system:serviceaccount:acme:ci-bot" {
		t.Errorf("requested_principal echo = %q", id.GetRequestedPrincipal())
	}
}

func TestResolveIdentityUnmapped(t *testing.T) {
	st := hubStore(t)
	_, err := hubClient(t, New(st, nil)).ResolveIdentity(context.Background(),
		connect.NewRequest(&hubv1.ResolveIdentityRequest{Principal: "nobody"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound: %v", connect.CodeOf(err), err)
	}
}

func TestResolveIdentityExplicitDeny(t *testing.T) {
	st := hubStore(t)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:deny:me", "")
	_, err := hubClient(t, New(st, nil)).ResolveIdentity(context.Background(),
		connect.NewRequest(&hubv1.ResolveIdentityRequest{Principal: "system:serviceaccount:deny:me"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (explicit deny): %v", connect.CodeOf(err), err)
	}
}

func TestResolveIdentityInactiveUser(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "disabled")
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:gone", userID)
	_, err := hubClient(t, New(st, nil)).ResolveIdentity(context.Background(),
		connect.NewRequest(&hubv1.ResolveIdentityRequest{Principal: "system:serviceaccount:acme:gone"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (inactive user): %v", connect.CodeOf(err), err)
	}
}

func TestResolveIdentityAmbiguousMapping(t *testing.T) {
	st := hubStore(t)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:both", hubUser(t, st, ""))
	hubMapping(t, st, "cluster-b", "system:serviceaccount:acme:both", hubUser(t, st, ""))
	_, err := hubClient(t, New(st, nil)).ResolveIdentity(context.Background(),
		connect.NewRequest(&hubv1.ResolveIdentityRequest{Principal: "system:serviceaccount:acme:both"}))
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("code = %v, want Internal (conflicting mapping): %v", connect.CodeOf(err), err)
	}
}

func TestResolveIdentityMultiWorkspaceRefused(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	ws1, _ := hubWorkspace(t, st, nil)
	ws2, _ := hubWorkspace(t, st, nil)
	hubBinding(t, st, ws1, "deployer", userID)
	hubBinding(t, st, ws2, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:span", userID)

	_, err := hubClient(t, New(st, nil)).ResolveIdentity(context.Background(),
		connect.NewRequest(&hubv1.ResolveIdentityRequest{Principal: "system:serviceaccount:acme:span"}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied (ambiguous workspace): %v", connect.CodeOf(err), err)
	}
}

// A k8s service-account principal is capped like an SA: an admin
// binding on the mapped user still forwards viewer.
func TestResolveIdentityServiceAccountCap(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, nil)
	hubBinding(t, st, wsID, "admin", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:adminish", userID)

	res, err := hubClient(t, New(st, nil)).ResolveIdentity(context.Background(),
		connect.NewRequest(&hubv1.ResolveIdentityRequest{Principal: "system:serviceaccount:acme:adminish"}))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got := res.Msg.GetIdentity().GetEffectiveRole(); got != "viewer" {
		t.Errorf("effective_role = %q, want viewer (SA cap)", got)
	}
}

// A human principal keeps the mapped user's role.
func TestResolveIdentityHumanRole(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, nil)
	hubBinding(t, st, wsID, "admin", userID)
	hubMapping(t, st, "cluster-a", "alice", userID)

	res, err := hubClient(t, New(st, nil)).ResolveIdentity(context.Background(),
		connect.NewRequest(&hubv1.ResolveIdentityRequest{Principal: "alice"}))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got := res.Msg.GetIdentity().GetEffectiveRole(); got != "admin" {
		t.Errorf("effective_role = %q, want admin", got)
	}
}

func TestQuotaSnapshotReleases(t *testing.T) {
	st := hubStore(t)
	ctx := context.Background()
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, json.RawMessage(`{"max_releases": 10, "max_projects": 5}`))
	hubBinding(t, st, wsID, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:quotad", userID)
	hubProject(t, st, wsID, "quotad-ns-1")
	hubProject(t, st, wsID, "quotad-ns-2")
	hubProject(t, st, wsID, "quotad-ns-3")

	counter := fakeCounter{byNS: map[string]int{"quotad-ns-1": 3, "quotad-ns-2": 1}}
	res, err := hubClient(t, New(st, counter)).QuotaSnapshot(ctx,
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:quotad", Workspace: wsID, Kind: "releases"}))
	if err != nil {
		t.Fatalf("quota: %v", err)
	}
	q := res.Msg.GetQuota()
	if q.GetWorkspace() != wsID || q.GetKind() != "releases" {
		t.Errorf("echo = %q/%q, want %q/releases", q.GetWorkspace(), q.GetKind(), wsID)
	}
	if q.GetMax() != 10 || q.GetUsed() != 4 {
		t.Errorf("max/used = %d/%d, want 10/4", q.GetMax(), q.GetUsed())
	}
	if q.GetServedAt() == nil {
		t.Fatal("snapshot carried no served_at")
	}
	if age := time.Since(q.GetServedAt().AsTime()); age < -5*time.Second || age > time.Minute {
		t.Errorf("served_at not the assembly instant: %v", q.GetServedAt().AsTime())
	}
}

func TestQuotaSnapshotWorkspaceMismatchRefused(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, json.RawMessage(`{"max_releases": 10}`))
	other, _ := hubWorkspace(t, st, nil)
	hubBinding(t, st, wsID, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:mismatch", userID)

	_, err := hubClient(t, New(st, fakeCounter{})).QuotaSnapshot(context.Background(),
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:mismatch", Workspace: other, Kind: "releases"}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied (workspace mismatch): %v", connect.CodeOf(err), err)
	}
}

func TestQuotaSnapshotUnmapped(t *testing.T) {
	st := hubStore(t)
	_, err := hubClient(t, New(st, nil)).QuotaSnapshot(context.Background(),
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "nobody", Workspace: store.UUIDv7(), Kind: "releases"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (unmapped): %v", connect.CodeOf(err), err)
	}
}

func TestQuotaSnapshotUnknownKind(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, json.RawMessage(`{"max_releases": 10}`))
	hubBinding(t, st, wsID, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:kindish", userID)

	_, err := hubClient(t, New(st, nil)).QuotaSnapshot(context.Background(),
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:kindish", Workspace: wsID, Kind: "deployments"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (unknown kind): %v", connect.CodeOf(err), err)
	}
}

func TestQuotaSnapshotUnconfigured(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, nil) // quota {}
	hubBinding(t, st, wsID, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:unconf", userID)

	_, err := hubClient(t, New(st, fakeCounter{})).QuotaSnapshot(context.Background(),
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:unconf", Workspace: wsID, Kind: "releases"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (unconfigured): %v", connect.CodeOf(err), err)
	}
}

func TestQuotaSnapshotProjectsAndTokens(t *testing.T) {
	st := hubStore(t)
	ctx := context.Background()
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, json.RawMessage(`{"max_projects": 2, "max_api_tokens": 5}`))
	hubBinding(t, st, wsID, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:pt", userID)
	hubProject(t, st, wsID, "pt-ns-1")
	hubProject(t, st, wsID, "pt-ns-2")
	hubProject(t, st, wsID, "pt-ns-3")

	saID := store.UUIDv7()
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.service_accounts (id, workspace_id, name, created_by) values ($1::uuid, $2::uuid, $3, $4::uuid)`,
		saID, wsID, "sa-pt-"+store.UUIDv7(), store.UUIDv7()); err != nil {
		t.Fatalf("seed service account: %v", err)
	}
	seedToken := func(name string, revoked bool) {
		t.Helper()
		if _, err := st.Pool.Exec(ctx,
			`insert into iam.api_tokens (id, service_account_id, name, token_hash, token_prefix, expires_at, revoked_at)
			 values ($1::uuid, $2::uuid, $3, $4, $5, now() + interval '30 days', $6)`,
			store.UUIDv7(), saID, name, []byte("hash-"+name+store.UUIDv7()), "wp_"+name[:4],
			func() any {
				if revoked {
					return "now()"
				}
				return nil
			}()); err != nil {
			t.Fatalf("seed token: %v", err)
		}
	}
	seedToken("tok-live-1", false)
	seedToken("tok-live-2", false)
	seedToken("tok-revoked", true)

	cl := hubClient(t, New(st, fakeCounter{}))
	res, err := cl.QuotaSnapshot(ctx,
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:pt", Workspace: wsID, Kind: "projects"}))
	if err != nil {
		t.Fatalf("projects quota: %v", err)
	}
	if q := res.Msg.GetQuota(); q.GetMax() != 2 || q.GetUsed() != 3 {
		t.Errorf("projects max/used = %d/%d, want 2/3", q.GetMax(), q.GetUsed())
	}

	res, err = cl.QuotaSnapshot(ctx,
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:pt", Workspace: wsID, Kind: "tokens"}))
	if err != nil {
		t.Fatalf("tokens quota: %v", err)
	}
	if q := res.Msg.GetQuota(); q.GetMax() != 5 || q.GetUsed() != 2 {
		t.Errorf("tokens max/used = %d/%d, want 5/2 (revoked excluded)", q.GetMax(), q.GetUsed())
	}
}

// A nil counter (no cluster client) degrades the releases dimension to
// CodeUnavailable — fail-closed on the gate side, never an unbounded pass.
func TestQuotaSnapshotNoCounter(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	wsID, _ := hubWorkspace(t, st, json.RawMessage(`{"max_releases": 10}`))
	hubBinding(t, st, wsID, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:nocluster", userID)

	_, err := hubClient(t, New(st, nil)).QuotaSnapshot(context.Background(),
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:nocluster", Workspace: wsID, Kind: "releases"}))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable: %v", connect.CodeOf(err), err)
	}
}

// A principal bound to two workspaces cannot agree with any single
// requested workspace — even one it does hold a binding in.
func TestQuotaSnapshotAmbiguousWorkspaceRefused(t *testing.T) {
	st := hubStore(t)
	userID := hubUser(t, st, "")
	ws1, _ := hubWorkspace(t, st, json.RawMessage(`{"max_releases": 10}`))
	ws2, _ := hubWorkspace(t, st, json.RawMessage(`{"max_releases": 10}`))
	hubBinding(t, st, ws1, "deployer", userID)
	hubBinding(t, st, ws2, "deployer", userID)
	hubMapping(t, st, "cluster-a", "system:serviceaccount:acme:spanq", userID)

	_, err := hubClient(t, New(st, fakeCounter{})).QuotaSnapshot(context.Background(),
		connect.NewRequest(&hubv1.QuotaSnapshotRequest{Principal: "system:serviceaccount:acme:spanq", Workspace: ws1, Kind: "releases"}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied (ambiguous workspace): %v", connect.CodeOf(err), err)
	}
}
