package main

// §7.5 staging tests: mint-once idempotence across restarts, burn-safe
// env re-staging, the fresh-install gates, and the no-plaintext-in-logs
// invariant (§7.5.1). The fake cluster client exercises the Secret write;
// the store legs need the usual postgres testcontainer.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/core"
	"github.com/weftplane/weftplane-core/internal/store"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var (
	bootState struct {
		sync.Mutex
		once     sync.Once
		st       *store.Store
		startErr error
		fatalErr error
	}
	bootScheme = runtime.NewScheme()
	bootNS     = "test-ns"
)

func init() {
	_ = corev1.AddToScheme(bootScheme)
	// rbacv1 is for the envtest legs (bootstrap_envtest_test.go): the
	// least-privilege probe binds the chart's Role verbatim.
	_ = rbacv1.AddToScheme(bootScheme)
}

func bootStore(t *testing.T) *store.Store {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: skipped with -short")
	}
	t.Setenv(envBootstrapToken, "")   // tests below opt back in explicitly
	t.Setenv("POD_NAMESPACE", bootNS) // the mint path's namespace resolution
	bootState.Lock()
	defer bootState.Unlock()
	bootState.once.Do(func() {
		bootState.st, bootState.startErr, bootState.fatalErr = startBootPG()
	})
	switch {
	case bootState.fatalErr != nil:
		t.Fatalf("bootstrap postgres: %v", bootState.fatalErr)
	case bootState.startErr != nil:
		t.Skipf("postgres testcontainer unavailable: %v", bootState.startErr)
	}
	// Fresh-install state per test: §7.5.1 gates on empty iam.users and no
	// staged token, so both tables start bare.
	if _, err := bootState.st.Pool.Exec(context.Background(),
		`truncate iam.bootstrap_tokens, iam.users cascade`); err != nil {
		t.Fatal(err)
	}
	return bootState.st
}

func startBootPG() (st *store.Store, startErr, fatalErr error) {
	// Same local fallback as the store harness (internal/store/pg_test.go):
	// WEFTPLANE_TEST_PG_DSN replaces the testcontainer where its reaper
	// cannot start. Unset in CI.
	if dsn := os.Getenv("WEFTPLANE_TEST_PG_DSN"); dsn != "" {
		st, err := store.New(context.Background(), dsn)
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
	st, err = store.New(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	if err := st.Migrate(ctx); err != nil {
		return nil, nil, fmt.Errorf("migrate: %w", err)
	}
	return st, nil, nil
}

func fakeCluster() client.Client {
	return ctrlfake.NewClientBuilder().WithScheme(bootScheme).Build()
}

func bootLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func stagedTokenCount(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := st.Pool.QueryRow(context.Background(),
		`select count(*) from iam.bootstrap_tokens`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func stagedSecretToken(t *testing.T, cl client.Client) (string, bool) {
	t.Helper()
	s := &corev1.Secret{}
	err := cl.Get(context.Background(), types.NamespacedName{Name: bootstrapSecretName, Namespace: bootNS}, s)
	if apierrors.IsNotFound(err) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(s.Data[bootstrapTokenKey]), true
}

func TestBootstrapAutoMintOnce(t *testing.T) {
	st := bootStore(t)
	cl := fakeCluster()
	log, _ := bootLog()
	ctx := context.Background()

	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("first boot: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Fatalf("token rows after first boot = %d, want 1", got)
	}
	token, ok := stagedSecretToken(t, cl)
	if !ok {
		t.Fatal("no delivery secret after first boot")
	}
	if !strings.HasPrefix(token, core.BootstrapPrefix) {
		t.Errorf("minted token lacks the %s prefix", core.BootstrapPrefix)
	}

	// Restart with the token still active: no second row, no new plaintext.
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("second boot: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Errorf("token rows after restart = %d, want 1 (mint-once)", got)
	}
	again, _ := stagedSecretToken(t, cl)
	if again != token {
		t.Error("delivery secret changed on the second boot")
	}
}

func TestBootstrapRemintAfterExpiry(t *testing.T) {
	st := bootStore(t)
	cl := fakeCluster()
	log, _ := bootLog()
	ctx := context.Background()

	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatal(err)
	}
	expired, ok := stagedSecretToken(t, cl)
	if !ok {
		t.Fatal("no delivery secret after first boot")
	}
	if _, err := st.Pool.Exec(ctx, `update iam.bootstrap_tokens set expires_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatal(err)
	}
	if got := stagedTokenCount(t, st); got != 2 {
		t.Fatalf("token rows after expiry re-mint = %d, want 2", got)
	}
	fresh, _ := stagedSecretToken(t, cl)
	if fresh == expired {
		t.Error("re-mint delivered the expired plaintext")
	}
	var active int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from iam.bootstrap_tokens where used_at is null and expires_at > now()`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Errorf("active tokens after re-mint = %d, want 1", active)
	}
}

func TestBootstrapEnvToken(t *testing.T) {
	st := bootStore(t)
	cl := fakeCluster()
	log, buf := bootLog()
	ctx := context.Background()
	envToken := core.BootstrapPrefix + strings.Repeat("a", 43)
	t.Setenv(envBootstrapToken, envToken)

	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("env stage: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Fatalf("token rows = %d, want 1", got)
	}
	var hash []byte
	if err := st.Pool.QueryRow(ctx, `select token_hash from iam.bootstrap_tokens`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(auth.TokenHash(envToken), hash) {
		t.Error("staged hash is not the env token's")
	}
	if _, ok := stagedSecretToken(t, cl); ok {
		t.Error("env path must not write the delivery secret (the operator's Secret is the envelope)")
	}
	if !strings.Contains(buf.String(), "WEFT_BOOTSTRAP_TOKEN") || strings.Contains(buf.String(), envToken) {
		t.Errorf("log %q must name the path but never the plaintext", buf.String())
	}

	// Restart with the same secret: one row ever (token_hash UNIQUE).
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Errorf("token rows after restart = %d, want 1", got)
	}

	// Burn, then restart with the env still set: the row exists in a used
	// state — re-staging the same secret would re-arm a spent credential.
	if err := st.BurnBootstrapToken(ctx, auth.TokenHash(envToken)); err != nil {
		t.Fatal(err)
	}
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("post-burn restart: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Errorf("token rows after burn+restart = %d, want 1 (single-use holds)", got)
	}

	// Rotation: a new secret value stages normally.
	t.Setenv(envBootstrapToken, core.BootstrapPrefix+strings.Repeat("b", 43))
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 2 {
		t.Errorf("token rows after rotation = %d, want 2", got)
	}
}

// A staged secret routinely carries a trailing newline (echo adds one):
// the staged hash must be of the TRIMMED value, so the CLI's trimmed
// submission matches — hashing the raw value strands the admin
// unauthenticated with a silent mismatch (§7.5 hardening).
func TestBootstrapEnvTokenTrimsWhitespace(t *testing.T) {
	st := bootStore(t)
	cl := fakeCluster()
	log, _ := bootLog()
	ctx := context.Background()
	envToken := core.BootstrapPrefix + strings.Repeat("e", 43)
	t.Setenv(envBootstrapToken, envToken+"\n")

	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("env stage: %v", err)
	}
	var hash []byte
	if err := st.Pool.QueryRow(ctx, `select token_hash from iam.bootstrap_tokens`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(auth.TokenHash(envToken), hash) {
		t.Error("staged hash is not the trimmed token's")
	}
	if bytes.Equal(auth.TokenHash(envToken+"\n"), hash) {
		t.Error("staged hash is of the raw newline-carrying value")
	}
	// The trimmed submission (what the CLI sends) burns the row.
	if err := st.BurnBootstrapToken(ctx, auth.TokenHash(envToken)); err != nil {
		t.Errorf("trimmed submission must resolve the staged row: %v", err)
	}
}

func TestBootstrapInstalledSystemNeverMints(t *testing.T) {
	st := bootStore(t)
	ctx := context.Background()
	_, err := st.Pool.Exec(ctx, `
		insert into iam.users (id, issuer, subject) values (gen_random_uuid(), 'https://idp.example', 'someone')`)
	if err != nil {
		t.Fatal(err)
	}
	log, _ := bootLog()
	if err := stageBootstrap(ctx, st, fakeCluster(), true, log); err != nil {
		t.Fatal(err)
	}
	if got := stagedTokenCount(t, st); got != 0 {
		t.Errorf("token rows on an installed system = %d, want 0", got)
	}
}

func TestBootstrapNotInClusterSkips(t *testing.T) {
	st := bootStore(t)
	log, _ := bootLog()
	if err := stageBootstrap(context.Background(), st, nil, false, log); err != nil {
		t.Fatalf("laptop run must not fail: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 0 {
		t.Errorf("token rows = %d, want 0", got)
	}
}

func TestBootstrapInClusterRefusesWithoutClient(t *testing.T) {
	st := bootStore(t)
	log, _ := bootLog()
	err := stageBootstrap(context.Background(), st, nil, true, log)
	if err == nil {
		t.Fatal("fresh in-cluster install without a cluster client must refuse to boot")
	}
	if got := stagedTokenCount(t, st); got != 0 {
		t.Errorf("refused boot staged %d token rows, want 0", got)
	}
}

func TestBootstrapSecretWriteFailureRefuses(t *testing.T) {
	st := bootStore(t)
	log, _ := bootLog()
	cl := ctrlfake.NewClientBuilder().WithScheme(bootScheme).WithInterceptorFuncs(
		interceptor.Funcs{Create: func(_ context.Context, _ client.WithWatch, _ client.Object, _ ...client.CreateOption) error {
			return errors.New("rbac denied")
		}},
	).Build()
	err := stageBootstrap(context.Background(), st, cl, true, log)
	if err == nil || !strings.Contains(err.Error(), "refusing to boot") {
		t.Fatalf("err = %v, want the fail-closed refusal", err)
	}
	if got := stagedTokenCount(t, st); got != 0 {
		t.Errorf("token rows after failed delivery = %d, want 0 (no undeliverable stage)", got)
	}
}

func TestBootstrapSecretPatchPreservesOtherKeys(t *testing.T) {
	st := bootStore(t)
	cl := fakeCluster()
	log, _ := bootLog()
	ctx := context.Background()
	pre := &corev1.Secret{}
	pre.Name = bootstrapSecretName
	pre.Namespace = bootNS
	pre.Data = map[string][]byte{"unrelated": []byte("keep")}
	if err := cl.Create(ctx, pre); err != nil {
		t.Fatal(err)
	}

	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatal(err)
	}
	got := &corev1.Secret{}
	if err := cl.Get(ctx, types.NamespacedName{Name: bootstrapSecretName, Namespace: bootNS}, got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data["unrelated"]) != "keep" {
		t.Error("patch must preserve keys outside the token")
	}
	if _, ok := got.Data[bootstrapTokenKey]; !ok {
		t.Error("patch must set the token key")
	}
}

func TestBootstrapNoPlaintextInLogs(t *testing.T) {
	st := bootStore(t)
	ctx := context.Background()
	log, buf := bootLog()

	envToken := core.BootstrapPrefix + strings.Repeat("c", 43)
	t.Setenv(envBootstrapToken, envToken)
	if err := stageBootstrap(ctx, st, nil, false, log); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), envToken) {
		t.Errorf("env log carried the plaintext: %q", buf.String())
	}
	// Empty value = unset (os.Getenv cannot distinguish), so the mint leg
	// below exercises the auto-mint path with the same capture — after
	// clearing the env-staged row, which would otherwise suppress the mint.
	t.Setenv(envBootstrapToken, "")
	if _, err := st.Pool.Exec(ctx, `truncate iam.bootstrap_tokens`); err != nil {
		t.Fatal(err)
	}

	oldNS := podNamespace
	podNamespace = func() (string, error) { return bootNS, nil }
	defer func() { podNamespace = oldNS }()

	cl := fakeCluster()
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatal(err)
	}
	minted, _ := stagedSecretToken(t, cl)
	if minted == "" {
		t.Fatal("no secret to assert against")
	}
	if strings.Contains(buf.String(), minted) {
		t.Errorf("auto-mint log carried the plaintext: %q", buf.String())
	}
}

// A Create losing to a concurrent replica's create falls
// through to get+patch instead of failing the boot — the first Get is
// intercepted stale so the Create branch is taken, then the race is lost.
func TestBootstrapSecretCreateRacePatches(t *testing.T) {
	st := bootStore(t)
	ctx := context.Background()
	calls := 0
	cl := ctrlfake.NewClientBuilder().WithScheme(bootScheme).WithInterceptorFuncs(
		interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
				calls++
				if calls == 1 {
					return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
				}
				return c.Get(ctx, key, obj)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
				if calls == 0 { // seeding passthrough
					return c.Create(ctx, obj)
				}
				return apierrors.NewAlreadyExists(corev1.Resource("secrets"), obj.GetName())
			},
		},
	).Build()
	pre := &corev1.Secret{}
	pre.Name = bootstrapSecretName
	pre.Namespace = bootNS
	pre.Data = map[string][]byte{"unrelated": []byte("keep")}
	if err := cl.Create(ctx, pre); err != nil {
		t.Fatal(err)
	}

	log, _ := bootLog()
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("lost create race must patch through: %v", err)
	}
	got := &corev1.Secret{}
	if err := cl.Get(ctx, types.NamespacedName{Name: bootstrapSecretName, Namespace: bootNS}, got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data["unrelated"]) != "keep" {
		t.Error("race patch must preserve keys outside the token")
	}
	if _, ok := got.Data[bootstrapTokenKey]; !ok {
		t.Error("race patch must set the token key")
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Errorf("token rows = %d, want 1", got)
	}
}

// A patch losing a resourceVersion race retries once on a
// fresh read.
func TestBootstrapSecretUpdateConflictRetries(t *testing.T) {
	st := bootStore(t)
	ctx := context.Background()
	calls := 0
	cl := ctrlfake.NewClientBuilder().WithScheme(bootScheme).WithInterceptorFuncs(
		interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, obj client.Object, _ ...client.UpdateOption) error {
			calls++
			if calls == 1 {
				return apierrors.NewConflict(corev1.Resource("secrets"), obj.GetName(), errors.New("resourceVersion changed"))
			}
			return c.Update(ctx, obj)
		}},
	).Build()
	pre := &corev1.Secret{}
	pre.Name = bootstrapSecretName
	pre.Namespace = bootNS
	if err := cl.Create(ctx, pre); err != nil { // patch, not create, is under test
		t.Fatal(err)
	}

	log, _ := bootLog()
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("conflicted patch must retry: %v", err)
	}
	if calls != 2 {
		t.Fatalf("update calls = %d, want 2 (one retry)", calls)
	}
	if _, ok := stagedSecretToken(t, cl); !ok {
		t.Error("no token delivered after the retry")
	}
}

// A staged-but-expired-never-used env token is a dead
// credential — the boot must not fail, must not mint a replacement, and
// must warn loudly with the rotation instruction (never the plaintext).
func TestBootstrapEnvTokenExpiredUnusedWarns(t *testing.T) {
	st := bootStore(t)
	cl := fakeCluster()
	log, buf := bootLog()
	ctx := context.Background()
	envToken := core.BootstrapPrefix + strings.Repeat("d", 43)
	t.Setenv(envBootstrapToken, envToken)
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `update iam.bootstrap_tokens set expires_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("expired-unused restart must not fail boot: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Errorf("token rows after expired restart = %d, want 1 (same hash, UNIQUE)", got)
	}
	if _, ok := stagedSecretToken(t, cl); ok {
		t.Error("an expired env restart must not mint a delivery secret")
	}
	s := buf.String()
	if !strings.Contains(s, "EXPIRED UNUSED") || !strings.Contains(s, "rotate") {
		t.Errorf("log missing the loud rotation instruction: %q", s)
	}
	if !strings.Contains(s, "expires_at") {
		t.Errorf("log missing the reported expiry: %q", s)
	}
	if strings.Contains(s, envToken) {
		t.Errorf("log carried the plaintext: %q", s)
	}
}
