//go:build envtest

package main

// Real-apiserver legs for the §7.5 bootstrap delivery (the mint had
// ctrlfake coverage only): the auto-mint write path, the
// exact conflict shapes writeBootstrapSecret's fall-through branches
// on, and the chart's -bootstrap Role proven sufficient end to end by
// running stageBootstrap under an impersonated service account bound to
// exactly those rules. The store legs are the usual postgres fixture;
// skipped when KUBEBUILDER_ASSETS is unset (run `make test-envtest`).

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/weftplane/weftplane-core/internal/core"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

var envCoreState struct {
	sync.Mutex
	started  bool
	startErr error
	cfg      *rest.Config
	env      *envtest.Environment
}

func TestMain(m *testing.M) {
	code := m.Run()
	if envCoreState.env != nil {
		_ = envCoreState.env.Stop()
	}
	os.Exit(code)
}

// ensureEnvtestCore boots a plain apiserver once per test binary — the
// §7.5 leg needs no CRDs — and returns its admin config.
func ensureEnvtestCore(t *testing.T) *rest.Config {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("envtest: KUBEBUILDER_ASSETS unset; run make test-envtest")
	}
	envCoreState.Lock()
	defer envCoreState.Unlock()
	if !envCoreState.started {
		envCoreState.started = true
		// Plain apiserver: the §7.5 leg needs no CRDs. RBAC authorization is
		// the envtest default in controller-runtime 0.25 (controlplane
		// apiserver defaults), which the least-privilege probes rely on;
		// the envtest admin client cert is system:masters, so admin legs
		// keep full access while the impersonated SA hits the chart's Role.
		env := &envtest.Environment{}
		cfg, err := env.Start()
		envCoreState.startErr = err
		if err == nil {
			envCoreState.env, envCoreState.cfg = env, cfg
		}
	}
	if envCoreState.startErr != nil {
		t.Fatalf("envtest boot: %v", envCoreState.startErr)
	}
	return envCoreState.cfg
}

func envtestClient(t *testing.T, cfg *rest.Config) client.Client {
	t.Helper()
	cl, err := client.New(cfg, client.Options{Scheme: bootScheme})
	if err != nil {
		t.Fatalf("envtest client: %v", err)
	}
	return cl
}

func ensureTestNamespace(t *testing.T, cl client.Client) {
	t.Helper()
	err := cl.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: bootNS}})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace: %v", err)
	}
}

// dropBootstrapSecret makes a test independent of its predecessors in the
// shared per-binary apiserver.
func dropBootstrapSecret(t *testing.T, cl client.Client) {
	t.Helper()
	_ = cl.Delete(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: bootstrapSecretName, Namespace: bootNS},
	})
}

// TestEnvtestBootstrapAutoMint runs the auto-mint against the real
// apiserver: the Secret is written with real validation semantics, the
// row is staged, logs stay plaintext-free, and a restart is idempotent.
func TestEnvtestBootstrapAutoMint(t *testing.T) {
	cfg := ensureEnvtestCore(t)
	st := bootStore(t)
	cl := envtestClient(t, cfg)
	ensureTestNamespace(t, cl)
	dropBootstrapSecret(t, cl)
	oldNS := podNamespace
	podNamespace = func() (string, error) { return bootNS, nil }
	defer func() { podNamespace = oldNS }()
	log, buf := bootLog()
	ctx := context.Background()

	if err := stageBootstrap(ctx, st, cl, true, log); err != nil {
		t.Fatalf("first boot: %v", err)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Fatalf("token rows after first boot = %d, want 1", got)
	}
	token, ok := stagedSecretToken(t, cl)
	if !ok {
		t.Fatal("no delivery secret on the real apiserver after first boot")
	}
	if !strings.HasPrefix(token, core.BootstrapPrefix) {
		t.Errorf("minted token lacks the %s prefix", core.BootstrapPrefix)
	}
	if strings.Contains(buf.String(), token) {
		t.Errorf("log carried the plaintext: %q", buf.String())
	}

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

// TestEnvtestBootstrapConflictShapes pins the real-apiserver error shapes
// writeBootstrapSecret branches test against: Create on an
// existing object reports IsAlreadyExists and a stale-resourceVersion
// Update reports IsConflict. The interceptor-based tests synthesize these
// shapes; this proves the real server matches.
func TestEnvtestBootstrapConflictShapes(t *testing.T) {
	cfg := ensureEnvtestCore(t)
	cl := envtestClient(t, cfg)
	ensureTestNamespace(t, cl)
	ctx := context.Background()
	key := types.NamespacedName{Name: "shape-probe", Namespace: bootNS}

	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: bootNS}}
	if err := cl.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	staleRV := s.ResourceVersion
	if staleRV == "" {
		t.Fatal("create returned no resourceVersion")
	}

	err := cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: bootNS}})
	if !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create-on-existing err = %v, want IsAlreadyExists", err)
	}

	// Bump the RV so staleRV is genuinely stale, then update carrying it.
	cur := &corev1.Secret{}
	if err := cl.Get(ctx, key, cur); err != nil {
		t.Fatal(err)
	}
	cur.Labels = map[string]string{"probe": "bump"}
	if err := cl.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	stale := &corev1.Secret{}
	if err := cl.Get(ctx, key, stale); err != nil {
		t.Fatal(err)
	}
	if stale.ResourceVersion == staleRV {
		t.Fatal("RV did not advance past the create RV; stale premise broken")
	}
	stale.ResourceVersion = staleRV
	err = cl.Update(ctx, stale)
	if !apierrors.IsConflict(err) {
		t.Fatalf("stale-RV update err = %v, want IsConflict", err)
	}
}

// ensureProbeRBAC idempotently installs the SA, Role, and RoleBinding
// mirroring the chart's -bootstrap rules (chart/templates/rbac.yaml), so
// either RBAC test can run standalone. Returns the SA name.
func ensureProbeRBAC(t *testing.T, admin client.Client) string {
	t.Helper()
	ctx := context.Background()
	const saName = "core-rbac-probe"
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: saName, Namespace: bootNS}}
	if err := admin.Create(ctx, sa); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	role := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: saName + "-bootstrap", Namespace: bootNS},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"},
				ResourceNames: []string{bootstrapSecretName}, Verbs: []string{"get", "update", "patch"}},
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create"}},
		},
	}
	if err := admin.Create(ctx, role); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	binding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: saName + "-bootstrap", Namespace: bootNS},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: saName + "-bootstrap"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: saName, Namespace: bootNS}},
	}
	if err := admin.Create(ctx, binding); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	return saName
}

// TestEnvtestBootstrapRBACLeastPrivilege binds a service account to the
// chart's -bootstrap Role rules verbatim (chart/templates/rbac.yaml) and
// runs stageBootstrap under that identity: the mint must succeed end to
// end — the chart grants exactly enough, the claim the install path
// leans on — while everything outside the rule set is refused. The
// unnamed create stays namespace-wide by RBAC mechanics (the chart
// comment's claim, pinned here); get/update of any other secret and any
// delete must 403.
func TestEnvtestBootstrapRBACLeastPrivilege(t *testing.T) {
	cfg := ensureEnvtestCore(t)
	st := bootStore(t)
	admin := envtestClient(t, cfg)
	ensureTestNamespace(t, admin)
	dropBootstrapSecret(t, admin)
	ctx := context.Background()

	saName := ensureProbeRBAC(t, admin)

	imp := *cfg
	imp.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + bootNS + ":" + saName}
	rcl := envtestClient(t, &imp)

	foreign := types.NamespacedName{Name: "someone-elses-secret", Namespace: bootNS}
	named := types.NamespacedName{Name: bootstrapSecretName, Namespace: bootNS}

	// Forbidden outside the rule set (authz precedes existence checks, so
	// 403 fires even on absent objects).
	if err := rcl.Get(ctx, foreign, &corev1.Secret{}); !apierrors.IsForbidden(err) {
		t.Fatalf("foreign get err = %v, want forbidden", err)
	}
	fs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: foreign.Name, Namespace: bootNS}}
	if err := rcl.Update(ctx, fs); !apierrors.IsForbidden(err) {
		t.Fatalf("foreign update err = %v, want forbidden", err)
	}
	if err := rcl.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: bootstrapSecretName, Namespace: bootNS}}); !apierrors.IsForbidden(err) {
		t.Fatalf("delete err = %v, want forbidden (no delete verb in the role)", err)
	}

	// The named get on an absent secret is authorized (not-found, not
	// forbidden) — the mint's first probe relies on it.
	if err := rcl.Get(ctx, named, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("named get on absent secret err = %v, want not-found", err)
	}

	// The unnamed create is namespace-wide by RBAC mechanics.
	if err := rcl.Create(ctx, fs); err != nil {
		t.Fatalf("unnamed create must be allowed by the chart's rules: %v", err)
	}

	// The full mint under the restricted identity: Secret first, then the
	// DB row, no plaintext in logs.
	oldNS := podNamespace
	podNamespace = func() (string, error) { return bootNS, nil }
	defer func() { podNamespace = oldNS }()
	log, buf := bootLog()
	if err := stageBootstrap(ctx, st, rcl, true, log); err != nil {
		t.Fatalf("stageBootstrap under the chart identity: %v", err)
	}
	token, ok := stagedSecretToken(t, admin)
	if !ok {
		t.Fatal("no delivery secret after the restricted-identity mint")
	}
	if !strings.HasPrefix(token, core.BootstrapPrefix) {
		t.Errorf("token lacks the %s prefix", core.BootstrapPrefix)
	}
	if strings.Contains(buf.String(), token) {
		t.Errorf("log carried the plaintext: %q", buf.String())
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Errorf("token rows = %d, want 1", got)
	}
}

// TestEnvtestBootstrapRestrictedUpdate covers the get+update half of
// writeBootstrapSecret under the chart identity: the delivery Secret
// already exists (operator pre-created it, or a prior boot's DB was
// wiped) and no active row is staged — the named update verb must carry
// the token, and keys outside the token must survive (the preserve
// rule, on the real apiserver).
func TestEnvtestBootstrapRestrictedUpdate(t *testing.T) {
	cfg := ensureEnvtestCore(t)
	st := bootStore(t)
	admin := envtestClient(t, cfg)
	ensureTestNamespace(t, admin)
	dropBootstrapSecret(t, admin)
	ctx := context.Background()

	saName := ensureProbeRBAC(t, admin)
	pre := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: bootstrapSecretName, Namespace: bootNS},
		Data:       map[string][]byte{"unrelated": []byte("keep")},
	}
	if err := admin.Create(ctx, pre); err != nil {
		t.Fatal(err)
	}

	imp := *cfg
	imp.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + bootNS + ":" + saName}
	rcl := envtestClient(t, &imp)

	oldNS := podNamespace
	podNamespace = func() (string, error) { return bootNS, nil }
	defer func() { podNamespace = oldNS }()
	log, _ := bootLog()
	if err := stageBootstrap(ctx, st, rcl, true, log); err != nil {
		t.Fatalf("stageBootstrap over an existing secret: %v", err)
	}

	got := &corev1.Secret{}
	if err := admin.Get(ctx, types.NamespacedName{Name: bootstrapSecretName, Namespace: bootNS}, got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data["unrelated"]) != "keep" {
		t.Error("update must preserve keys outside the token")
	}
	tok, ok := got.Data[bootstrapTokenKey]
	if !ok || !strings.HasPrefix(string(tok), core.BootstrapPrefix) {
		t.Errorf("token key missing or unprefixed: %q", tok)
	}
	if got := stagedTokenCount(t, st); got != 1 {
		t.Errorf("token rows = %d, want 1", got)
	}
}
