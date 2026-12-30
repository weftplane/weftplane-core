package main

// §7.5 first-run bootstrap admin. Two staging
// paths, both storing only the SHA-256 hash:
//
//   - WEFT_BOOTSTRAP_TOKEN (chart secretKeyRef, never a plaintext value):
//     its hash is staged as the active token in place of auto-generation —
//     the GitOps alternative. The plaintext is never written anywhere by
//     Core; the operator's Secret is the delivery envelope.
//   - Otherwise, on a fresh install (empty iam.users, no active token) and
//     only in-cluster: mint a 256-bit wfp_boot_ token and write the
//     plaintext ONLY to the weftplane-core-bootstrap Secret in Core's own
//     namespace — never to logs or events (§7.5.1; the burn is the only
//     consumer, via POST /v1/auth/bootstrap/session).
//
// Idempotence across restarts: an active token (or a burned row for the
// same env hash) suppresses re-staging, so a second boot never regenerates
// and token_hash's UNIQUE is never raced.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/weftplane/weftplane-core/internal/auth"
	"github.com/weftplane/weftplane-core/internal/core"
	"github.com/weftplane/weftplane-core/internal/store"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	envBootstrapToken = "WEFT_BOOTSTRAP_TOKEN" // #nosec G101 -- environment variable name, not a credential

	bootstrapSecretName = "weftplane-core-bootstrap" // #nosec G101 -- Secret resource name, not a credential
	bootstrapTokenKey   = "token"                    // #nosec G101 -- Secret data key name, not a credential
	bootstrapTokenTTL   = 24 * time.Hour
)

// stageBootstrap runs once at boot, after migrate and before serving: a
// fresh install must never come up without a deliverable credential, so
// the in-cluster paths fail closed — a secret-write failure refuses to
// boot rather than stranding the operator in a
// silently unbootstrappable system. Not in-cluster (laptop/dev runs) the
// auto-mint is a no-op: there is no namespace to write a Secret into, and
// minting would strand the token with no reader.
func stageBootstrap(ctx context.Context, st *store.Store, cl client.Client, inCluster bool, log *slog.Logger) error {
	// TrimSpace mirrors the CLI's input trim: a staged Secret value
	// routinely carries a trailing newline (echo), and hashing the raw
	// value would silently mismatch every trimmed submission.
	if raw := strings.TrimSpace(os.Getenv(envBootstrapToken)); raw != "" {
		hash := auth.TokenHash(raw)
		state, err := st.BootstrapTokenStaged(ctx, hash)
		if err != nil {
			return fmt.Errorf("bootstrap token lookup: %w", err)
		}
		if state.Staged {
			// An expired, never-burned env token can no
			// longer create a session, and re-staging the same value is
			// blocked by token_hash's UNIQUE — the operator must rotate
			// the Secret. Say so loudly; name the fix, never the value.
			if state.UsedAt == nil && state.ExpiresAt.Before(time.Now()) {
				log.Warn("WEFT_BOOTSTRAP_TOKEN is staged but EXPIRED UNUSED: no session can be created with it; rotate the credential",
					"used_at", state.UsedAt,
					"expires_at", state.ExpiresAt.UTC().Format(time.RFC3339),
					"rotate", "write a fresh token into the Secret behind the WEFT_BOOTSTRAP_TOKEN secretKeyRef, then restart Core",
					"burn_via", "POST /v1/auth/bootstrap/session")
				return nil
			}
			return nil // same secret across restarts: one row ever
		}
		if _, _, err := st.CreateBootstrapToken(ctx, hash, bootstrapTokenTTL); err != nil {
			if isUniqueViolation(err) {
				return nil // a concurrent boot staged it first
			}
			return fmt.Errorf("bootstrap token stage: %w", err)
		}
		// Prefix-free on purpose: the plaintext must never reach a log.
		log.Info("bootstrap token staged from WEFT_BOOTSTRAP_TOKEN (single-use, expires in 24h)")
		return nil
	}

	users, active, err := st.BootstrapState(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap state: %w", err)
	}
	if users > 0 || active > 0 {
		return nil // installed, or a live token is already staged
	}
	if !inCluster {
		log.Warn("fresh install with no bootstrap token: not in-cluster, auto-mint skipped; set WEFT_BOOTSTRAP_TOKEN to stage one")
		return nil
	}
	if cl == nil {
		return errors.New("bootstrap auto-mint requires a cluster client to write the delivery secret; install the chart (rbac.create=true) or set WEFT_BOOTSTRAP_TOKEN")
	}
	token, hash, err := auth.NewPrefixedToken(core.BootstrapPrefix)
	if err != nil {
		return fmt.Errorf("bootstrap token mint: %w", err)
	}
	ns, err := podNamespace()
	if err != nil {
		return fmt.Errorf("bootstrap secret namespace: %w", err)
	}
	// Secret first, DB row second: a failed insert leaves a plaintext with
	// no hash to burn (useless), while the reverse order would leave an
	// active, undeliverable token blocking re-mints for its full TTL.
	if err := writeBootstrapSecret(ctx, cl, ns, token); err != nil {
		return fmt.Errorf("bootstrap secret write: %w (refusing to boot: a fresh install with no deliverable credential is unbootstrappable)", err)
	}
	if _, _, err := st.CreateBootstrapToken(ctx, hash, bootstrapTokenTTL); err != nil {
		if isUniqueViolation(err) {
			return nil // concurrent boot staged its own; its secret write won the envelope
		}
		return fmt.Errorf("bootstrap token stage: %w", err)
	}
	log.Info("first-run bootstrap token staged", "secret", bootstrapSecretName, "namespace", ns, "ttl", bootstrapTokenTTL.String())
	return nil
}

// writeBootstrapSecret creates or patches the delivery Secret. Create
// (unnamed in RBAC) covers the first boot; get/update/patch are pinned to
// this one Secret name so Core can never read or rewrite another secret's
// contents. Keys outside the token are preserved on patch:
// multi-replica §9 posture — a Create losing to a concurrent boot's Create
// falls through to get+patch instead of failing the boot, and a patch
// losing a resourceVersion race retries once on a fresh read.
func writeBootstrapSecret(ctx context.Context, cl client.Client, ns, token string) error {
	for attempt := 0; ; attempt++ {
		s := &corev1.Secret{}
		err := cl.Get(ctx, types.NamespacedName{Name: bootstrapSecretName, Namespace: ns}, s)
		switch {
		case apierrors.IsNotFound(err):
			s = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: bootstrapSecretName, Namespace: ns},
				Data:       map[string][]byte{bootstrapTokenKey: []byte(token)},
			}
			if err := cl.Create(ctx, s); err == nil {
				return nil
			} else if !apierrors.IsAlreadyExists(err) || attempt > 0 {
				return err
			}
			continue // a replica won the create race: patch its object
		case err != nil:
			return err
		}
		if s.Data == nil {
			s.Data = map[string][]byte{}
		}
		s.Data[bootstrapTokenKey] = []byte(token)
		if err := cl.Update(ctx, s); err == nil || !apierrors.IsConflict(err) || attempt > 0 {
			return err
		}
	}
}

// podNamespace resolves Core's own namespace: the chart sets POD_NAMESPACE
// via a fieldRef; the service-account file is the in-cluster fallback.
var podNamespace = func() (string, error) {
	if ns := os.Getenv("POD_NAMESPACE"); ns != "" {
		return ns, nil
	}
	if b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
		if ns := strings.TrimSpace(string(b)); ns != "" {
			return ns, nil
		}
	}
	return "", errors.New("namespace unknown: set POD_NAMESPACE (the chart does) or run in-cluster with a mounted service account")
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
