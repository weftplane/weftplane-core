package controlstream

// Desired-state projector, AgentFleet branch (design-core.md §3.3/§6.6):
// design-core.md §3.3/§6.6): CR-watch events are projected inline — on an
// AgentFleet informer event (and on a periodic resync, which also catches
// clusters registered between events) the writer replica pulls the
// rendered per-cluster set from Fleet's DesiredState.GetCurrent and
// appends to events.agent_desired_state. Correctness does not depend on
// this (§3.3 rule 3): the log is a delivery projection, and agents
// re-sync from CRs on connect and revision gap. The monotonic guard makes
// unchanged pulls no-ops, so every pass is idempotent.

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"time"

	"connectrpc.com/connect"
	agentfleetv1alpha1 "github.com/weftplane/weftplane-operator/api/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	fleetinternalv1 "github.com/weftplane/weftplane-core/internal/fleetinternalv1"
	fleetinternalv1connect "github.com/weftplane/weftplane-core/internal/fleetinternalv1/fleetinternalv1connect"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/store"
)

// projectorResync is the fallback cadence between informer events: missed
// events, clusters registered after the last AgentFleet write, and
// fleet-side generation bumps all converge here.
const projectorResync = time.Minute

// Projector appends Fleet-rendered desired state per registered cluster.
type Projector struct {
	st    *store.Store
	fleet fleetinternalv1connect.DesiredStateClient
	log   *slog.Logger

	mu sync.Mutex // one Refresh pass at a time; overlapping triggers skip
}

// NewProjector wires the projector. A nil log defaults to slog.Default().
func NewProjector(st *store.Store, fleet fleetinternalv1connect.DesiredStateClient, log *slog.Logger) *Projector {
	if log == nil {
		log = slog.Default()
	}
	return &Projector{st: st, fleet: fleet, log: log}
}

// Run starts the informer watch and the resync ticker; it blocks until
// ctx is done or the manager fails. An AgentFleet kind that is not served
// (dev — the fleet gating keeps the CRD absent) leaves the projector
// idle: a core restart after fleet install arms it.
func (p *Projector) Run(ctx context.Context) error {
	cfg, err := kube.ClientConfig()
	if err != nil {
		return err
	}
	scheme, err := newProjectorScheme()
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                server.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		return err
	}
	if _, err := mgr.GetRESTMapper().RESTMapping(
		agentfleetv1alpha1.GroupVersion.WithKind("AgentFleet").GroupKind(),
		agentfleetv1alpha1.GroupVersion.Version); err != nil {
		p.log.Info("fleet projector idle: AgentFleet kind is not served on this cluster", "err", err)
		return nil
	}
	if err := ctrl.NewControllerManagedBy(mgr).
		Named("fleet-projector").
		For(&agentfleetv1alpha1.AgentFleet{}).
		Complete(reconcile.Func(func(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
			p.Refresh(ctx)
			return reconcile.Result{}, nil
		})); err != nil {
		return err
	}
	go func() {
		t := time.NewTicker(projectorResync)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				p.Refresh(ctx)
			}
		}
	}()
	p.log.Info("fleet projector watching AgentFleet")
	return mgr.Start(ctx) // blocks until ctx done
}

// newProjectorScheme builds the manager's scheme from the canonical type
// home (C-3): the operator api defines AgentFleet. The manager's scheme
// is its own instance, so no shared-kind double-registration.
func newProjectorScheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := agentfleetv1alpha1.AddToScheme(s); err != nil {
		return nil, err
	}
	return s, nil
}

// Refresh is one pull pass: every non-revoked cluster gets its current
// set pulled and appended. Per-cluster failures are logged, never fatal —
// the next event or tick re-pulls (§3.3: the projection is an
// optimization).
func (p *Projector) Refresh(ctx context.Context) {
	if !p.mu.TryLock() {
		return
	}
	defer p.mu.Unlock()
	clusters, err := p.st.ListClusters(ctx)
	if err != nil {
		p.log.Warn("fleet projector: list clusters", "err", err)
		return
	}
	for _, c := range clusters {
		p.pull(ctx, c)
	}
}

// pull fetches one cluster's current set and appends it. Fleet answers
// NotFound for clusters no AgentFleet governs — the ordinary case.
func (p *Projector) pull(ctx context.Context, c store.Cluster) {
	resp, err := p.fleet.GetCurrent(ctx, connect.NewRequest(&fleetinternalv1.GetCurrentRequest{Cluster: c.Name}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return
		}
		p.log.Warn("fleet projector: pull desired state", "cluster", c.Name, "err", err)
		return
	}
	if resp.Msg.Revision == 0 {
		return
	}
	if resp.Msg.Revision > math.MaxInt64 {
		p.log.Warn("fleet projector: revision overflows the store's int64", "cluster", c.Name, "revision", resp.Msg.Revision)
		return
	}
	err = p.st.AppendFleetDesiredState(ctx, c.ID, int64(resp.Msg.Revision),
		resp.Msg.ManifestSet, resp.Msg.DigestSet, resp.Msg.SignatureRef)
	switch {
	case err == nil, errors.Is(err, store.ErrRevisionNotMonotonic):
		// appended, or unchanged since the last append — the guard is the
		// dedupe ( GetCurrent is deterministic until the source generation
		// changes, §5.9)
	case errors.Is(err, store.ErrDesiredStateTooLarge):
		p.log.Warn("fleet projector: rendered set exceeds the 1 MiB quota", "cluster", c.Name, "revision", resp.Msg.Revision)
	case errors.Is(err, store.ErrFleetEnvelopeTooLarge):
		p.log.Warn("fleet projector: digest/signature envelope exceeds its bound", "cluster", c.Name, "revision", resp.Msg.Revision)
	default:
		p.log.Warn("fleet projector: append failed", "cluster", c.Name, "revision", resp.Msg.Revision, "err", err)
	}
}
