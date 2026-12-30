package main

// Maintenance loops (design-core §3.3 + §5.5 + §5.6 rule 6): the shard-ring
// lease refresh, the hourly GC pass (acked desired-state rows past retention
// + lapsed replica leases, pruned in the same pass), and the workspace
// finalize job (soft-deleted workspaces past the 7-day grace).

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/weftplane/weftplane-core/internal/store"
)

const (
	leaseTTL       = 15 * time.Second
	leaseRefresh   = 5 * time.Second
	gcInterval     = time.Hour
	defaultKeepDay = 7
)

// desiredStateKeepDays is the §5.6 rule 6 retention window; the env
// override exists for short-lived dev clusters. Values outside [1, 3650]
// fall back to the default — 0 would mean "delete every acked row on the
// next pass", and an absurd n overflows the duration negative (the same
// wipe via make_interval's future timestamp).
func desiredStateKeepDays() time.Duration {
	days := defaultKeepDay
	if v := os.Getenv("CORE_DESIRED_STATE_KEEP_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 3650 {
			days = n
		}
	}
	return time.Duration(days) * 24 * time.Hour
}

// runMaintenance blocks until ctx dies: the lease refresh (5 s tick) and
// the hourly GC pass share one goroutine. The lease exists from boot (the
// upsert runs before the first tick); loop failures warn and retry —
// maintenance is availability, not correctness (the store methods are
// idempotent, and a lapsed lease only means the replica left the ring).
func runMaintenance(ctx context.Context, st *store.Store, log *slog.Logger, finalize func(context.Context), finalizeEvery time.Duration) {
	replicaID, err := os.Hostname()
	if err != nil || replicaID == "" {
		replicaID = "core-unknown-host" // lease identity must exist; hostname is the pod name in-cluster
	}
	// Lease failures log on state transition: a warn
	// per 5s tick is ~17k lines/day over an outage. The boot result seeds
	// the state so the first successful tick after a failed boot logs the
	// recovery.
	leaseFailing := false
	if err := st.RefreshLease(ctx, replicaID, leaseTTL); err != nil {
		log.Warn("lease refresh failed", "replica", replicaID, "err", err)
		leaseFailing = true
	}
	lease := time.NewTicker(leaseRefresh)
	defer lease.Stop()
	gc := time.NewTicker(gcInterval)
	defer gc.Stop()
	if finalizeEvery <= 0 {
		finalizeEvery = time.Hour
	}
	finalizeTick := time.NewTicker(finalizeEvery)
	defer finalizeTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-lease.C:
			if err := st.RefreshLease(ctx, replicaID, leaseTTL); err != nil {
				if !leaseFailing {
					log.Warn("lease refresh failing", "replica", replicaID, "err", err)
					leaseFailing = true
				}
			} else if leaseFailing {
				log.Info("lease refresh recovered", "replica", replicaID)
				leaseFailing = false
			}
		case <-finalizeTick.C:
			if finalize != nil {
				finalize(ctx)
			}
		case <-gc.C:
			keep := desiredStateKeepDays()
			if n, err := st.GCAckedDesiredState(ctx, keep); err != nil {
				log.Warn("acked desired-state GC failed", "err", err)
			} else if n > 0 {
				log.Info("acked desired-state GC", "deleted", n, "keepDays", int(keep.Hours()/24))
			}
			if n, err := st.PruneExpiredLeases(ctx); err != nil {
				log.Warn("expired-lease prune failed", "err", err)
			} else if n > 0 {
				log.Info("expired leases pruned", "deleted", n)
			}
		}
	}
}
