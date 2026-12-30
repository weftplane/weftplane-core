package core

import (
	"context"
	"errors"
	"time"

	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

// FinalizeWorkspacesOnce drives one §5.5 irreversible finalize pass:
// soft-deleted workspaces past the 7-day grace are finalized, their
// published artifacts are durably queued for Registry tombstones, and each
// pending tombstone (including retries from earlier finalized workspaces) is
// attempted. Namespace cleanups are recorded as reserved pending intent rows
// only; Core does not execute or route them (no agent cleanup contract yet).
func (s *Server) FinalizeWorkspacesOnce(ctx context.Context) {
	ready, err := s.st.WorkspacesReadyToFinalize(ctx, 100)
	if err != nil {
		if s.log != nil {
			s.log.Warn("workspace finalize scan failed", "err", err)
		}
		return
	}
	for _, ws := range ready {
		res, err := s.st.FinalizeWorkspace(ctx, ws.ID, &store.AuditEntry{
			ActorType: "system", ActorDisplay: "core-workspace-finalizer",
		})
		if err != nil {
			if errors.Is(err, store.ErrAlreadyFinalized) || errors.Is(err, store.ErrGraceActive) {
				continue
			}
			if s.log != nil {
				s.log.Warn("workspace finalize failed", "workspace", ws.ID, "err", err)
			}
			continue
		}
		tombstoned, tombstoneErrs := s.processPendingTombstones(ctx, ws.ID, 500)
		if s.log != nil {
			s.log.Info("workspace finalized", "workspace", res.WorkspaceID, "name", res.Name,
				"namespaces", len(res.Namespaces), "bindingsRevoked", res.Bindings,
				"tokensRevoked", res.Tokens, "accountsDeleted", res.Accounts,
				"artifactsTombstoned", tombstoned, "tombstoneErrors", tombstoneErrs)
		}
		s.recordAuditSystem(ctx, "workspace.finalize.tombstones", ws.ID, mustJSON(map[string]any{
			"tombstoned": tombstoned, "errors": tombstoneErrs,
		}))
	}
	if err := s.st.SeedWorkspaceTombstones(ctx); err != nil && s.log != nil {
		s.log.Warn("workspace tombstone seed failed", "err", err)
	}
	if done, failed := s.processPendingTombstones(ctx, "", 500); done > 0 || failed > 0 {
		if s.log != nil {
			s.log.Info("workspace tombstone retry pass", "tombstoned", done, "errors", failed)
		}
	}
	pending, err := s.st.PendingNamespaceCleanups(ctx)
	if err == nil && len(pending) > 0 && s.log != nil {
		s.log.Info("pending workspace namespace cleanups", "count", len(pending))
	}
}

// processPendingTombstones attempts queued Registry tombstones for one
// workspace (workspaceID empty = all finalized workspaces). Failures stay
// pending with attempts/last_error for the next maintenance pass.
func (s *Server) processPendingTombstones(ctx context.Context, workspaceID string, limit int) (int, int) {
	refs, err := s.st.PendingWorkspaceTombstones(ctx, workspaceID, limit)
	if err != nil {
		if s.log != nil {
			s.log.Warn("workspace tombstone scan failed", "workspace", workspaceID, "err", err)
		}
		return 0, 0
	}
	done, failed := 0, 0
	for _, ref := range refs {
		if s.registry == nil {
			failed++
			if err := s.st.MarkWorkspaceTombstoneFailed(ctx, ref.WorkspaceID, ref.ArtifactID, ref.VersionID, "registry unavailable"); err != nil && s.log != nil {
				s.log.Warn("workspace tombstone mark failed", "err", err)
			}
			continue
		}
		cx := spoke.Context{
			ActorType: "service", ActorID: "sa/core", WorkspaceID: ref.WorkspaceID,
			Role: "admin", RequestID: "finalize-" + ref.WorkspaceID,
		}
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := s.registry.Tombstone(tctx, cx, ref.ArtifactID, ref.VersionID, "admin",
			"workspace deleted (7-day grace elapsed)")
		cancel()
		if err != nil {
			failed++
			if err := s.st.MarkWorkspaceTombstoneFailed(ctx, ref.WorkspaceID, ref.ArtifactID, ref.VersionID, err.Error()); err != nil && s.log != nil {
				s.log.Warn("workspace tombstone mark failed", "err", err)
			}
			if s.log != nil {
				s.log.Warn("artifact tombstone failed", "workspace", ref.WorkspaceID,
					"artifact", ref.ArtifactID, "err", err)
			}
			continue
		}
		if err := s.st.MarkWorkspaceTombstoneDone(ctx, ref.WorkspaceID, ref.ArtifactID, ref.VersionID); err != nil && s.log != nil {
			s.log.Warn("workspace tombstone mark done failed", "err", err)
		}
		done++
	}
	return done, failed
}
