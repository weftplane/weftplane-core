package core

import (
	"context"
	"time"

	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

const (
	workspaceSyncPageSize       = 500
	workspaceSyncCallTimeout    = 5 * time.Second
	workspaceSyncHandlerTimeout = 3 * time.Second
	workspaceSyncInterval       = time.Hour
)

// SyncWorkspacesOnce mirrors every live workspace into Registry. Failures are
// logged per workspace and never abort the pass; a nil Registry is a no-op.
func (s *Server) SyncWorkspacesOnce(ctx context.Context) {
	s.syncWorkspaces(ctx, workspaceSyncPageSize)
}

func (s *Server) syncWorkspaces(ctx context.Context, pageSize int) {
	if s.registry == nil || s.st == nil || ctx.Err() != nil {
		return
	}
	cursor := ""
	for {
		workspaces, next, _, err := s.st.ListWorkspacesPage(ctx, cursor, pageSize)
		if err != nil {
			if s.log != nil {
				s.log.Warn("workspace registry sync scan failed", "err", err)
			}
			return
		}
		for _, ws := range workspaces {
			if ctx.Err() != nil {
				return
			}
			sctx, cancel := context.WithTimeout(ctx, workspaceSyncCallTimeout)
			if err := s.registry.UpsertWorkspace(sctx, workspaceSyncContext(ws), ws.ID, ws.Name, workspaceDisplayName(ws)); err != nil && s.log != nil {
				s.log.Warn("workspace registry sync failed", "workspace", ws.ID, "err", err)
			}
			cancel()
		}
		if next == "" {
			return
		}
		cursor = next
	}
}

// syncWorkspaceToRegistry is the best-effort post-mutation mirror: it runs
// detached from the request cancellation with a short budget and never fails
// the caller's create/patch.
func (s *Server) syncWorkspaceToRegistry(ctx context.Context, ws store.Workspace) {
	if s.registry == nil {
		return
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), workspaceSyncHandlerTimeout)
	defer cancel()
	if err := s.registry.UpsertWorkspace(sctx, workspaceSyncContext(ws), ws.ID, ws.Name, workspaceDisplayName(ws)); err != nil && s.log != nil {
		s.log.Warn("workspace registry sync failed", "workspace", ws.ID, "err", err)
	}
}

func workspaceSyncContext(ws store.Workspace) spoke.Context {
	return spoke.Context{
		ActorType: "service", ActorID: "sa/core", WorkspaceID: ws.ID, Role: "admin",
		RequestID: "workspace-sync-" + ws.ID,
	}
}

func workspaceDisplayName(ws store.Workspace) string {
	if ws.DisplayName != "" {
		return ws.DisplayName
	}
	return ws.Name
}

func (s *Server) runWorkspaceSync(ctx context.Context) {
	s.SyncWorkspacesOnce(ctx)
	ticker := time.NewTicker(workspaceSyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.SyncWorkspacesOnce(ctx)
		}
	}
}
