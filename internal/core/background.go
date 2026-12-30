package core

import "context"

// StartBackground launches the server's durable background workers: the
// webhook delivery worker, the §6.8 audit verifier, the §7.2 IdP JWKS
// refresher, and the workspace-to-Registry mirror sync. The workspace
// finalizer is driven by cmd's maintenance loop.
func (s *Server) StartBackground(ctx context.Context) {
	go s.RunWebhookWorker(ctx)
	go s.RunAuditVerifier(ctx)
	if s.idp != nil {
		s.idp.StartBackground(ctx)
	}
	if s.registry != nil {
		go s.runWorkspaceSync(ctx)
	}
}
