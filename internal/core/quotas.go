package core

import (
	"errors"
	"net/http"

	"github.com/weftplane/weftplane-core/internal/store"
)

var (
	errWorkspaceQuotaScope   = errors.New("core: workspace query required when multiple workspaces exist")
	errWorkspaceQuotaUnknown = errors.New("core: quota workspace not found")
)

// quotaLimit reads the first present quota knob from the workspace quota
// JSON (§5.5). Aliases let older field spellings keep working.
func quotaLimit(quota []byte, fields ...string) (int64, bool) {
	for _, f := range fields {
		if n, ok := quotaMax(quota, f); ok {
			return n, true
		}
	}
	return 0, false
}

// checkQuota denies with 403 quota-exceeded when current >= any configured
// limit. Counter errors deny closed.
func (s *Server) checkQuota(w http.ResponseWriter, r *http.Request, ws *store.Workspace, current int64, fields ...string) bool {
	if ws == nil {
		return true
	}
	max, ok := quotaLimit(ws.Quota, fields...)
	if !ok {
		return true
	}
	if current >= max {
		quotaProblem(w, r)
		return false
	}
	return true
}

// workspaceQuotaFor resolves the workspace whose quota governs a platform
// write: explicit ?workspace= (must exist), or the sole live workspace. More
// than one live workspace is ambiguous and must not silently bypass quota;
// the caller surfaces the error.
func (s *Server) workspaceQuotaFor(r *http.Request) (*store.Workspace, error) {
	ctx := r.Context()
	if name := r.URL.Query().Get("workspace"); name != "" {
		ws, err := s.st.GetWorkspaceByName(ctx, name)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, errWorkspaceQuotaUnknown
			}
			return nil, err
		}
		return &ws, nil
	}
	wss, err := s.st.ListWorkspaces(ctx, 2)
	if err != nil {
		return nil, err
	}
	switch len(wss) {
	case 0:
		return nil, nil
	case 1:
		return &wss[0], nil
	default:
		return nil, errWorkspaceQuotaScope
	}
}
