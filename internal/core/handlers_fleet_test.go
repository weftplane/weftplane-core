package core

// F6 registration handler tests, served through the real mux (the
// iamFixture wiring): PA-only surface, the token is shown once but
// staged burnable, and body validation matches the ClusterCreate spec.

import (
	"context"
	"net/http"
	"testing"

	"github.com/weftplane/weftplane-core/internal/auth"
)

func TestClusterCreatePAOnly(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()

	w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"prod-west","labels":{"env":"prod"}}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	m := iamJSON(t, w)
	if m["status"] != "registered" {
		t.Errorf("status = %v, want registered", m["status"])
	}
	if lbl, ok := m["labels"].(map[string]any); !ok || lbl["env"] != "prod" {
		t.Errorf("labels = %v", m["labels"])
	}
	token, _ := m["bootstrapToken"].(string)
	if len(token) <= len(agentBootstrapTokenPrefix) || token[:len(agentBootstrapTokenPrefix)] != agentBootstrapTokenPrefix {
		t.Fatalf("bootstrapToken = %q", token)
	}
	// The staged token resolves at §5.2 Register (hash match), so the
	// one-time burn path is live immediately.
	cluster, err := f.st.TokenCluster(ctx, auth.TokenHash(token))
	if err != nil || cluster.Name != "prod-west" {
		t.Errorf("TokenCluster: cluster=%+v err=%v", cluster, err)
	}

	// Workspace-scope admin is not a PA: denied on this surface.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"nope"}`, f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin register = %d, want 403", w.Code)
	}
	// No principal at all → 401.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"nope"}`, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated register = %d, want 401", w.Code)
	}

	// Names are unique: the retry after a lost response is a 409, not a
	// second token.
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"prod-west"}`, f.pa); w.Code != http.StatusConflict {
		t.Errorf("dup register = %d, want 409", w.Code)
	}

	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":""}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("blank name = %d, want 400", w.Code)
	}
	if w := iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"x","labels":[]}`, f.pa); w.Code != http.StatusBadRequest {
		t.Errorf("non-object labels = %d, want 400", w.Code)
	}

	// labels: null registers with the '{}' coalesce.
	w = iamDo(f, t, http.MethodPost, "/v1/clusters", `{"name":"null-labels","labels":null}`, f.pa)
	if w.Code != http.StatusCreated {
		t.Fatalf("null labels: %d %s", w.Code, w.Body.String())
	}
	if m := iamJSON(t, w); !func() bool { _, ok := m["labels"].(map[string]any); return ok }() {
		t.Errorf("labels = %v, want {}", m["labels"])
	}
}
