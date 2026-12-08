package core

// F6 registration handler tests, served through the real mux (the
// iamFixture wiring): PA-only surface, the token is shown once but
// staged burnable, and body validation matches the ClusterCreate spec.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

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

// GET /v1/clusters is the agent-connectivity view: PA-only (the same
// platform-iam family as registration), a bare [{id,name,status,lastSeen}]
// array, lastSeen null until first contact.
func TestClusterListPAOnly(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()

	name := uniqueName("list-cl")
	if _, err := f.st.RegisterCluster(ctx, name, json.RawMessage(`{"env":"prod"}`)); err != nil {
		t.Fatalf("seed cluster: %v", err)
	}

	w := iamDo(f, t, http.MethodGet, "/v1/clusters", "", f.pa)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	var items []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
		t.Fatalf("decode %d: %v: %s", w.Code, err, w.Body.String())
	}
	var found map[string]any
	for _, it := range items {
		if it["name"] == name {
			found = it
		}
	}
	if found == nil {
		t.Fatalf("seeded cluster %q absent from %s", name, w.Body.String())
	}
	if found["id"] == "" || found["status"] != "registered" {
		t.Errorf("item = %v, want id + registered status", found)
	}
	if _, hasLabels := found["labels"]; hasLabels {
		t.Errorf("item %v must not carry registry internals (labels)", found)
	}
	if ls, ok := found["lastSeen"]; !ok || ls != nil {
		t.Errorf("lastSeen = %v, want explicit null before first contact", found["lastSeen"])
	}

	if w := iamDo(f, t, http.MethodGet, "/v1/clusters", "", f.admin); w.Code != http.StatusForbidden {
		t.Errorf("ws admin list = %d, want 403", w.Code)
	}
	if w := iamDo(f, t, http.MethodGet, "/v1/clusters", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated list = %d, want 401", w.Code)
	}
}

// Bootstrap pickup trims the submitted token (the staged side trims too)
// and explains a prefix-less 401 instead of an unexplained rejection.
func TestBootstrapSessionTrimAndPrefix401(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	ts, err := NewSignerForTest() // the pickup mints the session's access token
	if err != nil {
		t.Fatal(err)
	}
	f.s.signer = ts.signer

	staged := BootstrapPrefix + strings.Repeat("f", 43)
	if _, _, err := f.st.CreateBootstrapToken(ctx, auth.TokenHash(staged), time.Hour); err != nil {
		t.Fatalf("stage token: %v", err)
	}

	// A trailing-newline submission (pasted value) must resolve the row.
	w := iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+staged+`\n","client":"cli"}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("trimmed pickup: %d %s", w.Code, w.Body.String())
	}

	// A prefix-less token gets the descriptive 401.
	fresh := strings.Repeat("9", 48)
	w = iamDo(f, t, http.MethodPost, "/v1/auth/bootstrap/session",
		`{"token":"`+fresh+`","client":"cli"}`, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bare token pickup = %d, want 401", w.Code)
	}
	m := iamJSON(t, w)
	if !strings.Contains(m["type"].(string), "invalid-bootstrap-token") {
		t.Errorf("problem type = %v, want invalid-bootstrap-token", m["type"])
	}
	detail, _ := m["detail"].(string)
	if !strings.Contains(detail, BootstrapPrefix) {
		t.Errorf("detail %q must name the required %s prefix", detail, BootstrapPrefix)
	}
}
