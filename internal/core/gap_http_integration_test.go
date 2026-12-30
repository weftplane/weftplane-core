package core

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

func gapDoReq(t *testing.T, f *iamFixture, method, path, body, userID string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	if userID != "" {
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{
			Type: rbac.SubjectUser, ID: userID,
		}))
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func gapProblemType(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var p struct {
		Type    string   `json:"type"`
		Status  int      `json:"status"`
		RuleIDs []string `json:"ruleIds"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode problem (%d): %v: %s", w.Code, err, w.Body.String())
	}
	return p.Type
}

// --- publish orchestration -------------------------------------------------

type gapPublishRegistryState struct {
	mu            sync.Mutex
	scenario      string // "", "validating", "unvalidated", "get404", "get503", "commit409", "commit503"
	stageScenario string // "", "fail422"
	commitCalls   int
	putCalls      int
	commitBody    map[string]any
	commitIdemKey string
	manifestSent  string

	stageCalls          int
	stageBody           []byte
	stageWorkspace      string
	stageHeaderWS       string
	stageHeaderRole     string
	stageHeaderService  string
	serviceHeaders      []string
	stageIdemKey        string
	sessionCreateCalls  int
	sessionCreateBody   []byte
	sessionCreateWS     string
	sessionCreateHdrWS  string
	sessionCreateHdrRol string
	sessionCreateIdem   string
	sessionCreateID     string
	sessionGetCalls     int
	sessionGetID        string
	sessionGetHdrWS     string
	sessionGetIdemKey   string
	sessionDeleteCalls  int
	sessionDeleteID     string
	sessionDeleteIdem   string
	sessionManifestBody []byte
	sessionManifestIdem string
}

func (g *gapPublishRegistryState) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Mirror the Registry's service allowlist: calls without
		// X-Weftplane-Service: core are rejected.
		svc := r.Header.Get(spoke.HeaderService)
		g.mu.Lock()
		g.serviceHeaders = append(g.serviceHeaders, svc)
		g.mu.Unlock()
		if svc != "core" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"type":"forbidden","title":"service header required"}`))
			return
		}
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/publish/stage"):
			body, _ := io.ReadAll(r.Body)
			parts := strings.Split(strings.Trim(p, "/"), "/")
			ws := ""
			if len(parts) >= 3 {
				ws = parts[2]
			}
			g.mu.Lock()
			g.stageCalls++
			g.stageBody = body
			g.stageWorkspace = ws
			g.stageHeaderWS = r.Header.Get(spoke.HeaderWorkspaceID)
			g.stageHeaderRole = r.Header.Get(spoke.HeaderRole)
			g.stageHeaderService = svc
			g.stageIdemKey = r.Header.Get("Idempotency-Key")
			stageScenario := g.stageScenario
			g.mu.Unlock()
			if stageScenario == "fail422" {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"type":"validation-failed","title":"stage rejected"}`))
				return
			}
			sid := store.UUIDv7()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session": map[string]any{
					"id": sid, "workspaceId": ws, "artifactKey": "agent/acme",
					"version": "1.2.3", "state": "validated",
					"specDigest":     "sha256:" + strings.Repeat("b", 64),
					"manifestDigest": "sha256:" + strings.Repeat("e", 64),
					"requestedBy":    "user",
				},
				"report": map[string]any{"valid": true},
			})
			return
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/publish/sessions"):
			body, _ := io.ReadAll(r.Body)
			parts := strings.Split(strings.Trim(p, "/"), "/")
			ws := ""
			if len(parts) >= 3 {
				ws = parts[2]
			}
			sid := store.UUIDv7()
			g.mu.Lock()
			g.sessionCreateCalls++
			g.sessionCreateBody = body
			g.sessionCreateWS = ws
			g.sessionCreateHdrWS = r.Header.Get(spoke.HeaderWorkspaceID)
			g.sessionCreateHdrRol = r.Header.Get(spoke.HeaderRole)
			g.sessionCreateIdem = r.Header.Get("Idempotency-Key")
			g.sessionCreateID = sid
			g.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session": map[string]any{
					"id": sid, "workspaceId": ws, "artifactKey": "agent/acme",
					"version": "1.2.3", "state": "validated",
					"specDigest":  "sha256:" + strings.Repeat("b", 64),
					"requestedBy": "user",
				},
				"report": map[string]any{"valid": true},
				"pushPlan": map[string]any{
					"repo": "registry.local/ws/agent-acme-sre", "versionTag": "1.2.3",
					"maxArtifactBytes": 1048576, "maxLayerBytes": 524288, "maxLayers": 8,
				},
			})
			return
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/v1/publish/sessions/"):
			sid := strings.TrimPrefix(p, "/v1/publish/sessions/")
			g.mu.Lock()
			g.sessionDeleteCalls++
			g.sessionDeleteID = sid
			g.sessionDeleteIdem = r.Header.Get("Idempotency-Key")
			g.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session": map[string]any{"id": sid, "state": "failed"},
			})
			return
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/v1/publish/sessions/"):
			sid := strings.TrimPrefix(p, "/v1/publish/sessions/")
			g.mu.Lock()
			scenario := g.scenario
			g.sessionGetCalls++
			g.sessionGetID = sid
			g.sessionGetHdrWS = r.Header.Get(spoke.HeaderWorkspaceID)
			g.sessionGetIdemKey = r.Header.Get("Idempotency-Key")
			g.mu.Unlock()
			switch scenario {
			case "get404":
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"type":"not-found","title":"no session"}`))
				return
			case "get503":
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"type":"unavailable"}`))
				return
			}
			state, manifest := "validated", "sha256:"+strings.Repeat("a", 64)
			spec := "sha256:" + strings.Repeat("b", 64)
			report := map[string]any{"valid": true, "checks": []string{"ok"}}
			if scenario == "validating" {
				state, manifest = "validating", ""
			} else if scenario == "unvalidated" {
				state = "uploading"
			} else if scenario == "nospec" {
				spec = ""
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session": map[string]any{
					"id": sid, "workspaceId": store.UUIDv7(), "artifactKey": "agent/acme",
					"version": "1.2.3", "state": state, "specDigest": spec,
					"manifestDigest": manifest, "requestedBy": "user",
				},
				"report": report,
			})
			return
		case r.Method == http.MethodPut && strings.HasSuffix(p, "/manifest"):
			sid := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/publish/sessions/"), "/manifest")
			raw, _ := io.ReadAll(r.Body)
			var body struct {
				ManifestDigest string `json:"manifestDigest"`
			}
			_ = json.Unmarshal(raw, &body)
			g.mu.Lock()
			g.putCalls++
			g.manifestSent = body.ManifestDigest
			g.sessionManifestBody = raw
			g.sessionManifestIdem = r.Header.Get("Idempotency-Key")
			g.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session": map[string]any{
					"id": sid, "version": "1.2.3", "state": "validated",
					"manifestDigest": body.ManifestDigest,
				},
				"report": map[string]any{"valid": true, "checks": []string{"manifest"}},
			})
			return
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/verification"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cosign": map[string]any{"status": "verified"},
			})
			return
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/commit"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			g.mu.Lock()
			scenario := g.scenario
			g.commitCalls++
			g.commitBody = body
			g.commitIdemKey = r.Header.Get("Idempotency-Key")
			g.mu.Unlock()
			switch scenario {
			case "commit409":
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"type":"conflict","title":"already committed"}`))
				return
			case "commit503":
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"type":"unavailable"}`))
				return
			}
			pending, _ := body["policyPending"].(bool)
			state := "clear"
			if pending {
				state = "pending"
			}
			sid := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/publish/sessions/"), "/commit")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": map[string]any{
					"id": "ver-" + sid, "artifactId": "art-1", "version": "1.2.3",
					"digest": "sha256:" + strings.Repeat("c", 64), "manifestMediaType": "application/vnd.oci.image.manifest.v1+json",
					"publishedAt": "2026-12-28T00:00:00Z", "policyState": state,
				},
			})
			return
		}
		http.NotFound(w, r)
	}
}

type gapPublishGateState struct {
	mu    sync.Mutex
	mode  string // "allow" (default), "deny", "down"
	evals int
	last  map[string]any
}

func (g *gapPublishGateState) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(spoke.HeaderService) != "core" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"type":"forbidden","title":"service header required"}`))
			return
		}
		if r.URL.Path != "/v1/eval" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.mu.Lock()
		g.evals++
		g.last = body
		mode := g.mode
		g.mu.Unlock()
		if mode == "down" {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"type":"unavailable"}`))
			return
		}
		if mode == "deny" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": "deny", "decisionId": "dec-pub-1",
				"ruleIds": []string{"gate.publish.signed"}, "policySetHash": "sha256:ps",
				"message": "publish denied by test rule",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "allow", "decisionId": "dec-pub-1",
			"ruleIds": []string{}, "policySetHash": "sha256:ps",
		})
	}
}

func newGapPublishFixture(t *testing.T, reg *gapPublishRegistryState, gate *gapPublishGateState) *iamFixture {
	t.Helper()
	f := newIAMFixture(t, nil)
	rsrv := newGapTestServer(t, reg.handler())
	r, err := spoke.NewRegistry(rsrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	gsrv := newGapTestServer(t, gate.handler())
	g, err := spoke.NewGate(gsrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.s.registry = r
	f.s.gate = g
	f.s.publishTimeout = 3 * time.Second
	return f
}

func TestPublishOrchestrationSuccessAndIdempotency(t *testing.T) {
	reg := &gapPublishRegistryState{scenario: "validating"}
	gate := &gapPublishGateState{}
	f := newGapPublishFixture(t, reg, gate)
	sessionID := store.UUIDv7()
	digest := "sha256:" + strings.Repeat("b", 64)
	body := fmt.Sprintf(`{"type":"agent","stagingRef":"%s#%s","expectedVersion":"1.2.3","labels":{"team":"platform"}}`, sessionID, digest)
	path := "/v1/workspaces/" + f.ws.Name + "/publishes"
	idem := "pub-" + store.UUIDv7()

	w := gapDoReq(t, f, http.MethodPost, path, body, f.admin, map[string]string{"Idempotency-Key": idem})
	if w.Code != http.StatusCreated {
		t.Fatalf("publish status %d: %s", w.Code, w.Body.String())
	}
	out := iamJSON(t, w)
	if out["sessionId"] != sessionID || out["artifactId"] != "art-1" ||
		out["versionId"] != "ver-"+sessionID || out["version"] != "1.2.3" ||
		out["digest"] != "sha256:"+strings.Repeat("c", 64) ||
		out["policyState"] != "clear" || out["policyPending"] != false ||
		out["decisionId"] != "dec-pub-1" {
		t.Errorf("publish response wrong: %v", out)
	}
	if ver, ok := out["verification"].(map[string]any); !ok {
		t.Errorf("missing verification: %v", out)
	} else if cosign, _ := ver["cosign"].(map[string]any); cosign["status"] != "verified" {
		t.Errorf("verification = %v", ver)
	}
	if val, ok := out["validation"].(map[string]any); !ok || val["valid"] != true {
		t.Errorf("validation report = %v", out["validation"])
	}

	reg.mu.Lock()
	if reg.putCalls != 1 || reg.manifestSent != digest {
		t.Errorf("manifest attach: putCalls=%d sent=%q", reg.putCalls, reg.manifestSent)
	}
	if reg.commitCalls != 1 || reg.commitIdemKey != idem {
		t.Errorf("commit calls=%d idem=%q", reg.commitCalls, reg.commitIdemKey)
	}
	if reg.commitBody["policyPending"] != false {
		t.Errorf("commit body = %v", reg.commitBody)
	}
	reg.mu.Unlock()
	if gate.evals != 1 {
		t.Errorf("gate evals = %d, want 1", gate.evals)
	}
	if last := gate.last; last["evalPoint"] != "publish" || last["kind"] != "Artifact" || last["name"] != "acme" {
		t.Errorf("gate eval request = %v", last)
	}
	if gate.last["digest"] != digest || gate.last["specDigest"] != digest {
		t.Errorf("gate digest fields = %v", gate.last)
	}
	if obj, _ := gate.last["object"].(map[string]any); obj["artifactKey"] != "agent/acme" || obj["sessionId"] != sessionID || obj["manifestDigest"] != digest {
		t.Errorf("gate object identity = %v", gate.last["object"])
	}

	evs, _, total, err := f.st.ListEvents(context.Background(), store.EventFilter{
		WorkspaceID: f.ws.ID, Type: store.EventArtifactPublished,
	})
	if err != nil || total != 1 || len(evs) != 1 {
		t.Fatalf("artifact.published events total=%d err=%v", total, err)
	}
	var data map[string]any
	if err := json.Unmarshal(evs[0].Data, &data); err != nil {
		t.Fatal(err)
	}
	if data["artifactId"] != "art-1" || data["versionId"] != "ver-"+sessionID ||
		data["policyState"] != "clear" || data["policyPending"] != false {
		t.Errorf("event data = %v", data)
	}
	var outcome string
	if err := f.st.Pool.QueryRow(context.Background(), `
		select outcome from events.audit_log
		 where workspace_id=$1::uuid and action='artifact.publish'
		 order by id desc limit 1`, f.ws.ID).Scan(&outcome); err != nil {
		t.Fatal(err)
	}
	if outcome != "success" {
		t.Errorf("audit outcome = %q, want success", outcome)
	}

	// Same key + body replays the stored response with no second commit.
	w2 := gapDoReq(t, f, http.MethodPost, path, body, f.admin, map[string]string{"Idempotency-Key": idem})
	if w2.Code != http.StatusCreated {
		t.Fatalf("replay status %d: %s", w2.Code, w2.Body.String())
	}
	firstBody, replayBody := iamJSON(t, w), iamJSON(t, w2)
	if !reflect.DeepEqual(firstBody, replayBody) {
		t.Errorf("replay body differs:\nfirst: %v\nreplay: %v", firstBody, replayBody)
	}
	reg.mu.Lock()
	if reg.commitCalls != 1 || reg.putCalls != 1 {
		t.Errorf("replay repeated side effects: commits=%d puts=%d", reg.commitCalls, reg.putCalls)
	}
	reg.mu.Unlock()
	evs, _, total, _ = f.st.ListEvents(context.Background(), store.EventFilter{
		WorkspaceID: f.ws.ID, Type: store.EventArtifactPublished,
	})
	if total != 1 || len(evs) != 1 {
		t.Errorf("replay emitted extra event: total=%d", total)
	}

	// Same key with a different body is rejected.
	other := fmt.Sprintf(`{"type":"agent","stagingRef":"%s#%s","expectedVersion":"1.2.3","labels":{"team":"other"}}`, sessionID, digest)
	w3 := gapDoReq(t, f, http.MethodPost, path, other, f.admin, map[string]string{"Idempotency-Key": idem})
	if w3.Code != http.StatusUnprocessableEntity || !strings.HasSuffix(gapProblemType(t, w3), "idempotency-key-reuse") {
		t.Errorf("key reuse status=%d type=%s", w3.Code, gapProblemType(t, w3))
	}
}

func TestPublishOrchestrationRefusalsAndGateUnavailable(t *testing.T) {
	sessionID := store.UUIDv7()
	digest := "sha256:" + strings.Repeat("b", 64)
	validBody := fmt.Sprintf(`{"type":"agent","stagingRef":"%s","expectedVersion":"1.2.3"}`, sessionID)

	t.Run("validation", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		cases := []struct {
			name string
			body string
			code int
			slug string
		}{
			{"malformed json", `{`, http.StatusBadRequest, "validation-failed"},
			{"bad type", fmt.Sprintf(`{"type":"bogus","stagingRef":"%s"}`, sessionID), http.StatusBadRequest, "validation-failed"},
			{"bad staging ref", `{"type":"agent","stagingRef":"not-a-uuid"}`, http.StatusUnprocessableEntity, "validation-failed"},
			{"bad digest", fmt.Sprintf(`{"type":"agent","stagingRef":"%s#not-a-digest"}`, sessionID), http.StatusUnprocessableEntity, "validation-failed"},
			{"bad label", fmt.Sprintf(`{"type":"agent","stagingRef":"%s","labels":{"":"x"}}`, sessionID), http.StatusBadRequest, "validation-failed"},
		}
		for _, tc := range cases {
			w := gapDoReq(t, f, http.MethodPost, path, tc.body, f.admin, nil)
			if w.Code != tc.code || !strings.HasSuffix(gapProblemType(t, w), tc.slug) {
				t.Errorf("%s: status=%d type=%s, want %d %s", tc.name, w.Code, gapProblemType(t, w), tc.code, tc.slug)
			}
		}
		reg.mu.Lock()
		if reg.commitCalls != 0 {
			t.Errorf("invalid requests reached commit: %d", reg.commitCalls)
		}
		reg.mu.Unlock()
	})

	t.Run("expected version conflict", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		w := gapDoReq(t, f, http.MethodPost, path,
			fmt.Sprintf(`{"type":"agent","stagingRef":"%s","expectedVersion":"9.9.9"}`, sessionID), f.admin, nil)
		if w.Code != http.StatusConflict || !strings.HasSuffix(gapProblemType(t, w), "conflict") {
			t.Errorf("version conflict: %d %s", w.Code, w.Body.String())
		}
		if reg.commitCalls != 0 {
			t.Errorf("version conflict committed")
		}
	})

	t.Run("session not validated", func(t *testing.T) {
		reg := &gapPublishRegistryState{scenario: "unvalidated"}
		gate := &gapPublishGateState{}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		w := gapDoReq(t, f, http.MethodPost, path, validBody, f.admin, nil)
		if w.Code != http.StatusUnprocessableEntity || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
			t.Errorf("unvalidated session: %d %s", w.Code, w.Body.String())
		}
		if reg.commitCalls != 0 {
			t.Errorf("unvalidated session committed")
		}
	})

	t.Run("gate deny skips commit", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{mode: "deny"}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		w := gapDoReq(t, f, http.MethodPost, path, validBody, f.admin, nil)
		if w.Code != http.StatusUnprocessableEntity || !strings.HasSuffix(gapProblemType(t, w), "policy-denied") {
			t.Fatalf("gate deny: %d %s", w.Code, w.Body.String())
		}
		var problem struct {
			RuleIDs []string `json:"ruleIds"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &problem)
		if len(problem.RuleIDs) != 1 || problem.RuleIDs[0] != "gate.publish.signed" {
			t.Errorf("ruleIds = %v", problem.RuleIDs)
		}
		if reg.commitCalls != 0 {
			t.Errorf("denied publish reached commit")
		}
		if _, _, total, _ := f.st.ListEvents(context.Background(), store.EventFilter{
			WorkspaceID: f.ws.ID, Type: store.EventArtifactPublished,
		}); total != 0 {
			t.Errorf("denied publish emitted artifact event total=%d", total)
		}
	})

	t.Run("gate unavailable marks policy pending", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{mode: "down"}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		w := gapDoReq(t, f, http.MethodPost, path,
			fmt.Sprintf(`{"type":"agent","stagingRef":"%s#%s"}`, sessionID, digest), f.admin, nil)
		if w.Code != http.StatusCreated {
			t.Fatalf("gate down publish: %d %s", w.Code, w.Body.String())
		}
		out := iamJSON(t, w)
		if out["policyPending"] != true || out["policyState"] != "pending" {
			t.Errorf("policy pending response = %v", out)
		}
		if _, ok := out["decisionId"]; ok {
			t.Errorf("decisionId present with gate down: %v", out)
		}
		reg.mu.Lock()
		if reg.commitCalls != 1 || reg.commitBody["policyPending"] != true {
			t.Errorf("commit policyPending = %v calls=%d", reg.commitBody, reg.commitCalls)
		}
		reg.mu.Unlock()
	})

	t.Run("gate unavailable fail closed", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{mode: "down"}
		f := newGapPublishFixture(t, reg, gate)
		wsPath := "/v1/workspaces/" + f.ws.Name
		pw := gapDoReq(t, f, http.MethodPatch, wsPath, `{"settings":{"publish":{"fail-closed":true}}}`, f.admin, nil)
		if pw.Code != http.StatusOK {
			t.Fatalf("set fail-closed: %d %s", pw.Code, pw.Body.String())
		}
		w := gapDoReq(t, f, http.MethodPost, wsPath+"/publishes", validBody, f.admin, nil)
		if w.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, w), "policy-precheck-unavailable") {
			t.Errorf("fail closed: %d %s", w.Code, w.Body.String())
		}
		if reg.commitCalls != 0 {
			t.Errorf("fail-closed publish reached commit")
		}
	})

	t.Run("registry errors mapped", func(t *testing.T) {
		for _, tc := range []struct {
			scenario string
			status   int
			slug     string
		}{
			{"get404", http.StatusNotFound, "not-found"},
			{"get503", http.StatusServiceUnavailable, "registry-unavailable"},
			{"commit409", http.StatusConflict, "conflict"},
			{"commit503", http.StatusServiceUnavailable, "registry-unavailable"},
		} {
			reg := &gapPublishRegistryState{scenario: tc.scenario}
			gate := &gapPublishGateState{}
			f := newGapPublishFixture(t, reg, gate)
			path := "/v1/workspaces/" + f.ws.Name + "/publishes"
			w := gapDoReq(t, f, http.MethodPost, path, validBody, f.admin, nil)
			if w.Code != tc.status || !strings.HasSuffix(gapProblemType(t, w), tc.slug) {
				t.Errorf("%s: status=%d body=%s, want %d %s", tc.scenario, w.Code, w.Body.String(), tc.status, tc.slug)
			}
		}
	})
}

// --- webhooks HTTP ---------------------------------------------------------

func TestWebhookCreateSchemaVersionsValidation(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	base := "/v1/workspaces/" + f.ws.Name + "/webhook_subscriptions"

	w := gapDoReq(t, f, http.MethodPost, base,
		`{"endpointUrl":"https://93.184.216.34/hook","eventTypes":["io.weftplane.workspace.updated"],"schemaVersions":[]}`,
		f.admin, nil)
	if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
		t.Fatalf("explicit empty schemaVersions: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "schemaVersions") {
		t.Errorf("rejection detail missing schemaVersions: %s", w.Body.String())
	}

	w = gapDoReq(t, f, http.MethodPost, base,
		`{"endpointUrl":"https://93.184.216.34/hook","eventTypes":["io.weftplane.workspace.updated"]}`,
		f.admin, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("omitted schemaVersions: %d %s", w.Code, w.Body.String())
	}
	out := iamJSON(t, w)
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("create missing id: %v", out)
	}
	versions, ok := out["schemaVersions"].([]any)
	if !ok || len(versions) != 1 || versions[0] != float64(1) {
		t.Errorf("response schemaVersions = %v, want [1]", out["schemaVersions"])
	}
	var stored string
	if err := f.st.Pool.QueryRow(ctx,
		`select schema_versions::text from events.webhook_subscriptions where id=$1::uuid`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "{1}" {
		t.Errorf("stored schema_versions = %q, want {1}", stored)
	}
}

func TestWebhookHTTPCRUDRotateTestAndQuota(t *testing.T) {
	f := newIAMFixture(t, []byte(`{"maxWebhookSubscriptions":1}`))
	ctx := context.Background()
	base := "/v1/workspaces/" + f.ws.Name + "/webhook_subscriptions"

	for _, tc := range []struct {
		name string
		body string
		code int
	}{
		{"missing eventTypes", `{"endpointUrl":"https://93.184.216.34/hook"}`, http.StatusBadRequest},
		{"bad filters", `{"endpointUrl":"https://93.184.216.34/hook","eventTypes":[""]}`, http.StatusBadRequest},
		{"private endpoint", `{"endpointUrl":"https://127.0.0.1/hook","eventTypes":[]}`, http.StatusUnprocessableEntity},
		{"http endpoint", `{"endpointUrl":"http://93.184.216.34/hook","eventTypes":[]}`, http.StatusUnprocessableEntity},
		{"userinfo endpoint", `{"endpointUrl":"https://u:p@93.184.216.34/hook","eventTypes":[]}`, http.StatusUnprocessableEntity},
		{"metadata endpoint", `{"endpointUrl":"https://169.254.169.254/latest","eventTypes":[]}`, http.StatusUnprocessableEntity},
	} {
		w := gapDoReq(t, f, http.MethodPost, base, tc.body, f.admin, nil)
		if w.Code != tc.code {
			t.Errorf("%s: status=%d want %d: %s", tc.name, w.Code, tc.code, w.Body.String())
		}
	}

	create := `{"endpointUrl":"https://93.184.216.34/hook","description":"first","eventTypes":["io.weftplane.workspace.updated"],"eventTypesPrefix":["io.weftplane."],"schemaVersions":[1]}`
	w := gapDoReq(t, f, http.MethodPost, base, create, f.admin, map[string]string{"Idempotency-Key": "wh-" + store.UUIDv7()})
	if w.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", w.Code, w.Body.String())
	}
	created := iamJSON(t, w)
	id, _ := created["id"].(string)
	secret, _ := created["secret"].(string)
	if id == "" || secret == "" || created["status"] != "pending_handshake" {
		t.Fatalf("create response = %v", created)
	}
	// Secret is write-only: detail and list omit it and the DB holds ciphertext.
	for _, path := range []string{base + "/" + id, base} {
		wg := gapDoReq(t, f, http.MethodGet, path, "", f.admin, nil)
		if wg.Code != http.StatusOK {
			t.Fatalf("get %s: %d %s", path, wg.Code, wg.Body.String())
		}
		if strings.Contains(wg.Body.String(), secret) || strings.Contains(wg.Body.String(), `"secret"`) {
			t.Errorf("GET %s leaked secret: %s", path, wg.Body.String())
		}
	}
	var cipher []byte
	if err := f.st.Pool.QueryRow(ctx, `select secret_ciphertext from events.webhook_subscriptions where id=$1::uuid`, id).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	if len(cipher) == 0 || strings.Contains(string(cipher), secret) {
		t.Errorf("stored secret ciphertext invalid len=%d", len(cipher))
	}

	// Quota: one subscription already exists.
	if wq := gapDoReq(t, f, http.MethodPost, base, create, f.admin, nil); wq.Code != http.StatusForbidden ||
		!strings.HasSuffix(gapProblemType(t, wq), "quota-exceeded") {
		t.Errorf("quota second create: %d %s", wq.Code, wq.Body.String())
	}

	// Pending subscription cannot be activated without a handshake.
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"active"}`, f.admin, nil); wp.Code != http.StatusConflict {
		t.Errorf("activate pending: %d %s", wp.Code, wp.Body.String())
	}
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{}`, f.admin, nil); wp.Code != http.StatusBadRequest {
		t.Errorf("empty patch: %d", wp.Code)
	}
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"bogus"}`, f.admin, nil); wp.Code != http.StatusBadRequest {
		t.Errorf("bad status patch: %d", wp.Code)
	}

	// Rotate issues a new secret and retains a secondary.
	wr := gapDoReq(t, f, http.MethodPost, base+"/"+id+":rotate", "", f.admin, map[string]string{"Idempotency-Key": "rot-" + store.UUIDv7()})
	if wr.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", wr.Code, wr.Body.String())
	}
	rotated := iamJSON(t, wr)
	newSecret, _ := rotated["secret"].(string)
	if newSecret == "" || newSecret == secret || rotated["secondaryExpiresAt"] == nil {
		t.Errorf("rotate response = %v", rotated)
	}
	var secondary []byte
	if err := f.st.Pool.QueryRow(ctx, `select coalesce(secondary_secret_ciphertext, ''::bytea) from events.webhook_subscriptions where id=$1::uuid`, id).Scan(&secondary); err != nil {
		t.Fatal(err)
	}
	if len(secondary) == 0 {
		t.Error("rotate did not retain secondary ciphertext")
	}

	// URL change resets to pending_handshake.
	wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"endpointUrl":"https://93.184.216.34/hook2"}`, f.admin, nil)
	if wp.Code != http.StatusOK || iamJSON(t, wp)["status"] != "pending_handshake" {
		t.Fatalf("url patch: %d %s", wp.Code, wp.Body.String())
	}
	if wt := gapDoReq(t, f, http.MethodPost, base+"/"+id+":test", "", f.admin, nil); wt.Code != http.StatusConflict {
		t.Errorf("test pending: %d %s", wt.Code, wt.Body.String())
	}
	// Promote to active directly (handshake worker path covered in unit/store tests).
	if _, err := f.st.Pool.Exec(ctx, `update events.webhook_subscriptions set status='active', disabled_reason='' where id=$1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	wt := gapDoReq(t, f, http.MethodPost, base+"/"+id+":test", "", f.admin, nil)
	if wt.Code != http.StatusAccepted {
		t.Fatalf("test active: %d %s", wt.Code, wt.Body.String())
	}
	testOut := iamJSON(t, wt)
	eventID, _ := testOut["eventId"].(string)
	if !isUUID(eventID) || testOut["status"] != "queued" {
		t.Errorf("test response = %v", testOut)
	}
	var deliveries int
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*) from events.webhook_deliveries
		 where subscription_id=$1::uuid and event_id=$2 and status='pending'`, id, eventID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Errorf("test delivery rows = %d, want 1", deliveries)
	}

	// Platform scope: workspace admin is refused; platform admin manages the
	// platform-wide collection.
	if wf := gapDoReq(t, f, http.MethodGet, "/v1/platform/webhook_subscriptions", "", f.admin, nil); wf.Code != http.StatusForbidden {
		t.Errorf("workspace admin platform list: %d %s", wf.Code, wf.Body.String())
	}
	pcreate := `{"endpointUrl":"https://93.184.216.34/platform","eventTypes":["io.weftplane.artifact.published"]}`
	wp = gapDoReq(t, f, http.MethodPost, "/v1/platform/webhook_subscriptions", pcreate, f.pa, nil)
	if wp.Code != http.StatusCreated {
		t.Fatalf("platform create: %d %s", wp.Code, wp.Body.String())
	}
	pout := iamJSON(t, wp)
	pid, _ := pout["id"].(string)
	if pid == "" {
		t.Fatalf("platform create missing id: %v", pout)
	}
	wl := gapDoReq(t, f, http.MethodGet, "/v1/platform/webhook_subscriptions", "", f.pa, nil)
	if wl.Code != http.StatusOK {
		t.Fatalf("platform list: %d %s", wl.Code, wl.Body.String())
	}
	if !strings.Contains(wl.Body.String(), pid) {
		t.Errorf("platform list missing %s", pid)
	}
	if wd := gapDoReq(t, f, http.MethodDelete, "/v1/platform/webhook_subscriptions/"+pid, "", f.pa, nil); wd.Code != http.StatusNoContent {
		t.Errorf("platform delete: %d %s", wd.Code, wd.Body.String())
	}

	// Delete workspace subscription; second delete is 404.
	if wd := gapDoReq(t, f, http.MethodDelete, base+"/"+id, "", f.admin, nil); wd.Code != http.StatusNoContent {
		t.Fatalf("delete webhook: %d %s", wd.Code, wd.Body.String())
	}
	if wg := gapDoReq(t, f, http.MethodGet, base+"/"+id, "", f.admin, nil); wg.Code != http.StatusNotFound {
		t.Errorf("get deleted: %d %s", wg.Code, wg.Body.String())
	}
}

func TestWebhookWorkerAutoPausesDisallowedEndpoint(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	base := "/v1/workspaces/" + f.ws.Name + "/webhook_subscriptions"
	w := gapDoReq(t, f, http.MethodPost, base,
		`{"endpointUrl":"https://93.184.216.34/hook","eventTypes":["io.weftplane.workspace.updated"]}`, f.admin, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", w.Code, w.Body.String())
	}
	id := iamJSON(t, w)["id"].(string)
	// Point the active subscription at a disallowed address (no network egress).
	if _, err := f.st.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set status='active', endpoint_url='https://127.0.0.1/hook' where id=$1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	// Isolate the shared test database: pause unrelated subscriptions and
	// settle their pending deliveries so the worker touches only this row.
	if _, err := f.st.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set status='paused', disabled_reason='test cleanup'
		 where id <> $1::uuid and status <> 'paused'`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool.Exec(ctx, `
		update events.webhook_deliveries
		   set status='dead', last_error='test isolation'
		 where subscription_id <> $1::uuid and status='pending'`, id); err != nil {
		t.Fatal(err)
	}
	if wt := gapDoReq(t, f, http.MethodPost, base+"/"+id+":test", "", f.admin, nil); wt.Code != http.StatusAccepted {
		t.Fatalf("test queue: %d %s", wt.Code, wt.Body.String())
	}
	f.s.ProcessWebhooksOnce(ctx)

	var deliveryStatus, lastError, subStatus string
	if err := f.st.Pool.QueryRow(ctx, `
		select status, last_error, (select status from events.webhook_subscriptions where id=$1::uuid)
		  from events.webhook_deliveries
		 where subscription_id=$1::uuid
		 order by created_at desc limit 1`, id).Scan(&deliveryStatus, &lastError, &subStatus); err != nil {
		t.Fatal(err)
	}
	if deliveryStatus != "dead" || !strings.Contains(lastError, "disallowed") {
		t.Errorf("delivery status=%q lastError=%q", deliveryStatus, lastError)
	}
	if subStatus != "auto_paused" {
		t.Errorf("subscription status = %q, want auto_paused", subStatus)
	}
	var audits int
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log
		 where workspace_id=$1::uuid and action='webhook.endpoint_rejected'`, f.ws.ID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Errorf("webhook.endpoint_rejected audit rows = %d, want 1", audits)
	}
}

// --- quotas ----------------------------------------------------------------

func TestQuotaReleasesWebhooksAndClusters(t *testing.T) {
	t.Run("maxReleases", func(t *testing.T) {
		f := newF4Server(t)
		ctx := context.Background()
		if _, err := f.s.st.Pool.Exec(ctx, `
			update iam.workspaces set quota='{"maxReleases":1}'::jsonb where id=$1::uuid`, f.ws.ID); err != nil {
			t.Fatal(err)
		}
		mkReq := func(name string) *http.Request {
			body, _ := json.Marshal(map[string]any{
				"project": f.proj.Name, "name": name,
				"artifact": map[string]any{"type": "agent", "name": "sre", "version": "1.2.3"},
				"target":   map[string]any{"replicas": 1},
			})
			r := httptest.NewRequest(http.MethodPost, "/v1/workspaces/"+f.ws.Name+"/releases", strings.NewReader(string(body)))
			r.SetPathValue("workspace", f.ws.Name)
			return r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{Type: rbac.SubjectUser, ID: f.userID}))
		}
		w := httptest.NewRecorder()
		f.s.handleReleaseCreate(w, mkReq("rel-a"))
		if w.Code != http.StatusCreated {
			t.Fatalf("first release: %d %s", w.Code, w.Body.String())
		}
		w = httptest.NewRecorder()
		f.s.handleReleaseCreate(w, mkReq("rel-b"))
		if w.Code != http.StatusForbidden || !strings.HasSuffix(gapProblemType(t, w), "quota-exceeded") {
			t.Errorf("second release: %d %s", w.Code, w.Body.String())
		}
		if _, err := f.s.gateway.GetRelease(ctx, f.proj.Namespace, "rel-b"); err == nil {
			t.Error("quota-denied release CR was written")
		}
	})

	t.Run("maxWebhookSubscriptions", func(t *testing.T) {
		f := newIAMFixture(t, []byte(`{"maxWebhookSubscriptions":0}`))
		base := "/v1/workspaces/" + f.ws.Name + "/webhook_subscriptions"
		w := gapDoReq(t, f, http.MethodPost, base,
			`{"endpointUrl":"https://93.184.216.34/hook","eventTypes":[]}`, f.admin, nil)
		if w.Code != http.StatusForbidden || !strings.HasSuffix(gapProblemType(t, w), "quota-exceeded") {
			t.Errorf("maxWebhookSubscriptions=0: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("maxClusters", func(t *testing.T) {
		f := newIAMFixture(t, []byte(`{"maxClusters":0}`))
		name := uniqueName("gap-cluster")
		w := gapDoReq(t, f, http.MethodPost, "/v1/clusters?workspace="+f.ws.Name,
			`{"name":"`+name+`"}`, f.pa, nil)
		if w.Code != http.StatusForbidden || !strings.HasSuffix(gapProblemType(t, w), "quota-exceeded") {
			t.Errorf("maxClusters=0: %d %s", w.Code, w.Body.String())
		}
	})
}

// --- logs streaming --------------------------------------------------------

func newGapLogFixture(t *testing.T) (*iamFixture, *fakeLogSource, store.Project, string) {
	t.Helper()
	f := newIAMFixture(t, nil)
	f.s.deny = NewSidDenylist(f.st, time.Second)
	f.s.logHub = newLogHub()
	f.s.streams = ratelimit.NewStreams()
	src := newFakeLogSource()
	f.s.logSource = src
	f.s.logSourceMode = "direct"

	proj := iamMakeProject(f, t, uniqueName("log-proj"))
	ns, _ := proj["namespace"].(string)
	relName := uniqueName("log-rel")
	cl := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	f.s.gateway = NewGateway(cl)
	rel := &kube.AgentRelease{
		ObjectMeta: metav1.ObjectMeta{
			Name: relName, Namespace: ns, UID: types.UID(store.UUIDv7()),
		},
		Spec: kube.AgentReleaseSpec{
			Artifact: kube.ArtifactRef{Repository: "ghcr.io/acme/agents/log", Digest: "sha256:" + strings.Repeat("d", 64)},
		},
	}
	if err := f.s.gateway.CreateRelease(context.Background(), rel); err != nil {
		t.Fatalf("create release CR: %v", err)
	}
	return f, src, store.Project{Name: proj["name"].(string), Namespace: ns, ID: proj["id"].(string)}, relName
}

func gapLogsPath(f *iamFixture, p store.Project, relName string) string {
	return "/v1/workspaces/" + f.ws.Name + "/releases/" + p.Namespace + "/" + relName + "/logs"
}

func TestLogsTicketSSEReplayAndProxyUnavailable(t *testing.T) {
	f, src, proj, relName := newGapLogFixture(t)
	base := gapLogsPath(f, proj, relName)

	// Ticket creation requires logs.read and returns the one-time ticket.
	w := gapDoReq(t, f, http.MethodPost, base+"/ticket", "", f.admin, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create ticket: %d %s", w.Code, w.Body.String())
	}
	ticketOut := iamJSON(t, w)
	ticket, _ := ticketOut["ticket"].(string)
	if !strings.HasPrefix(ticket, "wfp_log_") || ticketOut["ttlSeconds"].(float64) != 30 {
		t.Errorf("ticket response = %v", ticketOut)
	}

	// No principal is rejected; principals without Accept are 406.
	w = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, base, nil)
	f.handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated GET: %d %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodGet, base, "", f.admin, nil)
	if w.Code != http.StatusNotAcceptable {
		t.Errorf("GET without Accept: %d %s", w.Code, w.Body.String())
	}

	// Emit two lines and end the source; SSE returns them then status ended.
	src.emit(LogChunk{Time: time.Unix(1700000000, 0).UTC(), Line: "alpha\n"})
	src.emit(LogChunk{Time: time.Unix(1700000001, 0).UTC(), Line: "beta\n"})
	src.close()

	srv := newGapTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{
			Type: rbac.SubjectUser, ID: f.admin,
		}))
		f.handler.ServeHTTP(w, r)
	}))

	readSSE := func(lastID string) (int, string, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+base, nil)
		req.Header.Set("Accept", "text/event-stream")
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("SSE request: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("SSE read: %v", err)
		}
		return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
	}

	code, ctype, body := readSSE("")
	if code != http.StatusOK || !strings.HasPrefix(ctype, "text/event-stream") {
		t.Fatalf("SSE status=%d ctype=%q", code, ctype)
	}
	if !strings.Contains(body, "id: 1\nevent: log\n") || !strings.Contains(body, `"line":"alpha"`) ||
		!strings.Contains(body, "id: 2\nevent: log\n") || !strings.Contains(body, `"line":"beta"`) ||
		!strings.Contains(body, "event: status\n") || !strings.Contains(body, `"state":"ended"`) {
		t.Errorf("SSE body missing events: %s", body)
	}

	// Resume from the ring buffer with Last-Event-ID replays only later entries.
	code, _, body = readSSE("1")
	if code != http.StatusOK || !strings.Contains(body, "id: 2") || strings.Contains(body, "id: 1") ||
		!strings.Contains(body, `"state":"ended"`) {
		t.Errorf("SSE replay body = %s", body)
	}

	// A resume cursor older than the surviving ring reports resync.
	// Separate fixture with enough buffered bytes to evict entries 1 and 2.
	f2, src2, proj2, rel2 := newGapLogFixture(t)
	src2.emit(LogChunk{Time: time.Now(), Line: strings.Repeat("x", 70*1024)})
	src2.emit(LogChunk{Time: time.Now(), Line: strings.Repeat("w", 70*1024)})
	src2.emit(LogChunk{Time: time.Now(), Line: strings.Repeat("y", 70*1024)})
	src2.emit(LogChunk{Time: time.Now(), Line: strings.Repeat("z", 70*1024)})
	src2.emit(LogChunk{Time: time.Now(), Line: strings.Repeat("v", 70*1024)})
	src2.emit(LogChunk{Time: time.Now(), Line: "tail"})
	src2.close()
	srv2 := newGapTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, Principal{
			Type: rbac.SubjectUser, ID: f2.admin,
		}))
		f2.handler.ServeHTTP(w, r)
	}))
	base2 := gapLogsPath(f2, proj2, rel2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv2.URL+base2, nil)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := srv2.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv2.URL+base2, nil)
	req2.Header.Set("Accept", "text/event-stream")
	req2.Header.Set("Last-Event-ID", "1")
	resp2, err := srv2.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resyncBody, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(resyncBody), `"state":"resync"`) {
		t.Errorf("stale resume did not resync: %s", resyncBody)
	}

	// Proxy mode without a source answers 503 log-proxy-unavailable.
	f3, _, proj3, rel3 := newGapLogFixture(t)
	f3.s.logSource = nil
	f3.s.logSourceMode = "proxy"
	w = gapDoReq(t, f3, http.MethodGet, gapLogsPath(f3, proj3, rel3), "", f3.admin,
		map[string]string{"Accept": "text/event-stream"})
	if w.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, w), "log-proxy-unavailable") {
		t.Errorf("proxy mode: %d %s", w.Code, w.Body.String())
	}
}

func TestLogsWebSocketTicketSingleUse(t *testing.T) {
	f, src, proj, relName := newGapLogFixture(t)
	base := gapLogsPath(f, proj, relName)

	w := gapDoReq(t, f, http.MethodPost, base+"/ticket", "", f.admin, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("ticket: %d %s", w.Code, w.Body.String())
	}
	ticket := iamJSON(t, w)["ticket"].(string)

	src.emit(LogChunk{Time: time.Unix(1700000000, 0).UTC(), Line: "ws-line\n"})
	src.close()
	srv := newGapTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.handler.ServeHTTP(w, r)
	}))
	addr := srv.Listener.Addr().String()

	dialWS := func(query string) (string, *bufio.Reader, net.Conn) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		req := "GET " + base + query + " HTTP/1.1\r\n" +
			"Host: " + addr + "\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" +
			"Sec-WebSocket-Protocol: weftplane.logs\r\n\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read WS handshake: %v", err)
		}
		return resp.Status, br, conn
	}

	status, br, conn := dialWS("?ticket=" + ticket)
	if !strings.Contains(status, "101") {
		t.Fatalf("WS handshake status = %q", status)
	}
	var frames []string
	for i := 0; i < 8; i++ {
		_, opcode, payload, err := readServerWSFrame(br)
		if err != nil {
			break
		}
		if opcode == 0x8 {
			break
		}
		if opcode == 0x1 {
			frames = append(frames, string(payload))
		}
	}
	conn.Close()
	if len(frames) == 0 || !strings.Contains(frames[0], `"event":"log"`) ||
		!strings.Contains(frames[0], `"line":"ws-line"`) {
		t.Errorf("WS frames = %v", frames)
	}
	if len(frames) < 2 || !strings.Contains(strings.Join(frames, "\n"), `"state":"ended"`) {
		t.Errorf("WS missing ended status: %v", frames)
	}

	// Ticket is single-use.
	status2, _, conn2 := dialWS("?ticket=" + ticket)
	conn2.Close()
	if !strings.Contains(status2, "401") {
		t.Errorf("reused ticket status = %q, want 401", status2)
	}
	status3, _, conn3 := dialWS("")
	conn3.Close()
	if !strings.Contains(status3, "401") {
		t.Errorf("missing ticket status = %q, want 401", status3)
	}
}

// --- projections and events feed ------------------------------------------

func TestDisplayNameProjectionAndEventFeed(t *testing.T) {
	f := newIAMFixture(t, nil)
	wsBase := "/v1/workspaces/" + f.ws.Name

	// Workspace displayName PATCH.
	w := gapDoReq(t, f, http.MethodPatch, wsBase, `{"displayName":"Renamed WS"}`, f.admin, nil)
	if w.Code != http.StatusOK || iamJSON(t, w)["displayName"] != "Renamed WS" {
		t.Fatalf("workspace patch: %d %s", w.Code, w.Body.String())
	}
	w = gapDoReq(t, f, http.MethodGet, wsBase, "", f.admin, nil)
	if iamJSON(t, w)["displayName"] != "Renamed WS" {
		t.Errorf("workspace displayName not persisted: %s", w.Body.String())
	}
	tooLong := strings.Repeat("x", 129)
	if w := gapDoReq(t, f, http.MethodPatch, wsBase, `{"displayName":"`+tooLong+`"}`, f.admin, nil); w.Code != http.StatusBadRequest {
		t.Errorf("workspace long displayName: %d", w.Code)
	}

	// Project displayName on create and PATCH.
	pcreate := gapDoReq(t, f, http.MethodPost, wsBase+"/projects", `{"name":"proj-a","displayName":"My Project"}`, f.admin, nil)
	if pcreate.Code != http.StatusCreated || iamJSON(t, pcreate)["displayName"] != "My Project" {
		t.Fatalf("project create: %d %s", pcreate.Code, pcreate.Body.String())
	}
	if w := gapDoReq(t, f, http.MethodPatch, wsBase+"/projects/proj-a", `{"displayName":"Renamed Project"}`, f.admin, nil); w.Code != http.StatusOK || iamJSON(t, w)["displayName"] != "Renamed Project" {
		t.Fatalf("project patch: %d %s", w.Code, w.Body.String())
	}
	if w := gapDoReq(t, f, http.MethodPatch, wsBase+"/projects/proj-a", `{"displayName":"   "}`, f.admin, nil); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("blank project displayName: %d %s", w.Code, w.Body.String())
	}
	if w := gapDoReq(t, f, http.MethodPatch, wsBase+"/projects/proj-a", `{}`, f.admin, nil); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("empty project patch: %d %s", w.Code, w.Body.String())
	}

	// Workspace event feed with filters, fields projection and cursor errors.
	eventsBase := wsBase + "/events"
	w = gapDoReq(t, f, http.MethodGet, eventsBase+"?type=io.weftplane.workspace.updated", "", f.admin, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("events feed: %d %s", w.Code, w.Body.String())
	}
	items := iamItems(t, w)
	if len(items) != 1 || items[0]["type"] != store.EventWorkspaceUpdated {
		t.Errorf("type filter items = %v", items)
	}
	w = gapDoReq(t, f, http.MethodGet, eventsBase+"?prefix=io.weftplane.&fields=id,type", "", f.admin, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("events prefix+fields: %d %s", w.Code, w.Body.String())
	}
	items = iamItems(t, w)
	if len(items) < 2 {
		t.Errorf("prefix items = %v", items)
	}
	for _, it := range items {
		if _, ok := it["id"]; !ok {
			t.Errorf("projection missing id: %v", it)
		}
		if _, ok := it["data"]; ok {
			t.Errorf("projection leaked data: %v", it)
		}
		if len(it) != 2 {
			t.Errorf("projection fields = %v", it)
		}
	}
	if w := gapDoReq(t, f, http.MethodGet, eventsBase+"?cursor=not-a-cursor", "", f.admin, nil); w.Code != http.StatusBadRequest ||
		!strings.HasSuffix(gapProblemType(t, w), "invalid-cursor") {
		t.Errorf("invalid cursor: %d %s", w.Code, w.Body.String())
	}
	if w := gapDoReq(t, f, http.MethodGet, eventsBase+"?since=not-a-time", "", f.admin, nil); w.Code != http.StatusBadRequest {
		t.Errorf("invalid since: %d %s", w.Code, w.Body.String())
	}

	// Platform events require a platform-scoped events.read grant.
	if w := gapDoReq(t, f, http.MethodGet, "/v1/events", "", f.admin, nil); w.Code != http.StatusForbidden {
		t.Errorf("workspace admin platform events: %d %s", w.Code, w.Body.String())
	}
	if w := gapDoReq(t, f, http.MethodGet, "/v1/events", "", f.pa, nil); w.Code != http.StatusOK {
		t.Errorf("platform admin platform events: %d %s", w.Code, w.Body.String())
	}
}
