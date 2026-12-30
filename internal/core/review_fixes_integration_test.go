package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/store"
)

func reviewWebhookRow(t *testing.T, st *store.Store, id string) (status string, completedAt *time.Time, endpoint string, url string) {
	t.Helper()
	if err := st.Pool.QueryRow(context.Background(), `
		select status, handshake_completed_at, handshake_endpoint_url, endpoint_url
		  from events.webhook_subscriptions where id=$1::uuid`, id).
		Scan(&status, &completedAt, &endpoint, &url); err != nil {
		t.Fatalf("webhook row %s: %v", id, err)
	}
	return
}

func TestReviewWebhookHandshakeTransitionsAndProof(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	base := "/v1/workspaces/" + f.ws.Name + "/webhook_subscriptions"
	create := `{"endpointUrl":"https://93.184.216.34/hook","eventTypes":["io.weftplane.workspace.updated"]}`
	w := gapDoReq(t, f, http.MethodPost, base, create, f.admin, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", w.Code, w.Body.String())
	}
	created := iamJSON(t, w)
	id, _ := created["id"].(string)
	if id == "" || created["status"] != "pending_handshake" {
		t.Fatalf("created webhook = %v", created)
	}
	if _, ok := created["handshakeCompletedAt"]; ok {
		t.Errorf("handshake proof leaked in response: %v", created)
	}

	// Pending cannot be guessed active through the API.
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"active"}`, f.admin, nil); wp.Code != http.StatusConflict {
		t.Errorf("pending->active status=%d, want 409: %s", wp.Code, wp.Body.String())
	}

	// A proof for a different endpoint cannot activate the subscription.
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/other"); err != nil || ok {
		t.Errorf("wrong-endpoint CompleteWebhookHandshake = %v,%v, want false,nil", ok, err)
	}
	if status, _, _, _ := reviewWebhookRow(t, f.st, id); status != "pending_handshake" {
		t.Errorf("status after wrong-endpoint proof = %q", status)
	}
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/hook"); err != nil || !ok {
		t.Fatalf("matching CompleteWebhookHandshake = %v,%v, want true,nil", ok, err)
	}
	status, completedAt, proofURL, _ := reviewWebhookRow(t, f.st, id)
	if status != "active" || completedAt == nil || proofURL != "https://93.184.216.34/hook" {
		t.Fatalf("after handshake: status=%q proofAt=%v proofURL=%q", status, completedAt, proofURL)
	}
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/hook"); err != nil || ok {
		t.Errorf("repeat CompleteWebhookHandshake = %v,%v, want false,nil", ok, err)
	}

	// A proven active subscription may assert active again without a new
	// handshake; pausing clears the durable proof.
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"active"}`, f.admin, nil); wp.Code != http.StatusOK ||
		iamJSON(t, wp)["status"] != "active" {
		t.Errorf("active->active: %d %s", wp.Code, wp.Body.String())
	}
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"paused"}`, f.admin, nil); wp.Code != http.StatusOK ||
		iamJSON(t, wp)["status"] != "paused" {
		t.Fatalf("pause: %d %s", wp.Code, wp.Body.String())
	}
	status, completedAt, proofURL, _ = reviewWebhookRow(t, f.st, id)
	if status != "paused" || completedAt != nil || proofURL != "" {
		t.Errorf("pause did not clear proof: status=%q proofAt=%v proofURL=%q", status, completedAt, proofURL)
	}
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/hook"); err != nil || ok {
		t.Errorf("CompleteWebhookHandshake on paused = %v,%v, want false,nil", ok, err)
	}
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"active"}`, f.admin, nil); wp.Code != http.StatusOK ||
		iamJSON(t, wp)["status"] != "pending_handshake" {
		t.Fatalf("paused->active must re-enter pending: %d %s", wp.Code, wp.Body.String())
	}
	if status, _, _, _ := reviewWebhookRow(t, f.st, id); status != "pending_handshake" {
		t.Errorf("status after resume attempt = %q", status)
	}
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/hook"); err != nil || !ok {
		t.Fatalf("re-handshake = %v,%v, want true,nil", ok, err)
	}

	// URL and status in the same patch cannot bypass a fresh handshake.
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id,
		`{"endpointUrl":"https://93.184.216.34/hook2","status":"active"}`, f.admin, nil); wp.Code != http.StatusConflict {
		t.Errorf("url+active patch status=%d, want 409: %s", wp.Code, wp.Body.String())
	}
	status, _, _, endpoint := reviewWebhookRow(t, f.st, id)
	if status != "active" || endpoint != "https://93.184.216.34/hook" {
		t.Errorf("rejected url+active mutated row: status=%q endpoint=%q", status, endpoint)
	}

	// URL change resets to pending and clears proof; only the new endpoint's
	// proof can activate it.
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id,
		`{"endpointUrl":"https://93.184.216.34/hook2"}`, f.admin, nil); wp.Code != http.StatusOK ||
		iamJSON(t, wp)["status"] != "pending_handshake" {
		t.Fatalf("url patch: %d %s", wp.Code, wp.Body.String())
	}
	status, completedAt, proofURL, endpoint = reviewWebhookRow(t, f.st, id)
	if status != "pending_handshake" || completedAt != nil || proofURL != "" || endpoint != "https://93.184.216.34/hook2" {
		t.Errorf("url change row: status=%q proofAt=%v proofURL=%q endpoint=%q", status, completedAt, proofURL, endpoint)
	}
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/hook"); err != nil || ok {
		t.Errorf("old endpoint proof after URL change = %v,%v, want false,nil", ok, err)
	}
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/hook2"); err != nil || !ok {
		t.Fatalf("new endpoint proof = %v,%v, want true,nil", ok, err)
	}

	// auto_paused resume also requires a fresh proof.
	if err := f.st.SetWebhookStatus(ctx, id, "auto_paused", "delivery failures"); err != nil {
		t.Fatalf("set auto_paused: %v", err)
	}
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"active"}`, f.admin, nil); wp.Code != http.StatusOK ||
		iamJSON(t, wp)["status"] != "pending_handshake" {
		t.Fatalf("auto_paused->active: %d %s", wp.Code, wp.Body.String())
	}
	if status, _, _, _ := reviewWebhookRow(t, f.st, id); status != "pending_handshake" {
		t.Errorf("auto_paused resume status = %q, want pending_handshake", status)
	}
	if ok, err := f.st.CompleteWebhookHandshake(ctx, id, "https://93.184.216.34/hook2"); err != nil || !ok {
		t.Fatalf("auto_paused re-handshake = %v,%v", ok, err)
	}

	// Legacy active rows without durable proof cannot be reasserted active.
	if _, err := f.st.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set handshake_completed_at = null, handshake_endpoint_url = '' where id=$1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	if wp := gapDoReq(t, f, http.MethodPatch, base+"/"+id, `{"status":"active"}`, f.admin, nil); wp.Code != http.StatusOK ||
		iamJSON(t, wp)["status"] != "pending_handshake" {
		t.Fatalf("legacy unproven active->active: %d %s", wp.Code, wp.Body.String())
	}
}

func TestReviewTombstoneRetriesAndBackfill(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()
	tombstones := &gapTombstoneServer{failNext: 2}
	reg := tombstoneRegistry(t, tombstones)
	s := &Server{st: st, registry: reg}

	ws := gapCreateWorkspace(t, st, nil)
	artifactID := "art-" + store.UUIDv7()
	versionID := "ver-" + store.UUIDv7()
	if _, err := st.EmitEvent(ctx, store.Event{
		Type: store.EventArtifactPublished, WorkspaceID: ws.ID,
		Data: json.RawMessage(`{"artifactId":"` + artifactID + `","versionId":"` + versionID + `"}`),
	}); err != nil {
		t.Fatalf("emit artifact event: %v", err)
	}
	if err := st.SoftDeleteWorkspace(ctx, ws.ID, &store.AuditEntry{ActorType: "user"}); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `update iam.workspaces set deleted_at = now() - interval '8 days' where id=$1::uuid`, ws.ID); err != nil {
		t.Fatal(err)
	}

	// First pass makes two failed attempts (per-workspace then aggregate
	// retry pass) and leaves the tombstone pending for later maintenance.
	s.FinalizeWorkspacesOnce(ctx)
	var status, lastErr string
	var attempts int
	if err := st.Pool.QueryRow(ctx, `
		select status, attempts, last_error from events.workspace_artifact_tombstones
		 where workspace_id=$1::uuid and artifact_id=$2 and version_id=$3`,
		ws.ID, artifactID, versionID).Scan(&status, &attempts, &lastErr); err != nil {
		t.Fatalf("tombstone row: %v", err)
	}
	if status != "pending" || attempts != 2 || lastErr == "" {
		t.Fatalf("after failed pass: status=%q attempts=%d lastErr=%q", status, attempts, lastErr)
	}
	if calls := tombstones.callsFor(ws.ID); len(calls) != 0 {
		t.Fatalf("failed attempts recorded as successful calls: %+v", calls)
	}

	// Next maintenance pass retries the pending row and acknowledges it.
	s.FinalizeWorkspacesOnce(ctx)
	if err := st.Pool.QueryRow(ctx, `
		select status, attempts, last_error from events.workspace_artifact_tombstones
		 where workspace_id=$1::uuid and artifact_id=$2 and version_id=$3`,
		ws.ID, artifactID, versionID).Scan(&status, &attempts, &lastErr); err != nil {
		t.Fatalf("tombstone row after retry: %v", err)
	}
	if status != "done" || attempts != 3 || lastErr != "" {
		t.Fatalf("after retry: status=%q attempts=%d lastErr=%q", status, attempts, lastErr)
	}
	calls := tombstones.callsFor(ws.ID)
	if len(calls) != 1 || calls[0].ArtifactID != artifactID || calls[0].VersionID != versionID {
		t.Fatalf("successful tombstone calls = %+v, want 1 for %s/%s", calls, artifactID, versionID)
	}
	s.FinalizeWorkspacesOnce(ctx)
	if got := len(tombstones.callsFor(ws.ID)); got != 1 {
		t.Errorf("done tombstone retried: calls=%d, want 1", got)
	}

	// Backfill: a workspace finalized before the durable queue existed (row
	// missing) is rediscovered from retained artifact.published events.
	tombstones2 := &gapTombstoneServer{}
	reg2 := tombstoneRegistry(t, tombstones2)
	s2 := &Server{st: st, registry: reg2}
	ws2 := gapCreateWorkspace(t, st, nil)
	artifact2 := "art-" + store.UUIDv7()
	version2 := "ver-" + store.UUIDv7()
	if _, err := st.EmitEvent(ctx, store.Event{
		Type: store.EventArtifactPublished, WorkspaceID: ws2.ID,
		Data: json.RawMessage(`{"artifactId":"` + artifact2 + `","versionId":"` + version2 + `"}`),
	}); err != nil {
		t.Fatalf("emit artifact event 2: %v", err)
	}
	if err := st.SoftDeleteWorkspace(ctx, ws2.ID, &store.AuditEntry{ActorType: "user"}); err != nil {
		t.Fatalf("soft delete 2: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `update iam.workspaces set deleted_at = now() - interval '8 days' where id=$1::uuid`, ws2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FinalizeWorkspace(ctx, ws2.ID, &store.AuditEntry{ActorType: "system"}); err != nil {
		t.Fatalf("direct finalize: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `delete from events.workspace_artifact_tombstones where workspace_id=$1::uuid`, ws2.ID); err != nil {
		t.Fatal(err)
	}
	s2.FinalizeWorkspacesOnce(ctx)
	calls2 := tombstones2.callsFor(ws2.ID)
	if len(calls2) != 1 || calls2[0].ArtifactID != artifact2 || calls2[0].VersionID != version2 {
		t.Fatalf("backfilled tombstone calls = %+v, want 1 for %s/%s", calls2, artifact2, version2)
	}
	if err := st.Pool.QueryRow(ctx, `
		select status, attempts from events.workspace_artifact_tombstones
		 where workspace_id=$1::uuid and artifact_id=$2 and version_id=$3`,
		ws2.ID, artifact2, version2).Scan(&status, &attempts); err != nil {
		t.Fatalf("backfilled row: %v", err)
	}
	if status != "done" || attempts != 1 {
		t.Errorf("backfilled row status=%q attempts=%d, want done/1", status, attempts)
	}
}

func TestReviewGateEventMirrorTransactional(t *testing.T) {
	f := newApprovalFixture(t)
	s := f.s
	wsID := f.ws1.ID
	id := store.UUIDv7()
	source := "weftplane://gate/review-mirror"
	typ := "io.weftplane.review.mirror"

	envelope := func(pad string) string {
		doc := map[string]any{
			"specversion":      "1.0",
			"id":               id,
			"source":           source,
			"type":             typ,
			"dataschema":       "https://weftplane.io/schemas/review/mirror.json",
			"wefteventversion": 1,
			"time":             "2026-12-28T00:00:00Z",
			"data":             map[string]any{"workspaceId": wsID, "pad": pad},
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// The mirror insert rejects data >256 KiB; the ingress row must roll back
	// so Gate's retry can redeliver both atomically.
	big := envelope(strings.Repeat("p", 300*1024))
	w := postEvent(t, s, "", "application/cloudevents+json", big)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("oversize mirror ingest status=%d, want 500: %s", w.Code, w.Body.String())
	}
	var gateRows, mirrorRows int
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.gate_events where id=$1 and source=$2`, id, source).Scan(&gateRows); err != nil {
		t.Fatal(err)
	}
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.events where source=$1 and type=$2 and workspace_id=$3::uuid`,
		source, typ, wsID).Scan(&mirrorRows); err != nil {
		t.Fatal(err)
	}
	if gateRows != 0 || mirrorRows != 0 {
		t.Fatalf("failed mirror left rows: gate=%d mirror=%d", gateRows, mirrorRows)
	}

	// Retrying the same id with valid data inserts both exactly once.
	small := envelope("ok")
	for i := 0; i < 2; i++ {
		if w := postEvent(t, s, "", "application/cloudevents+json", small); w.Code != http.StatusOK {
			t.Fatalf("retry %d status=%d: %s", i, w.Code, w.Body.String())
		}
	}
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.gate_events where id=$1 and source=$2`, id, source).Scan(&gateRows); err != nil {
		t.Fatal(err)
	}
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.events where source=$1 and type=$2 and workspace_id=$3::uuid`,
		source, typ, wsID).Scan(&mirrorRows); err != nil {
		t.Fatal(err)
	}
	if gateRows != 1 || mirrorRows != 1 {
		t.Errorf("after retry/dedupe rows gate=%d mirror=%d, want 1/1", gateRows, mirrorRows)
	}
}

func TestReviewLiteralPrefixFilters(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()
	ws := gapCreateWorkspace(t, st, nil)
	c, err := newWebhookCipher([]byte("gap-literal-prefix-key"))
	if err != nil {
		t.Fatal(err)
	}
	prefixes := []string{"io.weftplane.wild_", "io.weftplane.pct%", `io.weftplane.bs\`}
	sub, err := st.CreateWebhookSubscription(ctx, store.WebhookSubscription{
		WorkspaceID: ws.ID, EndpointURL: "https://93.184.216.34/literal",
		EventTypesPrefix: prefixes, Status: "active",
		SecretCiphertext: gapEncryptSecret(t, c, "literal-prefix-secret"),
	})
	if err != nil {
		t.Fatalf("create subscription: %v", err)
	}
	matching := []string{
		"io.weftplane.wild_a",
		"io.weftplane.pct%literal",
		`io.weftplane.bs\literal`,
	}
	nonMatching := []string{
		"io.weftplane.wildXa",
		"io.weftplane.pctABC",
		`io.weftplane.bsXliteral`,
	}
	base := time.Now().UTC().Truncate(time.Microsecond)
	i := 0
	for _, typ := range append(append([]string{}, matching...), nonMatching...) {
		if _, err := st.EmitEvent(ctx, store.Event{
			Type: typ, WorkspaceID: ws.ID, Time: base.Add(time.Duration(i) * time.Second),
			Data: json.RawMessage(`{}`),
		}); err != nil {
			t.Fatalf("emit %s: %v", typ, err)
		}
		i++
	}

	rows, err := st.Pool.Query(ctx, `
		select e.type from events.webhook_deliveries d
		  join events.events e on e.id = d.event_id
		 where d.subscription_id = $1::uuid order by e.type`, sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	var delivered []string
	for rows.Next() {
		var typ string
		if err := rows.Scan(&typ); err != nil {
			t.Fatal(err)
		}
		delivered = append(delivered, typ)
	}
	rows.Close()
	if len(delivered) != len(matching) {
		t.Fatalf("literal prefix deliveries = %v, want %v", delivered, matching)
	}
	want := map[string]bool{}
	for _, typ := range matching {
		want[typ] = true
	}
	for _, typ := range delivered {
		if !want[typ] {
			t.Errorf("unexpected literal prefix delivery %q", typ)
		}
	}

	for _, pair := range [][2]string{
		{prefixes[0], matching[0]},
		{prefixes[1], matching[1]},
		{prefixes[2], matching[2]},
	} {
		items, _, total, err := st.ListEvents(ctx, store.EventFilter{
			WorkspaceID: ws.ID, TypePrefix: pair[0], Limit: 50,
		})
		if err != nil {
			t.Fatalf("ListEvents prefix %q: %v", pair[0], err)
		}
		if total != 1 || len(items) != 1 || items[0].Type != pair[1] {
			t.Errorf("ListEvents prefix %q = total %d items %v, want only %q", pair[0], total, items, pair[1])
		}
	}
}

func TestReviewPublishInlineOrderingIdentityAndPolicyPending(t *testing.T) {
	descriptor := "{\n  \"name\": \"sre\",\n  \"config\": {\"temperature\": 0.2}\n}"
	descSum := sha256.Sum256([]byte(descriptor))
	descDigest := "sha256:" + hex.EncodeToString(descSum[:])
	inlineBody := fmt.Sprintf(`{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":%s,"layers":[]},"channels":["stable"],"labels":{"team":"platform"}}`, descriptor)

	t.Run("gate deny happens before staging", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{mode: "deny"}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		w := gapDoReq(t, f, http.MethodPost, path, inlineBody, f.admin, nil)
		if w.Code != http.StatusUnprocessableEntity || !strings.HasSuffix(gapProblemType(t, w), "policy-denied") {
			t.Fatalf("inline deny status=%d: %s", w.Code, w.Body.String())
		}
		reg.mu.Lock()
		stageCalls, commitCalls := reg.stageCalls, reg.commitCalls
		reg.mu.Unlock()
		if stageCalls != 0 || commitCalls != 0 {
			t.Fatalf("denied inline publish reached stage/commit: stage=%d commit=%d", stageCalls, commitCalls)
		}
		if gate.evals != 1 {
			t.Fatalf("gate evals = %d, want 1", gate.evals)
		}
		if gate.last["digest"] != descDigest || gate.last["specDigest"] != descDigest ||
			gate.last["kind"] != "Artifact" || gate.last["name"] != "acme/sre" {
			t.Errorf("inline gate identity = %v", gate.last)
		}
		if obj, _ := gate.last["object"].(map[string]any); obj["descriptorDigest"] != descDigest ||
			obj["type"] != "agent" || obj["name"] != "acme/sre" || obj["version"] != "1.2.3" {
			t.Errorf("inline gate object = %v", gate.last["object"])
		}
	})

	t.Run("inline expected version mismatch before gate and stage", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		body := fmt.Sprintf(`{"type":"agent","artifact":{"name":"acme/sre","version":"1.2.3","descriptor":%s,"layers":[]},"expectedVersion":"9.9.9"}`, descriptor)
		w := gapDoReq(t, f, http.MethodPost, path, body, f.admin, nil)
		if w.Code != http.StatusConflict || !strings.HasSuffix(gapProblemType(t, w), "conflict") {
			t.Fatalf("inline version conflict status=%d: %s", w.Code, w.Body.String())
		}
		reg.mu.Lock()
		stageCalls, commitCalls := reg.stageCalls, reg.commitCalls
		reg.mu.Unlock()
		if stageCalls != 0 || commitCalls != 0 || gate.evals != 0 {
			t.Errorf("version mismatch reached side effects: stage=%d commit=%d evals=%d", stageCalls, commitCalls, gate.evals)
		}
	})

	t.Run("inline success preserves descriptor digest and identity", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		w := gapDoReq(t, f, http.MethodPost, path, inlineBody, f.admin, nil)
		if w.Code != http.StatusCreated {
			t.Fatalf("inline publish status=%d: %s", w.Code, w.Body.String())
		}
		out := iamJSON(t, w)
		if out["policyState"] != "clear" || out["policyPending"] != false {
			t.Errorf("inline policy fields = %v", out)
		}
		reg.mu.Lock()
		stageCalls, commitCalls, stageBody := reg.stageCalls, reg.commitCalls, append([]byte(nil), reg.stageBody...)
		reg.mu.Unlock()
		if stageCalls != 1 || commitCalls != 1 {
			t.Fatalf("stage=%d commit=%d, want 1/1", stageCalls, commitCalls)
		}
		if !bytes.Contains(stageBody, []byte(descriptor)) {
			t.Errorf("stage body did not preserve raw descriptor: %s", stageBody)
		}
		if gate.evals != 1 || gate.last["digest"] != descDigest || gate.last["specDigest"] != descDigest {
			t.Errorf("gate digest identity = %v (want %s)", gate.last, descDigest)
		}
		if obj, _ := gate.last["object"].(map[string]any); obj["descriptorDigest"] != descDigest ||
			obj["name"] != "acme/sre" || obj["type"] != "agent" || obj["version"] != "1.2.3" {
			t.Errorf("gate object identity = %v", gate.last["object"])
		}
	})

	t.Run("inline gate unavailable propagates policyPending to registry event audit", func(t *testing.T) {
		reg := &gapPublishRegistryState{}
		gate := &gapPublishGateState{mode: "down"}
		f := newGapPublishFixture(t, reg, gate)
		path := "/v1/workspaces/" + f.ws.Name + "/publishes"
		w := gapDoReq(t, f, http.MethodPost, path, inlineBody, f.admin, nil)
		if w.Code != http.StatusCreated {
			t.Fatalf("inline gate-down status=%d: %s", w.Code, w.Body.String())
		}
		out := iamJSON(t, w)
		if out["policyPending"] != true || out["policyState"] != "pending" {
			t.Errorf("policy fields = %v", out)
		}
		if _, ok := out["decisionId"]; ok {
			t.Errorf("decisionId present when gate unavailable: %v", out)
		}
		reg.mu.Lock()
		stageCalls, commitCalls := reg.stageCalls, reg.commitCalls
		commitBody := reg.commitBody
		reg.mu.Unlock()
		if stageCalls != 1 || commitCalls != 1 || commitBody["policyPending"] != true {
			t.Errorf("stage=%d commit=%d body=%v", stageCalls, commitCalls, commitBody)
		}
		if gate.last["digest"] != descDigest {
			t.Errorf("gate was not called with descriptor digest: %v", gate.last)
		}
		evs, _, total, err := f.st.ListEvents(context.Background(), store.EventFilter{
			WorkspaceID: f.ws.ID, Type: store.EventArtifactPublished,
		})
		if err != nil || total != 1 || len(evs) != 1 {
			t.Fatalf("artifact.published total=%d err=%v", total, err)
		}
		var evData map[string]any
		if err := json.Unmarshal(evs[0].Data, &evData); err != nil {
			t.Fatal(err)
		}
		if evData["policyState"] != "pending" || evData["policyPending"] != true {
			t.Errorf("event policy fields = %v", evData)
		}
		var outcome string
		var detail []byte
		if err := f.st.Pool.QueryRow(context.Background(), `
			select outcome, outcome_detail from events.audit_log
			 where workspace_id=$1::uuid and action='artifact.publish'
			 order by id desc limit 1`, f.ws.ID).Scan(&outcome, &detail); err != nil {
			t.Fatal(err)
		}
		var detailObj map[string]any
		if err := json.Unmarshal(detail, &detailObj); err != nil {
			t.Fatalf("audit detail: %v (%s)", err, detail)
		}
		if outcome != "success" || detailObj["policyState"] != "pending" || detailObj["policyPending"] != true {
			t.Errorf("audit outcome=%q detail=%s", outcome, detail)
		}
	})

	t.Run("stagingRef fetches session identity and falls back to manifest digest", func(t *testing.T) {
		manifest := "sha256:" + strings.Repeat("a", 64)
		spec := "sha256:" + strings.Repeat("b", 64)
		for _, tc := range []struct {
			name       string
			scenario   string
			wantSpec   string
			wantDigest string
		}{
			{"manifest and spec from session", "", spec, manifest},
			{"manifest fallback when spec empty", "nospec", manifest, manifest},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reg := &gapPublishRegistryState{scenario: tc.scenario}
				gate := &gapPublishGateState{}
				f := newGapPublishFixture(t, reg, gate)
				sessionID := store.UUIDv7()
				body := fmt.Sprintf(`{"type":"agent","stagingRef":"%s"}`, sessionID)
				path := "/v1/workspaces/" + f.ws.Name + "/publishes"
				w := gapDoReq(t, f, http.MethodPost, path, body, f.admin, nil)
				if w.Code != http.StatusCreated {
					t.Fatalf("stagingRef publish status=%d: %s", w.Code, w.Body.String())
				}
				reg.mu.Lock()
				putCalls, commitCalls := reg.putCalls, reg.commitCalls
				reg.mu.Unlock()
				if putCalls != 0 || commitCalls != 1 {
					t.Errorf("unexpected registry calls: put=%d commit=%d", putCalls, commitCalls)
				}
				if gate.evals != 1 || gate.last["kind"] != "Artifact" || gate.last["name"] != "acme" {
					t.Fatalf("gate eval = %v", gate.last)
				}
				if gate.last["digest"] != tc.wantDigest || gate.last["specDigest"] != tc.wantSpec {
					t.Errorf("gate digests = %v, want spec=%s digest=%s", gate.last, tc.wantSpec, tc.wantDigest)
				}
				obj, _ := gate.last["object"].(map[string]any)
				if obj["artifactKey"] != "agent/acme" || obj["sessionId"] != sessionID ||
					obj["descriptorDigest"] != tc.wantSpec || obj["manifestDigest"] != tc.wantDigest ||
					obj["version"] != "1.2.3" {
					t.Errorf("gate object identity = %v", gate.last["object"])
				}
			})
		}
	})
}

func TestReviewQuotaAndWorkspaceValidationAndClusterScope(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	wsPath := "/v1/workspaces/" + f.ws.Name

	badCreates := []string{
		`{"quota":{"maxProjects":0}}`,
		`{"quota":{"maxClusters":-1}}`,
		`{"quota":{"maxClusters":1.5}}`,
		`{"quota":{"maxClusters":"2"}}`,
		`{"quota":{"unknown":1}}`,
		`{"quota":[]}`,
	}
	for i, raw := range badCreates {
		name := uniqueName("rv-bad")
		body := strings.Replace(raw, "{", fmt.Sprintf(`{"name":%q,`, name), 1)
		w := iamDo(f, t, http.MethodPost, "/v1/workspaces", body, f.pa)
		if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
			t.Errorf("create %d (%s): status=%d body=%s", i, body, w.Code, w.Body.String())
		}
	}

	nameA := uniqueName("rv-wsa")
	wA := iamDo(f, t, http.MethodPost, "/v1/workspaces",
		fmt.Sprintf(`{"name":%q,"quota":{"maxProjects":2,"maxClusters":1}}`, nameA), f.pa)
	if wA.Code != http.StatusCreated {
		t.Fatalf("create workspace A: %d %s", wA.Code, wA.Body.String())
	}
	outA := iamJSON(t, wA)
	quotaA, _ := outA["quota"].(map[string]any)
	if quotaA["maxProjects"] != float64(2) || quotaA["maxClusters"] != float64(1) {
		t.Fatalf("workspace A quota = %v", outA["quota"])
	}
	wsAID, _ := outA["id"].(string)
	nameB := uniqueName("rv-wsb")
	wB := iamDo(f, t, http.MethodPost, "/v1/workspaces",
		fmt.Sprintf(`{"name":%q,"quota":{"maxClusters":2}}`, nameB), f.pa)
	if wB.Code != http.StatusCreated {
		t.Fatalf("create workspace B: %d %s", wB.Code, wB.Body.String())
	}
	outB := iamJSON(t, wB)
	wsBID, _ := outB["id"].(string)

	// Workspace patch validation: quota types/minimums/unknown fields and
	// settings object-only/NUL/surrogate rules.
	badPatches := []string{
		`{"quota":{"maxProjects":0}}`,
		`{"quota":{"maxClusters":-1}}`,
		`{"quota":{"maxClusters":1.5}}`,
		`{"quota":{"maxClusters":"2"}}`,
		`{"quota":{"unknown":1}}`,
		`{"quota":[]}`,
		`{"settings":null}`,
		`{"settings":[]}`,
		`{"settings":"x"}`,
		`{"settings":{"x":"\u0000"}}`,
		`{"settings":{"x":"\ud800"}}`,
	}
	for _, body := range badPatches {
		w := gapDoReq(t, f, http.MethodPatch, wsPath, body, f.admin, nil)
		if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
			t.Errorf("invalid patch %s: status=%d body=%s", body, w.Code, w.Body.String())
		}
	}

	wp := gapDoReq(t, f, http.MethodPatch, wsPath,
		`{"quota":{"maxProjects":2,"maxClusters":3},"settings":{"publish":{"fail-closed":true}}}`, f.admin, nil)
	if wp.Code != http.StatusOK {
		t.Fatalf("valid patch: %d %s", wp.Code, wp.Body.String())
	}
	out := iamJSON(t, wp)
	quota, _ := out["quota"].(map[string]any)
	settings, _ := out["settings"].(map[string]any)
	if quota["maxProjects"] != float64(2) || quota["maxClusters"] != float64(3) {
		t.Errorf("patched quota = %v", out["quota"])
	}
	if nested, _ := settings["publish"].(map[string]any); nested["fail-closed"] != true {
		t.Errorf("patched settings = %v", out["settings"])
	}

	// Omitted fields preserve quota/settings; quota:null clears only quota.
	wp = gapDoReq(t, f, http.MethodPatch, wsPath, `{"displayName":"Renamed"}`, f.admin, nil)
	if wp.Code != http.StatusOK {
		t.Fatalf("displayName patch: %d %s", wp.Code, wp.Body.String())
	}
	out = iamJSON(t, wp)
	quota, _ = out["quota"].(map[string]any)
	settings, _ = out["settings"].(map[string]any)
	if quota["maxClusters"] != float64(3) || settings["publish"] == nil {
		t.Errorf("displayName patch clobbered quota/settings: %v", out)
	}
	wp = gapDoReq(t, f, http.MethodPatch, wsPath, `{"quota":null}`, f.admin, nil)
	if wp.Code != http.StatusOK {
		t.Fatalf("quota null patch: %d %s", wp.Code, wp.Body.String())
	}
	out = iamJSON(t, wp)
	quota, _ = out["quota"].(map[string]any)
	settings, _ = out["settings"].(map[string]any)
	if len(quota) != 0 {
		t.Errorf("quota:null did not clear quota: %v", out["quota"])
	}
	if nested, _ := settings["publish"].(map[string]any); nested["fail-closed"] != true {
		t.Errorf("quota:null clobbered settings: %v", out["settings"])
	}

	// Cluster registration requires explicit workspace scope when multiple
	// workspaces exist, rejects unknown scopes, and scopes maxClusters.
	noScope := iamDo(f, t, http.MethodPost, "/v1/clusters", fmt.Sprintf(`{"name":%q}`, uniqueName("rv-cl")), f.pa)
	if noScope.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, noScope), "validation-failed") {
		t.Fatalf("unscoped cluster create: %d %s", noScope.Code, noScope.Body.String())
	}
	var prob map[string]any
	if err := json.Unmarshal(noScope.Body.Bytes(), &prob); err != nil || prob["title"] != "Workspace scope required" {
		t.Errorf("unscoped problem = %v (%v)", prob, err)
	}
	if detail, _ := prob["detail"].(string); !strings.Contains(detail, "?workspace=<name>") {
		t.Errorf("unscoped problem detail = %q, want ?workspace=<name> guidance", detail)
	}
	unknown := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+uniqueName("rv-nope"),
		fmt.Sprintf(`{"name":%q}`, uniqueName("rv-cl")), f.pa)
	if unknown.Code != http.StatusNotFound || !strings.HasSuffix(gapProblemType(t, unknown), "not-found") {
		t.Errorf("unknown workspace cluster create: %d %s", unknown.Code, unknown.Body.String())
	}

	clA1 := uniqueName("rv-cl")
	wc := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+nameA, fmt.Sprintf(`{"name":%q}`, clA1), f.pa)
	if wc.Code != http.StatusCreated {
		t.Fatalf("first cluster in A: %d %s", wc.Code, wc.Body.String())
	}
	clA1ID, _ := iamJSON(t, wc)["id"].(string)
	var clusterWS, clusterID string
	if err := f.st.Pool.QueryRow(ctx, `select coalesce(workspace_id::text,''), id::text from iam.clusters where name=$1`, clA1).
		Scan(&clusterWS, &clusterID); err != nil {
		t.Fatalf("cluster row: %v", err)
	}
	if clusterWS != wsAID || clusterID != clA1ID {
		t.Errorf("cluster A workspace binding = %q/%q, want %s/%s", clusterWS, clusterID, wsAID, clA1ID)
	}
	if n, err := f.st.CountClustersInWorkspace(ctx, wsAID); err != nil || n != 1 {
		t.Errorf("workspace A cluster count = %d,%v, want 1", n, err)
	}
	clA2 := uniqueName("rv-cl")
	wc = iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+nameA, fmt.Sprintf(`{"name":%q}`, clA2), f.pa)
	if wc.Code != http.StatusForbidden || !strings.HasSuffix(gapProblemType(t, wc), "quota-exceeded") {
		t.Errorf("second cluster in A: %d %s", wc.Code, wc.Body.String())
	}
	if n, err := f.st.CountClustersInWorkspace(ctx, wsAID); err != nil || n != 1 {
		t.Errorf("quota-denied cluster changed count: %d,%v", n, err)
	}
	if wg := iamDo(f, t, http.MethodGet, "/v1/clusters/"+clA2, "", f.pa); wg.Code != http.StatusNotFound {
		t.Errorf("quota-denied cluster row exists: %d %s", wg.Code, wg.Body.String())
	}

	clB1 := uniqueName("rv-cl")
	if wc := iamDo(f, t, http.MethodPost, "/v1/clusters?workspace="+nameB, fmt.Sprintf(`{"name":%q}`, clB1), f.pa); wc.Code != http.StatusCreated {
		t.Fatalf("first cluster in B: %d %s", wc.Code, wc.Body.String())
	}
	var wsBClusterWS string
	if err := f.st.Pool.QueryRow(ctx, `select coalesce(workspace_id::text,'') from iam.clusters where name=$1`, clB1).Scan(&wsBClusterWS); err != nil {
		t.Fatal(err)
	}
	if wsBClusterWS != wsBID {
		t.Errorf("cluster B workspace = %q, want %s", wsBClusterWS, wsBID)
	}
	if n, err := f.st.CountClustersInWorkspace(ctx, wsBID); err != nil || n != 1 {
		t.Errorf("workspace B cluster count = %d,%v, want 1", n, err)
	}
	if n, err := f.st.CountClustersInWorkspace(ctx, wsAID); err != nil || n != 1 {
		t.Errorf("workspace A count changed after B registration: %d,%v", n, err)
	}

	var scopedEvents int
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*) from events.events
		 where workspace_id=$1::uuid and type=$2 and data->>'clusterId'=$3`,
		wsAID, store.EventClusterRegistered, clA1ID).Scan(&scopedEvents); err != nil {
		t.Fatal(err)
	}
	if scopedEvents != 1 {
		t.Errorf("workspace-scoped cluster.registered events = %d, want 1", scopedEvents)
	}
}

func TestReviewDrainProtectionAndReadiness(t *testing.T) {
	f := newIAMFixture(t, nil)
	s := f.s
	s.drainDelay = time.Second
	h := s.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("readyz before drain = %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/internal/drain", nil))
	if rec.Code != http.StatusMethodNotAllowed || !strings.Contains(rec.Header().Get("Allow"), http.MethodPost) {
		t.Errorf("GET drain status=%d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	s.drainToken = ""
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/internal/drain", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, rec), "unavailable") {
		t.Errorf("empty drain token status=%d: %s", rec.Code, rec.Body.String())
	}
	if s.draining.Load() {
		t.Fatal("failed drain changed draining state")
	}

	s.drainToken = "review-drain-token"
	for _, token := range []string{"", "wrong-token"} {
		req := httptest.NewRequest(http.MethodPost, "/internal/drain", nil)
		if token != "" {
			req.Header.Set(drainTokenHeader, token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || !strings.HasSuffix(gapProblemType(t, rec), "unauthenticated") {
			t.Errorf("drain token %q status=%d: %s", token, rec.Code, rec.Body.String())
		}
	}
	if s.draining.Load() {
		t.Fatal("unauthorized drain changed draining state")
	}

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	firstStart := time.Now()
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/internal/drain", nil)
		req.Header.Set(drainTokenHeader, s.drainToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		firstDone <- rec
	}()
	deadline := time.Now().Add(500 * time.Millisecond)
	for !s.draining.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !s.draining.Load() {
		t.Fatal("first drain call did not enter draining state")
	}
	secondStart := time.Now()
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/internal/drain", nil)
	req2.Header.Set(drainTokenHeader, s.drainToken)
	h.ServeHTTP(rec2, req2)
	secondElapsed := time.Since(secondStart)
	if rec2.Code != http.StatusOK || rec2.Body.String() != "draining\n" {
		t.Errorf("second drain response = %d %q", rec2.Code, rec2.Body.String())
	}
	if secondElapsed > 500*time.Millisecond {
		t.Errorf("second concurrent drain blocked for %s, want immediate single-flight return", secondElapsed)
	}
	rec1 := <-firstDone
	firstElapsed := time.Since(firstStart)
	if rec1.Code != http.StatusOK || rec1.Body.String() != "draining\n" {
		t.Errorf("first drain response = %d %q", rec1.Code, rec1.Body.String())
	}
	if firstElapsed < 900*time.Millisecond {
		t.Errorf("first drain returned after %s, want ~1s delay", firstElapsed)
	}
	if firstElapsed < secondElapsed {
		t.Errorf("single-flight timing inverted: first=%s second=%s", firstElapsed, secondElapsed)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, rec), "unavailable") {
		t.Errorf("readyz while draining = %d %s", rec.Code, rec.Body.String())
	}
}

func reviewDialWS(t *testing.T, addr, path string) (string, *bufio.Reader, net.Conn) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET " + path + " HTTP/1.1\r\n" +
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

func TestReviewLogsWebSocketRejectsMalformedClientFrames(t *testing.T) {
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"unmasked", []byte{0x81, 0x02, 'h', 'i'}},
		{"continuation without start", maskedClientFrame(0x0, true, []byte("hi"), mask)},
		{"fragmented ping", maskedClientFrame(0x9, false, []byte("p"), mask)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _, proj, relName := newGapLogFixture(t)
			base := gapLogsPath(f, proj, relName)
			w := gapDoReq(t, f, http.MethodPost, base+"/ticket", "", f.admin, nil)
			if w.Code != http.StatusCreated {
				t.Fatalf("ticket: %d %s", w.Code, w.Body.String())
			}
			ticket := iamJSON(t, w)["ticket"].(string)
			srv := newGapTestServer(t, f.handler)
			status, br, conn := reviewDialWS(t, srv.Listener.Addr().String(), base+"?ticket="+ticket)
			if !strings.Contains(status, "101") {
				conn.Close()
				t.Fatalf("WS handshake status = %q", status)
			}
			if _, err := conn.Write(tc.frame); err != nil {
				conn.Close()
				t.Fatalf("write malformed frame: %v", err)
			}
			sawClose := false
			for i := 0; i < 8; i++ {
				_, opcode, payload, err := readServerWSFrame(br)
				if err != nil {
					t.Fatalf("read server frame: %v", err)
				}
				if opcode == 0x8 {
					if !bytes.Equal(payload, []byte{0x03, 0xEA}) {
						t.Errorf("close payload = %x, want 03ea (1002 protocol error)", payload)
					}
					sawClose = true
					break
				}
			}
			conn.Close()
			if !sawClose {
				t.Error("server did not close malformed WebSocket with protocol error 1002")
			}
		})
	}
}

func TestReviewIdempotencyIntegrationReleaseScopeDetached(t *testing.T) {
	st := f4Store(t)
	s := &Server{st: st, idem: st}
	ctx := context.Background()

	t.Run("non-JSON response releases claim for retry", func(t *testing.T) {
		key := "rv-nonjson-" + store.UUIDv7()
		path := "/v1/review-idem-nonjson"
		calls := 0
		h := s.idempotent(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("plain"))
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Idempotency-Key", key)
		h(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "plain" {
			t.Fatalf("non-JSON response = %d %q", rec.Code, rec.Body.String())
		}
		scope := idempotencyScope(key, "", http.MethodPost, path)
		var rows int
		if err := st.Pool.QueryRow(ctx, `select count(*) from iam.idempotency_keys where key_hash=$1`, scope[:]).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 0 {
			t.Fatalf("non-JSON claim left in-flight rows = %d, want 0 (released)", rows)
		}
		hJSON := s.idempotent(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"retry":true}`))
		})
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Idempotency-Key", key)
		hJSON(rec, req)
		if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"retry":true`) || calls != 2 {
			t.Errorf("retry after release: status=%d body=%s calls=%d", rec.Code, rec.Body.String(), calls)
		}
	})

	t.Run("query string separates claims and replays", func(t *testing.T) {
		key := "rv-query-" + store.UUIDv7()
		base := "/v1/review-idem-query"
		runs := 0
		h := s.idempotent(func(w http.ResponseWriter, r *http.Request) {
			runs++
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"uri":%q}`, r.URL.RequestURI())
		})
		call := func(uri string) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, uri, strings.NewReader(`{}`))
			req.Header.Set("Idempotency-Key", key)
			h(rec, req)
			return rec
		}
		firstA := call(base + "?workspace=a")
		firstB := call(base + "?workspace=b")
		if firstA.Code != http.StatusOK || !strings.Contains(firstA.Body.String(), "workspace=a") {
			t.Fatalf("query A: %d %s", firstA.Code, firstA.Body.String())
		}
		if firstB.Code != http.StatusOK || !strings.Contains(firstB.Body.String(), "workspace=b") {
			t.Fatalf("query B: %d %s", firstB.Code, firstB.Body.String())
		}
		if runs != 2 {
			t.Fatalf("distinct query targets shared a claim: runs=%d, want 2", runs)
		}
		replayA := call(base + "?workspace=a")
		if replayA.Code != http.StatusOK || !strings.Contains(replayA.Body.String(), "workspace=a") || runs != 2 {
			t.Errorf("replay A: %d %s runs=%d", replayA.Code, replayA.Body.String(), runs)
		}
		hA := idempotencyScope(key, "", http.MethodPost, base+"?workspace=a")
		hB := idempotencyScope(key, "", http.MethodPost, base+"?workspace=b")
		var rows int
		if err := st.Pool.QueryRow(ctx,
			`select count(*) from iam.idempotency_keys where key_hash in ($1,$2)`, hA[:], hB[:]).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 2 {
			t.Errorf("idempotency rows for distinct query scopes = %d, want 2", rows)
		}
	})

	t.Run("completion persists after request context cancellation", func(t *testing.T) {
		key := "rv-detached-" + store.UUIDv7()
		path := "/v1/review-idem-detached"
		reqCtx, cancel := context.WithCancel(context.Background())
		h := s.idempotent(func(w http.ResponseWriter, _ *http.Request) {
			cancel()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"stored":true}`))
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)).WithContext(reqCtx)
		req.Header.Set("Idempotency-Key", key)
		h(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stored":true`) {
			t.Fatalf("canceled request response = %d %s", rec.Code, rec.Body.String())
		}
		scope := idempotencyScope(key, "", http.MethodPost, path)
		var status int
		var body []byte
		if err := st.Pool.QueryRow(ctx,
			`select response_status, response_body from iam.idempotency_keys where key_hash=$1`, scope[:]).
			Scan(&status, &body); err != nil {
			t.Fatalf("completion was not persisted with detached context: %v", err)
		}
		var persisted map[string]any
		if err := json.Unmarshal(body, &persisted); err != nil || persisted["stored"] != true {
			t.Errorf("persisted replay = %d %s (%v)", status, body, err)
		}
		if status != http.StatusOK {
			t.Errorf("persisted status = %d", status)
		}
		ran := false
		replay := s.idempotent(func(http.ResponseWriter, *http.Request) { ran = true })
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Idempotency-Key", key)
		replay(rec, req)
		var replayBody map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &replayBody); err != nil || replayBody["stored"] != true {
			t.Errorf("replay after detached completion: ran=%v status=%d body=%s", ran, rec.Code, rec.Body.String())
		}
		if ran || rec.Code != http.StatusOK {
			t.Errorf("replay after detached completion: ran=%v status=%d body=%s", ran, rec.Code, rec.Body.String())
		}
	})
}
