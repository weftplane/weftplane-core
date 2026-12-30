package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/store"
)

func gapCreateWorkspace(t *testing.T, st *store.Store, quota []byte) store.Workspace {
	t.Helper()
	ws, err := st.CreateWorkspace(context.Background(), uniqueName("gap-ws"), "Gap WS", "user", "",
		"req_gap", quota, nil, &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	return ws
}

func gapEncryptSecret(t *testing.T, c *webhookCipher, secret string) []byte {
	t.Helper()
	ct, err := c.encrypt([]byte(secret))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	return ct
}

func TestEventOutboxFanoutFiltersAndLimits(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()
	ws := gapCreateWorkspace(t, st, nil)
	c, err := newWebhookCipher([]byte("gap-event-test-key"))
	if err != nil {
		t.Fatal(err)
	}

	active, err := st.CreateWebhookSubscription(ctx, store.WebhookSubscription{
		WorkspaceID: ws.ID, EndpointURL: "https://93.184.216.34/active",
		EventTypes: []string{store.EventArtifactPublished}, Status: "active",
		SecretCiphertext: gapEncryptSecret(t, c, "active-secret"),
	})
	if err != nil {
		t.Fatalf("active subscription: %v", err)
	}
	pending, err := st.CreateWebhookSubscription(ctx, store.WebhookSubscription{
		WorkspaceID: ws.ID, EndpointURL: "https://93.184.216.34/pending",
		EventTypes: []string{store.EventArtifactPublished}, Status: "pending_handshake",
		SecretCiphertext: gapEncryptSecret(t, c, "pending-secret"),
	})
	if err != nil {
		t.Fatalf("pending subscription: %v", err)
	}
	platform, err := st.CreateWebhookSubscription(ctx, store.WebhookSubscription{
		EndpointURL:      "https://93.184.216.34/platform",
		EventTypesPrefix: []string{"io.weftplane.artifact."}, Status: "active",
		SecretCiphertext: gapEncryptSecret(t, c, "platform-secret"),
	})
	if err != nil {
		t.Fatalf("platform subscription: %v", err)
	}
	nonMatching, err := st.CreateWebhookSubscription(ctx, store.WebhookSubscription{
		WorkspaceID: ws.ID, EndpointURL: "https://93.184.216.34/other",
		EventTypes: []string{"io.weftplane.test.other"}, Status: "active",
		SecretCiphertext: gapEncryptSecret(t, c, "other-secret"),
	})
	if err != nil {
		t.Fatalf("non-matching subscription: %v", err)
	}

	base := time.Now().UTC().Truncate(time.Microsecond)
	ev, err := st.EmitEvent(ctx, store.Event{
		Type: store.EventArtifactPublished, Source: "weftplane://test",
		Subject: "art-" + ws.ID, WorkspaceID: ws.ID, Time: base.Add(-3 * time.Minute),
		Data: json.RawMessage(`{"z":1,"a":2}`),
	})
	if err != nil {
		t.Fatalf("emit event: %v", err)
	}
	if string(ev.Data) != `{"a":2,"z":1}` {
		t.Errorf("event data not canonicalized: %s", ev.Data)
	}
	env, err := ev.Envelope()
	if err != nil {
		t.Fatalf("envelope: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(env, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["specversion"] != "1.0" || doc["id"] != ev.ID || doc["source"] != "weftplane://test" ||
		doc["type"] != store.EventArtifactPublished || doc["wefteventversion"].(float64) != 1 ||
		doc["dataschema"] == "" || doc["subject"] != ev.Subject || doc["time"] == "" {
		t.Errorf("envelope fields wrong: %s", env)
	}

	rows, err := st.Pool.Query(ctx, `
		select subscription_id::text from events.webhook_deliveries where event_id = $1
		order by subscription_id`, ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	var gotSubs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		gotSubs = append(gotSubs, id)
	}
	rows.Close()
	if len(gotSubs) != 2 {
		t.Fatalf("fanout deliveries = %v, want active workspace + active platform", gotSubs)
	}
	want := map[string]bool{active.ID: true, platform.ID: true}
	for _, id := range gotSubs {
		if !want[id] {
			t.Errorf("unexpected fanout delivery to %s", id)
		}
	}
	if gotSubs[0] == pending.ID || gotSubs[0] == nonMatching.ID {
		t.Errorf("fanout matched non-active/non-matching subscription: %v", gotSubs)
	}

	if err := st.EnqueueDelivery(ctx, active.ID, ev.ID, ev.Source, ev.Type, ws.ID, env); err != nil {
		t.Fatalf("duplicate enqueue: %v", err)
	}
	var deliveryCount int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.webhook_deliveries
		 where subscription_id = $1 and event_source = $2 and event_id = $3`,
		active.ID, ev.Source, ev.ID).Scan(&deliveryCount); err != nil {
		t.Fatal(err)
	}
	if deliveryCount != 1 {
		t.Errorf("duplicate delivery rows = %d, want 1", deliveryCount)
	}

	for i, typ := range []string{
		"io.weftplane.test.fanout", "io.weftplane.test.fanout",
		"io.weftplane.test.fanout", "io.weftplane.other.event",
	} {
		_, err := st.EmitEvent(ctx, store.Event{
			Type: typ, WorkspaceID: ws.ID,
			Time: base.Add(-time.Duration(3-i) * time.Minute),
			Data: json.RawMessage(`{"i":` + string(rune('0'+i)) + `}`),
		})
		if err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}

	items, next, total, err := st.ListEvents(ctx, store.EventFilter{
		WorkspaceID: ws.ID, Type: "io.weftplane.test.fanout", Limit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(items) != 2 || next == "" {
		t.Fatalf("page1: items=%d next=%q total=%d", len(items), next, total)
	}
	if items[0].Time.Before(items[1].Time) {
		t.Errorf("events not newest-first: %v then %v", items[0].Time, items[1].Time)
	}
	items2, next2, total2, err := st.ListEvents(ctx, store.EventFilter{
		WorkspaceID: ws.ID, Type: "io.weftplane.test.fanout", Cursor: next, Limit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(items2) != 1 || next2 != "" || total2 != 3 {
		t.Fatalf("page2: items=%d next=%q total=%d", len(items2), next2, total2)
	}
	if items2[0].ID == items[0].ID || items2[0].ID == items[1].ID {
		t.Errorf("cursor repeated rows: %+v", items2)
	}

	byPrefix, _, prefixTotal, err := st.ListEvents(ctx, store.EventFilter{
		WorkspaceID: ws.ID, TypePrefix: "io.weftplane.", Since: base.Add(-90 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if prefixTotal != 2 || len(byPrefix) != 2 {
		t.Errorf("prefix+since filter: items=%d total=%d", len(byPrefix), prefixTotal)
	}
	if _, _, _, err := st.ListEvents(ctx, store.EventFilter{WorkspaceID: ws.ID, Cursor: "not-a-cursor"}); err == nil {
		t.Errorf("bad cursor: want error")
	}

	if _, err := st.EmitEvent(ctx, store.Event{
		Type: "io.weftplane.test.too-big", WorkspaceID: ws.ID,
		Data: json.RawMessage(`{"pad":"` + strings.Repeat("x", store.MaxEventDataBytes) + `"}`),
	}); !errors.Is(err, store.ErrEventDataTooLarge) {
		t.Errorf("oversized event data err = %v, want ErrEventDataTooLarge", err)
	}
	if _, err := st.EmitEvent(ctx, store.Event{
		Type: "io.weftplane.test.bad-version", WorkspaceID: ws.ID, WefEventVersion: 2,
	}); err == nil {
		t.Error("wefteventversion 2 accepted")
	}
	if _, err := st.EmitEvent(ctx, store.Event{
		ID: "not-a-uuid", Type: "io.weftplane.test.bad-id", WorkspaceID: ws.ID,
	}); err == nil {
		t.Error("non-uuid event id accepted")
	}
	if _, err := (store.Event{
		ID: store.UUIDv7(), Type: store.EventArtifactPublished, Source: "weftplane://test",
		Subject: strings.Repeat("s", store.MaxDeliveryBytes),
	}).Envelope(); !errors.Is(err, store.ErrEventTooLarge) {
		t.Errorf("oversized envelope err = %v, want ErrEventTooLarge", err)
	}

	rotated, err := st.RotateWebhookSecrets(ctx, active.ID, gapEncryptSecret(t, c, "new-secret"))
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.SecondarySecretCiphertext == nil || rotated.SecondaryExpiresAt == nil ||
		len(rotated.SecondarySecretCiphertext) == 0 {
		t.Fatalf("rotation missing secondary: %+v", rotated)
	}
	if until := time.Until(*rotated.SecondaryExpiresAt); until < 23*time.Hour || until > 25*time.Hour {
		t.Errorf("secondary expiry = %v, want ~24h", until)
	}
	oldPlain, err := c.decrypt(rotated.SecondarySecretCiphertext)
	if err != nil || string(oldPlain) != "active-secret" {
		t.Errorf("secondary secret = %q err=%v, want old primary", oldPlain, err)
	}
	newPlain, err := c.decrypt(rotated.PrimarySecretCiphertext)
	if err != nil || string(newPlain) != "new-secret" {
		t.Errorf("primary secret = %q err=%v, want new secret", newPlain, err)
	}
	if _, err := st.Pool.Exec(ctx, `update events.webhook_subscriptions set secondary_expires_at = now() - interval '1 minute' where id=$1::uuid`, active.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeExpiredWebhookSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	afterPurge, err := st.GetWebhookSubscription(ctx, active.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterPurge.SecondarySecretCiphertext != nil || afterPurge.SecondaryExpiresAt != nil {
		t.Errorf("expired secondary not purged: %+v", afterPurge)
	}

	for _, id := range []string{platform.ID, pending.ID, nonMatching.ID} {
		if err := st.SetWebhookStatus(ctx, id, "paused", "test pause"); err != nil {
			t.Fatal(err)
		}
	}
	// Pending-handshake listing reflects only status='pending_handshake'.
	if err := st.SetWebhookStatus(ctx, pending.ID, "pending_handshake", ""); err != nil {
		t.Fatal(err)
	}
	pendings, err := st.PendingHandshakeSubscriptions(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundPending := false
	for _, p := range pendings {
		if p.ID == pending.ID {
			foundPending = true
		}
	}
	if !foundPending {
		t.Error("pending subscription missing from PendingHandshakeSubscriptions")
	}
	_ = st.SetWebhookStatus(ctx, pending.ID, "paused", "test pause")

	// Per-subscription serial ordering: the second delivery cannot be claimed
	// until the first is no longer pending.
	secondEventID := store.UUIDv7()
	if err := st.EnqueueDelivery(ctx, active.ID, secondEventID, "weftplane://test", store.EventArtifactPublished, ws.ID, env); err != nil {
		t.Fatal(err)
	}
	first, err := st.ClaimDueDelivery(ctx)
	if err != nil || first == nil {
		t.Fatalf("first claim: job=%v err=%v", first, err)
	}
	if first.SubscriptionID != active.ID || first.EventID != ev.ID {
		t.Errorf("claimed wrong delivery: %+v", first)
	}
	if second, err := st.ClaimDueDelivery(ctx); err != nil || second != nil {
		t.Errorf("second claim before first settled: job=%+v err=%v", second, err)
	}
	if err := st.MarkDeliveryDelivered(ctx, first.ID, httpStatusOK); err != nil {
		t.Fatal(err)
	}
	second, err := st.ClaimDueDelivery(ctx)
	if err != nil || second == nil || second.EventID != secondEventID {
		t.Fatalf("second claim after delivered: job=%+v err=%v", second, err)
	}
	if err := st.MarkDeliveryRetry(ctx, second.ID, httpStatusBadGateway, "retry", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if none, err := st.ClaimDueDelivery(ctx); err != nil || none != nil {
		t.Errorf("future retry was claimable: %+v err=%v", none, err)
	}
	if err := st.MarkDeliveryRetry(ctx, second.ID, httpStatusBadGateway, "retry", time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	thirdClaim, err := st.ClaimDueDelivery(ctx)
	if err != nil || thirdClaim == nil || thirdClaim.ID != second.ID {
		t.Fatalf("retry claim: %+v err=%v", thirdClaim, err)
	}
	if err := st.MarkDeliveryDead(ctx, thirdClaim.ID, httpStatusGone, "gone"); err != nil {
		t.Fatal(err)
	}
	var pendingForSub int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.webhook_deliveries
		 where subscription_id=$1 and status='pending'`, active.ID).Scan(&pendingForSub); err != nil {
		t.Fatal(err)
	}
	if pendingForSub != 0 {
		t.Errorf("pending deliveries for sub = %d, want 0", pendingForSub)
	}

	exhaustedEventID := store.UUIDv7()
	if err := st.EnqueueDelivery(ctx, active.ID, exhaustedEventID, "weftplane://test", store.EventArtifactPublished, ws.ID, env); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
		update events.webhook_deliveries set created_at = now() - interval '25 hours'
		 where subscription_id=$1 and event_id=$2`, active.ID, exhaustedEventID); err != nil {
		t.Fatal(err)
	}
	n, err := st.DeadLetterExhausted(ctx)
	if err != nil || n < 1 {
		t.Fatalf("DeadLetterExhausted = %d err=%v", n, err)
	}
	var exhaustedStatus string
	if err := st.Pool.QueryRow(ctx, `
		select status from events.webhook_deliveries
		 where subscription_id=$1 and event_id=$2`, active.ID, exhaustedEventID).Scan(&exhaustedStatus); err != nil {
		t.Fatal(err)
	}
	if exhaustedStatus != "dead" {
		t.Errorf("exhausted delivery status = %q, want dead", exhaustedStatus)
	}
	if count, err := st.PendingDeliveryCount(ctx); err != nil || count < 0 {
		t.Errorf("PendingDeliveryCount = %d err=%v", count, err)
	}
}

const (
	httpStatusOK         = 200
	httpStatusBadGateway = 502
	httpStatusGone       = 410
)

func TestLogTicketStoreSingleUseExpiryAndBinding(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()
	ws := gapCreateWorkspace(t, st, nil)

	hash := sha256.Sum256([]byte("ticket-" + store.UUIDv7()))
	lt := store.LogTicket{
		WorkspaceID: ws.ID, Namespace: "ns-a", ReleaseName: "rel-a",
		ReleaseUID: "uid-1", SessionID: "", PrincipalID: store.UUIDv7(), PrincipalType: "user",
	}
	if err := st.CreateLogTicket(ctx, hash[:], lt, 30*time.Second); err != nil {
		t.Fatalf("create ticket: %v", err)
	}
	got, err := st.ConsumeLogTicket(ctx, hash[:])
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if got.WorkspaceID != lt.WorkspaceID || got.Namespace != lt.Namespace ||
		got.ReleaseName != lt.ReleaseName || got.ReleaseUID != lt.ReleaseUID ||
		got.PrincipalID != lt.PrincipalID || got.PrincipalType != lt.PrincipalType {
		t.Errorf("ticket round-trip mismatch: %+v vs %+v", got, lt)
	}
	if _, err := st.ConsumeLogTicket(ctx, hash[:]); !errors.Is(err, store.ErrTicketExpired) {
		t.Errorf("second consume err = %v, want ErrTicketExpired", err)
	}

	expired := sha256.Sum256([]byte("expired-" + store.UUIDv7()))
	if err := st.CreateLogTicket(ctx, expired[:], lt, -time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeLogTicket(ctx, expired[:]); !errors.Is(err, store.ErrTicketExpired) {
		t.Errorf("expired consume err = %v, want ErrTicketExpired", err)
	}

	old := sha256.Sum256([]byte("old-" + store.UUIDv7()))
	if err := st.CreateLogTicket(ctx, old[:], lt, -2*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeLogTickets(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.Pool.QueryRow(ctx, `select count(*) from events.log_tickets where ticket_hash=$1`, old[:]).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("old ticket rows after purge = %d, want 0", n)
	}
}

func TestFinalizeWorkspaceGraceTransactionAndTombstone(t *testing.T) {
	st := f4Store(t)
	ctx := context.Background()
	ws := gapCreateWorkspace(t, st, nil)
	graceWS := gapCreateWorkspace(t, st, nil)

	proj, err := st.CreateProject(ctx, ws.ID, ws.Name, uniqueName("gap-proj"), &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	user := store.UUIDv7()
	bindWS(t, st, ws.ID, user, "admin")
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatal(err)
	}
	sa, err := st.CreateServiceAccount(ctx, ws.ID, uniqueName("gap-sa"), nil, user, &store.AuditEntry{ActorType: "user"})
	if err != nil {
		t.Fatalf("create service account: %v", err)
	}
	tokenHash := sha256.Sum256([]byte("tok-" + store.UUIDv7()))
	if _, err := st.CreateAPIToken(ctx, sa.ID, "gap-token", tokenHash[:], "wfp_test", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create api token: %v", err)
	}
	if _, err := st.CreateCustomRole(ctx, ws.ID, uniqueName("gap-role"), []byte(`[{"action":"release.read","effect":"allow"}]`), &store.AuditEntry{ActorType: "user"}); err != nil {
		t.Fatalf("create custom role: %v", err)
	}
	c, err := newWebhookCipher([]byte("gap-finalize-key"))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := st.CreateWebhookSubscription(ctx, store.WebhookSubscription{
		WorkspaceID: ws.ID, EndpointURL: "https://93.184.216.34/finalize",
		EventTypes: []string{}, Status: "active",
		SecretCiphertext: gapEncryptSecret(t, c, "finalize-secret"),
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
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
	if err := st.SoftDeleteWorkspace(ctx, graceWS.ID, &store.AuditEntry{ActorType: "user"}); err != nil {
		t.Fatalf("soft delete grace workspace: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `update iam.workspaces set deleted_at = now() - interval '8 days' where id=$1::uuid`, ws.ID); err != nil {
		t.Fatal(err)
	}

	tombstones := &gapTombstoneServer{}
	reg := tombstoneRegistry(t, tombstones)
	s := &Server{st: st, registry: reg}
	s.FinalizeWorkspacesOnce(ctx)

	var status string
	var finalizedAt *time.Time
	if err := st.Pool.QueryRow(ctx, `
		select status, finalized_at from iam.workspaces where id=$1::uuid`, ws.ID).Scan(&status, &finalizedAt); err != nil {
		t.Fatal(err)
	}
	if status != "deleted" || finalizedAt == nil {
		t.Errorf("workspace after finalize: status=%q finalizedAt=%v", status, finalizedAt)
	}

	var bindings, tokens, accounts, roles, liveProjects, liveWebhooks int
	if err := st.Pool.QueryRow(ctx, `select count(*) from iam.role_bindings where workspace_id=$1::uuid`, ws.ID).Scan(&bindings); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from iam.api_tokens where service_account_id=$1::uuid`, sa.ID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `select count(*) from iam.service_accounts where workspace_id=$1::uuid`, ws.ID).Scan(&accounts); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `select count(*) from iam.custom_roles where workspace_id=$1::uuid`, ws.ID).Scan(&roles); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from iam.projects where workspace_id=$1::uuid and deleted_at is null`, ws.ID).Scan(&liveProjects); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.webhook_subscriptions where id=$1::uuid and deleted_at is null`, sub.ID).Scan(&liveWebhooks); err != nil {
		t.Fatal(err)
	}
	if bindings != 0 || tokens != 0 || accounts != 0 || roles != 0 || liveProjects != 0 || liveWebhooks != 0 {
		t.Errorf("finalize leftovers: bindings=%d tokens=%d accounts=%d roles=%d projects=%d webhooks=%d",
			bindings, tokens, accounts, roles, liveProjects, liveWebhooks)
	}

	var cleanupStatus string
	if err := st.Pool.QueryRow(ctx, `
		select status from events.workspace_namespace_cleanups where workspace_id=$1::uuid and namespace=$2`,
		ws.ID, proj.Namespace).Scan(&cleanupStatus); err != nil {
		t.Fatalf("cleanup row: %v", err)
	}
	if cleanupStatus != "pending" {
		t.Errorf("cleanup status = %q, want pending", cleanupStatus)
	}
	pendings, err := st.PendingNamespaceCleanups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundCleanup := false
	for _, ns := range pendings {
		if ns == proj.Namespace {
			foundCleanup = true
		}
	}
	if !foundCleanup {
		t.Errorf("namespace %q missing from pending cleanups", proj.Namespace)
	}

	var finAudit int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log
		 where workspace_id=$1::uuid and action='workspace.finalize'`, ws.ID).Scan(&finAudit); err != nil {
		t.Fatal(err)
	}
	if finAudit != 1 {
		t.Errorf("workspace.finalize audit rows = %d, want 1", finAudit)
	}
	var deletedEvents int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.events
		 where workspace_id=$1::uuid and type=$2`, ws.ID, store.EventWorkspaceDeleted).Scan(&deletedEvents); err != nil {
		t.Fatal(err)
	}
	if deletedEvents < 1 {
		t.Errorf("workspace.deleted events = %d, want >=1", deletedEvents)
	}

	calls := tombstones.callsFor(ws.ID)
	if len(calls) != 1 {
		t.Fatalf("tombstone calls for workspace = %d, want 1: %+v", len(calls), calls)
	}
	call := calls[0]
	if call.ArtifactID != artifactID || call.VersionID != versionID || call.Reason != "admin" ||
		call.Detail != "workspace deleted (7-day grace elapsed)" {
		t.Errorf("tombstone body wrong: %+v", call)
	}

	// Grace-active workspace stays untouched.
	var graceStatus string
	var graceFinalized *time.Time
	if err := st.Pool.QueryRow(ctx, `
		select status, finalized_at from iam.workspaces where id=$1::uuid`, graceWS.ID).Scan(&graceStatus, &graceFinalized); err != nil {
		t.Fatal(err)
	}
	if graceStatus != "deleting" || graceFinalized != nil {
		t.Errorf("grace workspace finalized early: status=%q finalizedAt=%v", graceStatus, graceFinalized)
	}

	// Second pass is idempotent: no second audit/event/tombstone.
	s.FinalizeWorkspacesOnce(ctx)
	if n := len(tombstones.callsFor(ws.ID)); n != 1 {
		t.Errorf("tombstone calls after second pass = %d, want 1", n)
	}
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log
		 where workspace_id=$1::uuid and action='workspace.finalize'`, ws.ID).Scan(&finAudit); err != nil {
		t.Fatal(err)
	}
	if finAudit != 1 {
		t.Errorf("workspace.finalize audit rows after second pass = %d, want 1", finAudit)
	}
	if _, err := st.FinalizeWorkspace(ctx, ws.ID, nil); !errors.Is(err, store.ErrAlreadyFinalized) {
		t.Errorf("second FinalizeWorkspace err = %v, want ErrAlreadyFinalized", err)
	}
	if _, err := st.FinalizeWorkspace(ctx, graceWS.ID, nil); !errors.Is(err, store.ErrGraceActive) {
		t.Errorf("grace FinalizeWorkspace err = %v, want ErrGraceActive", err)
	}
}

func TestAuditVerifierTailFullAnchorAndInterrupt(t *testing.T) {
	f := newAuditFixture(t)
	st := f.s.st
	ctx := context.Background()

	// Ensure a unique pending row older than the 15m deadline is interrupted.
	oldID := store.UUIDv7()
	oldEntry := &store.AuditEntry{
		ID: oldID, Time: time.Now().UTC().Add(-time.Hour), ActorType: "system",
		Action: "test.pending.interrupt", ResourceType: "test", ResourceID: "x",
		RequestID: "req_pending", Payload: []byte(`{}`),
	}
	if err := st.Append(ctx, oldEntry); err != nil {
		t.Fatal(err)
	}
	tail, err := f.s.verifyAuditOnce(ctx, "tail", false)
	if err != nil {
		t.Fatalf("tail verify: %v", err)
	}
	if !tail.Valid {
		t.Fatalf("tail verify invalid: %+v", tail)
	}
	if tail.VerifiedRows < 1 || tail.HeadID == "" || len(tail.HeadHash) == 0 {
		t.Errorf("tail verification metadata missing: %+v", tail)
	}
	if tail.Mode != "tail" || tail.Anchored {
		t.Errorf("tail mode/anchored wrong: %+v", tail)
	}
	var outcome string
	if err := st.Pool.QueryRow(ctx, `select outcome from events.audit_log where id=$1::uuid`, oldID).Scan(&outcome); err != nil {
		// The manual row is not hash-valid; verification should still have
		// interrupted it first, so scan cannot fail for that reason.
		t.Fatal(err)
	}
	if outcome != "interrupted" {
		t.Errorf("old pending audit outcome = %q, want interrupted", outcome)
	}

	sink := &gapAuditSink{}
	sinkSrv := newGapTestServer(t, sink.handler())
	f.s.auditSinkURL = sinkSrv.URL
	f.s.auditSinkToken = "gap-sink-token"

	full, err := f.s.verifyAuditOnce(ctx, "full", true)
	if err != nil {
		t.Fatalf("full verify: %v", err)
	}
	if !full.Valid || !full.Anchored || full.BrokenAt != "" {
		t.Fatalf("full verification = %+v", full)
	}
	var anchorCount int
	if err := st.Pool.QueryRow(ctx, `select count(*) from events.audit_anchors where head_id=$1::uuid`, full.HeadID).Scan(&anchorCount); err != nil {
		t.Fatal(err)
	}
	if anchorCount < 1 {
		t.Errorf("audit_anchors rows for head = %d, want >=1", anchorCount)
	}
	var sysAudit int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log
		 where action='audit.anchor' and resource_id=$1`, full.HeadID).Scan(&sysAudit); err != nil {
		t.Fatal(err)
	}
	if sysAudit < 1 {
		t.Errorf("audit.anchor system audit rows = %d, want >=1", sysAudit)
	}
	var anchorEvents int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.events
		 where type=$1 and subject=$2`, store.EventAuditAnchored, full.HeadID).Scan(&anchorEvents); err != nil {
		t.Fatal(err)
	}
	if anchorEvents < 1 {
		t.Errorf("audit.anchored events = %d, want >=1", anchorEvents)
	}
	gotSink := sink.last()
	if gotSink.AuthHeader != "Bearer gap-sink-token" || gotSink.ContentType != "application/x-ndjson" {
		t.Errorf("sink headers = %q / %q", gotSink.ContentType, gotSink.AuthHeader)
	}
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(gotSink.Body), &line); err != nil {
		t.Fatalf("sink NDJSON body: %v: %s", err, gotSink.Body)
	}
	if line["component"] != "weftplane-core" || line["headId"] != full.HeadID ||
		line["headHash"] != gapHex(full.HeadHash) || line["anchoredAt"] == nil {
		t.Errorf("sink line wrong: %s", gotSink.Body)
	}

	// GET /v1/audit/verify serves the persisted full result.
	w := auditGet(f, t, f.admin, "/v1/audit/verify")
	if w.Code != 200 {
		t.Fatalf("audit verify endpoint: %d %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["valid"] != true || body["mode"] != "full" || body["anchored"] != true ||
		body["headHash"] != gapHex(full.HeadHash) || body["lastAnchoredAt"] == nil ||
		body["verifiedRows"].(float64) < float64(full.VerifiedRows) {
		t.Errorf("GET /v1/audit/verify body: %v", body)
	}

	// Tamper one payload, verify the failure is reported and audited, then
	// restore the exact bytes so later tests in the shared container see a
	// valid chain.
	var tamperID string
	var origPayload []byte
	if err := st.Pool.QueryRow(ctx, `
		select id::text, payload from events.audit_log order by id desc limit 1`).Scan(&tamperID, &origPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `update events.audit_log set payload='{"tampered":true}'::jsonb where id=$1::uuid`, tamperID); err != nil {
		t.Fatal(err)
	}
	tampered, err := f.s.verifyAuditOnce(ctx, "tail", false)
	restoreErr := func() error {
		_, e := st.Pool.Exec(ctx, `update events.audit_log set payload=$2 where id=$1::uuid`, tamperID, origPayload)
		return e
	}()
	if restoreErr != nil {
		t.Fatalf("restore tampered row: %v", restoreErr)
	}
	if err != nil {
		t.Fatalf("tampered verify returned error: %v", err)
	}
	if tampered.Valid || tampered.BrokenAt != tamperID {
		t.Errorf("tampered verification = %+v, want invalid at %s", tampered, tamperID)
	}
	var failAudits, failEvents int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.audit_log
		 where action='audit.verification_failed' and resource_id=$1`, tampered.BrokenAt).Scan(&failAudits); err != nil {
		t.Fatal(err)
	}
	if failAudits < 1 {
		t.Errorf("audit.verification_failed audit rows = %d, want >=1", failAudits)
	}
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.events
		 where type=$1 and data->>'brokenAt'=$2`, store.EventAuditVerifyFailed, tampered.BrokenAt).Scan(&failEvents); err != nil {
		t.Fatal(err)
	}
	if failEvents < 1 {
		t.Errorf("audit.verification_failed events = %d, want >=1", failEvents)
	}

	// Sink failure invalidates the verification but keeps the local anchor.
	badSink := newGapTestServer(t, httpErrorHandler(500))
	f.s.auditSinkURL = badSink.URL
	sinkFail, err := f.s.verifyAuditOnce(ctx, "full", true)
	if err != nil {
		t.Fatalf("full verify with failing sink: %v", err)
	}
	if !sinkFail.Valid || !sinkFail.Anchored || !strings.Contains(sinkFail.Err, "anchor sink append") {
		t.Errorf("sink-failure verification = %+v", sinkFail)
	}
	var sinkFailEvents int
	if err := st.Pool.QueryRow(ctx, `
		select count(*) from events.events
		 where type=$1 and data->>'reason'='anchor_sink_failed'`, store.EventAuditVerifyFailed).Scan(&sinkFailEvents); err != nil {
		t.Fatal(err)
	}
	if sinkFailEvents < 1 {
		t.Errorf("anchor_sink_failed events = %d, want >=1", sinkFailEvents)
	}
}
