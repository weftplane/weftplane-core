package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/store"
)

func TestReviewWebhookDeliveryWorkerPoolBoundedAndStalled(t *testing.T) {
	ctx := context.Background()
	var claimedCount, inFlight, maxInFlight atomic.Int32
	claim := func(context.Context) (*store.WebhookDeliveryJob, error) {
		n := claimedCount.Add(1)
		if n > 25 {
			return nil, errors.New("claimed beyond batch budget")
		}
		return &store.WebhookDeliveryJob{ID: fmt.Sprintf("job-%d", n)}, nil
	}
	deliver := func(context.Context, *store.WebhookDeliveryJob) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		inFlight.Add(-1)
	}
	start := time.Now()
	runWebhookDeliveryWorkers(ctx, 5, 25, claim, deliver, nil)
	elapsed := time.Since(start)
	if got := claimedCount.Load(); got != 25 {
		t.Fatalf("claimed %d jobs, want 25", got)
	}
	if peak := maxInFlight.Load(); peak > 5 || peak < 2 {
		t.Fatalf("max in-flight deliveries = %d, want bounded parallel (2..5)", peak)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("worker pool elapsed %v, want materially below serial 750ms", elapsed)
	}

	// One stalled delivery occupies one worker but must not block the rest.
	var seq, fastDone atomic.Int32
	release := make(chan struct{})
	claimStalled := func(context.Context) (*store.WebhookDeliveryJob, error) {
		n := seq.Add(1)
		if n > 9 {
			return nil, nil
		}
		if n == 1 {
			return &store.WebhookDeliveryJob{ID: "stall"}, nil
		}
		return &store.WebhookDeliveryJob{ID: fmt.Sprintf("fast-%d", n)}, nil
	}
	deliverStalled := func(_ context.Context, job *store.WebhookDeliveryJob) {
		if job.ID == "stall" {
			<-release
			return
		}
		time.Sleep(20 * time.Millisecond)
		fastDone.Add(1)
	}
	done := make(chan struct{})
	go func() {
		runWebhookDeliveryWorkers(ctx, 5, 25, claimStalled, deliverStalled, nil)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for fastDone.Load() < 8 && time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("workers exited before stalled delivery released")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if fastDone.Load() != 8 {
		t.Fatalf("fast deliveries progressed to %d while one endpoint stalled, want 8", fastDone.Load())
	}
	select {
	case <-done:
		t.Fatal("workers returned while stalled delivery still held")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("workers did not exit after stalled delivery released")
	}
}

func isolateWebhookWorkerRows(t *testing.T, f *iamFixture) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.st.Pool.Exec(ctx, `
		update events.webhook_subscriptions
		   set status='paused', disabled_reason='test cleanup'
		 where status <> 'paused'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool.Exec(ctx, `
		update events.webhook_deliveries
		   set status='dead', last_error='test isolation'
		 where status='pending'`); err != nil {
		t.Fatal(err)
	}
}

func seedActiveWebhookSubscription(t *testing.T, f *iamFixture, endpoint string) store.WebhookSubscription {
	t.Helper()
	secret, err := newWebhookSecret()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := f.s.webhookCipher.encrypt([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := f.st.CreateWebhookSubscription(context.Background(), store.WebhookSubscription{
		ID: store.UUIDv7(), WorkspaceID: f.ws.ID, EndpointURL: endpoint,
		EventTypes: []string{"test"}, Status: "active",
		SecretCiphertext: ct, PrimarySecretCiphertext: ct,
	})
	if err != nil {
		t.Fatalf("create active subscription: %v", err)
	}
	return sub
}

func TestProcessWebhooksOnceDeliversInParallel(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	isolateWebhookWorkerRows(t, f)

	const fastJobs = 8
	stallEndpoint := "https://93.184.216.34/parallel-test-stall"
	ids := make([]string, 0, fastJobs+1)
	stallSub := seedActiveWebhookSubscription(t, f, stallEndpoint)
	ids = append(ids, stallSub.ID)
	if err := f.st.EnqueueDelivery(ctx, stallSub.ID, "evt-stall", "weftplane://core", "test", f.ws.ID, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < fastJobs; i++ {
		sub := seedActiveWebhookSubscription(t, f, fmt.Sprintf("https://93.184.216.34/parallel-test-%d", i))
		ids = append(ids, sub.ID)
		if err := f.st.EnqueueDelivery(ctx, sub.ID, fmt.Sprintf("evt-fast-%d", i), "weftplane://core", "test", f.ws.ID, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}

	release := make(chan struct{})
	var fastDone atomic.Int32
	var stallDone atomic.Bool
	f.s.webhookDeliverFn = func(ctx context.Context, job *store.WebhookDeliveryJob) {
		if job.EndpointURL == stallEndpoint {
			<-release
			if err := f.st.MarkDeliveryDelivered(ctx, job.ID, http.StatusOK); err != nil {
				t.Errorf("mark stalled delivered: %v", err)
			}
			stallDone.Store(true)
			return
		}
		time.Sleep(150 * time.Millisecond)
		if err := f.st.MarkDeliveryDelivered(ctx, job.ID, http.StatusOK); err != nil {
			t.Errorf("mark delivered: %v", err)
		}
		fastDone.Add(1)
	}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		f.s.ProcessWebhooksOnce(ctx)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for fastDone.Load() < fastJobs && time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("sweep returned while stalled delivery held; fastDone=%d", fastDone.Load())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if fastDone.Load() != fastJobs {
		t.Fatalf("fast deliveries completed=%d, want %d", fastDone.Load(), fastJobs)
	}
	elapsed := time.Since(start)
	const serialFast = fastJobs * 150 * time.Millisecond
	if elapsed >= serialFast-200*time.Millisecond {
		t.Fatalf("parallel delivery elapsed %v, want materially below serial %v", elapsed, serialFast)
	}
	if stallDone.Load() {
		t.Fatal("stalled delivery finished before release")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sweep did not return after stalled delivery released")
	}
	var delivered int
	if err := f.st.Pool.QueryRow(ctx, `
		select count(*) from events.webhook_deliveries
		 where status='delivered' and subscription_id::text = any($1)`, ids).Scan(&delivered); err != nil {
		t.Fatal(err)
	}
	if delivered != len(ids) {
		t.Fatalf("delivered rows = %d, want %d", delivered, len(ids))
	}
}

func TestClaimDueDeliveryConcurrentClaimsAreRaceSafe(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	isolateWebhookWorkerRows(t, f)

	const total = 24
	for i := 0; i < total; i++ {
		sub := seedActiveWebhookSubscription(t, f, fmt.Sprintf("https://93.184.216.34/claim-race-%d", i))
		if err := f.st.EnqueueDelivery(ctx, sub.ID, fmt.Sprintf("evt-claim-%d", i), "weftplane://core", "test", f.ws.ID, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	start := make(chan struct{})
	var mu sync.Mutex
	seen := map[string]string{}
	var errs []error
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for {
				if ctx.Err() != nil {
					return
				}
				job, err := f.st.ClaimDueDelivery(ctx)
				if err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
					return
				}
				if job == nil {
					return
				}
				mu.Lock()
				if _, dup := seen[job.ID]; dup {
					errs = append(errs, fmt.Errorf("duplicate delivery claim %s", job.ID))
				}
				seen[job.ID] = job.SubscriptionID
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	for {
		job, err := f.st.ClaimDueDelivery(ctx)
		if err != nil {
			t.Fatalf("drain claim: %v", err)
		}
		if job == nil {
			break
		}
		mu.Lock()
		if _, dup := seen[job.ID]; dup {
			errs = append(errs, fmt.Errorf("duplicate delivery claim %s", job.ID))
		}
		seen[job.ID] = job.SubscriptionID
		mu.Unlock()
	}
	if len(errs) > 0 {
		t.Fatalf("concurrent claims: %v", errs)
	}
	if len(seen) != total {
		t.Fatalf("distinct claimed deliveries = %d, want %d", len(seen), total)
	}
	subs := map[string]bool{}
	for _, sub := range seen {
		subs[sub] = true
	}
	if len(subs) != total {
		t.Fatalf("distinct claimed subscriptions = %d, want %d", len(subs), total)
	}
}

func TestWebhookDeliveryWithoutCipherMarksDeadWithoutPanic(t *testing.T) {
	f := newIAMFixture(t, nil)
	ctx := context.Background()
	isolateWebhookWorkerRows(t, f)
	sub := seedActiveWebhookSubscription(t, f, "https://93.184.216.34/no-cipher-delivery")
	if err := f.st.EnqueueDelivery(ctx, sub.ID, "evt-no-cipher", "weftplane://core", "test", f.ws.ID, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	f.s.webhookCipher = nil
	f.s.ProcessWebhooksOnce(ctx)
	var status, lastErr string
	if err := f.st.Pool.QueryRow(ctx, `
		select status, coalesce(last_error,'') from events.webhook_deliveries
		 where subscription_id=$1::uuid`, sub.ID).Scan(&status, &lastErr); err != nil {
		t.Fatal(err)
	}
	if status != "dead" || !strings.Contains(lastErr, "encryption unavailable") {
		t.Fatalf("nil-cipher delivery status=%q error=%q, want dead/encryption unavailable", status, lastErr)
	}
}

func TestWebhookCreateFailsClosedWithoutCipher(t *testing.T) {
	f := newIAMFixture(t, nil)
	base := "/v1/workspaces/" + f.ws.Name + "/webhook_subscriptions"
	subID := store.UUIDv7()
	if _, err := f.st.CreateWebhookSubscription(context.Background(), store.WebhookSubscription{
		ID: subID, WorkspaceID: f.ws.ID, EndpointURL: "https://93.184.216.34/hook",
		EventTypes: []string{"io.weftplane.workspace.updated"}, SchemaVersions: []int{1},
		Status: "active", SecretCiphertext: []byte("ciphertext"), PrimarySecretCiphertext: []byte("ciphertext"),
	}); err != nil {
		t.Fatalf("seed rotation subscription: %v", err)
	}
	f.s.webhookCipher = nil
	w := gapDoReq(t, f, http.MethodPost, base,
		`{"endpointUrl":"https://93.184.216.34/hook","eventTypes":["io.weftplane.workspace.updated"]}`, f.admin, nil)
	if w.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, w), "webhooks-unavailable") {
		t.Fatalf("create without cipher: %d %s", w.Code, w.Body.String())
	}
	for _, action := range []string{":rotate", ":test"} {
		w = gapDoReq(t, f, http.MethodPost, base+"/"+subID+action, "", f.admin, nil)
		if w.Code != http.StatusServiceUnavailable || !strings.HasSuffix(gapProblemType(t, w), "webhooks-unavailable") {
			t.Errorf("%s without cipher: %d %s", action, w.Code, w.Body.String())
		}
	}
}
