package controlstream

// Fleet relay tests: the projector's pull pass against
// stub Fleet clients and the real store, and the status sink's identity
// resolution. The generated surface is exercised via its interfaces, so
// no network is involved; store legs ride the shared testcontainer.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1"
	fleetinternalv1 "github.com/weftplane/weftplane-core/internal/fleetinternalv1"
	"github.com/weftplane/weftplane-core/internal/store"
)

type stubDesiredState struct {
	mu   sync.Mutex
	resp map[string]*fleetinternalv1.GetCurrentResponse
	errs map[string]error
}

func (s *stubDesiredState) setCurrent(cluster string, rev uint64, manifestSet []byte, digest, sigRef string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resp == nil {
		s.resp = map[string]*fleetinternalv1.GetCurrentResponse{}
	}
	s.resp[cluster] = &fleetinternalv1.GetCurrentResponse{
		Revision: rev, ManifestSet: manifestSet, DigestSet: digest, SignatureRef: sigRef,
	}
}

func (s *stubDesiredState) GetCurrent(_ context.Context, req *connect.Request[fleetinternalv1.GetCurrentRequest]) (*connect.Response[fleetinternalv1.GetCurrentResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err, ok := s.errs[req.Msg.Cluster]; ok {
		return nil, err
	}
	resp, ok := s.resp[req.Msg.Cluster]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("cluster not governed"))
	}
	return connect.NewResponse(resp), nil
}

func TestFleetProjectorRefresh(t *testing.T) {
	st := hubStore(t)
	ctx := context.Background()
	c1, err := st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatalf("register c1: %v", err)
	}
	c2, err := st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatalf("register c2: %v", err)
	}
	stub := &stubDesiredState{}
	p := NewProjector(st, stub, nil)

	manifestSet := []byte{0x1f, 0x8b, 0x07, 0x00}
	stub.setCurrent(c1.Name, 3, manifestSet, "sha256:d3", "kms://r3")
	p.Refresh(ctx)

	rows, err := st.UnackedDesiredState(ctx, c1.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("c1 rows = %d, %v; want 1", len(rows), err)
	}
	got, digest, sigRef, ok := store.DecodeFleetManifest(rows[0].Manifest)
	if !ok || !bytesEqual(got, manifestSet) || digest != "sha256:d3" || sigRef != "kms://r3" {
		t.Fatalf("c1 append did not land: ok=%v digest=%q sig=%q", ok, digest, sigRef)
	}
	// c2 is ungoverned — GetCurrent NotFound is skipped, never fatal.
	if rows, err := st.UnackedDesiredState(ctx, c2.ID); err != nil || len(rows) != 0 {
		t.Fatalf("c2 rows = %d, %v; want 0", len(rows), err)
	}

	// Deterministic re-pulls are deduped by the monotonic guard; a source
	// generation bump lands as a new revision.
	p.Refresh(ctx)
	if rows, _ := st.UnackedDesiredState(ctx, c1.ID); len(rows) != 1 {
		t.Fatalf("second pass rows = %d; want 1 (dedupe)", len(rows))
	}
	stub.setCurrent(c1.Name, 4, manifestSet, "sha256:d4", "kms://r4")
	p.Refresh(ctx)
	if hi, err := st.HighestDesiredRevision(ctx, c1.ID); err != nil || hi != 4 {
		t.Fatalf("watermark = %d, %v; want 4", hi, err)
	}

	// Over-quota sets and revision 0 never land.
	stub.setCurrent(c1.Name, 5, make([]byte, store.MaxDesiredStateBytes+1), "", "")
	stub.setCurrent(c2.Name, 0, []byte{0x01}, "", "")
	p.Refresh(ctx)
	if hi, _ := st.HighestDesiredRevision(ctx, c1.ID); hi != 4 {
		t.Fatalf("oversize landed: watermark %d, want 4", hi)
	}
	if hi, _ := st.HighestDesiredRevision(ctx, c2.ID); hi != 0 {
		t.Fatalf("revision 0 landed: watermark %d, want 0", hi)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type stubStatusIngest struct {
	mu   sync.Mutex
	last *fleetinternalv1.StatusReportRequest
}

func (s *stubStatusIngest) Report(_ context.Context, req *connect.Request[fleetinternalv1.StatusReportRequest]) (*connect.Response[fleetinternalv1.StatusReportResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = req.Msg
	return connect.NewResponse(&fleetinternalv1.StatusReportResponse{}), nil
}

func TestFleetStatusSinkRelay(t *testing.T) {
	st := hubStore(t)
	ctx := context.Background()
	c, err := st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	stub := &stubStatusIngest{}
	sink := NewFleetStatusSink(st, stub, nil)

	rep := &v1.StatusReport{AppliedFleetRevision: 7, AgentVersion: "agent-1.2"}
	if err := sink.ReportStatus(ctx, c.ID, rep); err != nil {
		t.Fatalf("relay: %v", err)
	}
	if stub.last == nil || stub.last.Cluster != c.Name {
		t.Fatalf("relayed cluster = %+v, want name %q", stub.last, c.Name)
	}
	if stub.last.Report != rep {
		t.Fatal("report frame was not relayed verbatim")
	}

	// An unknown cluster id resolves to an error, never a fabricated name.
	if err := sink.ReportStatus(ctx, store.UUIDv7(), rep); err == nil {
		t.Error("unknown cluster relayed without error")
	}
}

func TestDialFleet(t *testing.T) {
	fc := DialFleet("https://fleet.test:9443/", nil)
	if fc == nil || fc.DesiredState == nil || fc.StatusIngest == nil {
		t.Fatal("dial produced nil clients")
	}
}

// A nil transport must default, not nil-panic on the first RPC.
func TestDialFleetNilTransport(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	fc := DialFleet(srv.URL, nil)
	if _, err := fc.StatusIngest.Report(context.Background(), connect.NewRequest(
		&fleetinternalv1.StatusReportRequest{Cluster: "c", Report: &v1.StatusReport{}})); err == nil {
		t.Fatal("expected a connect error from an empty server, got nil")
	}
}

type stubSink struct {
	mu    sync.Mutex
	calls int
}

func (s *stubSink) ReportStatus(context.Context, string, *v1.StatusReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return nil
}

func (s *stubSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// TestC7StatusFanInQuota pins the bounded fan-in relay: an agent status
// report over the conditions cap is dropped at the hub (the stream
// survives; the next tick re-reports), under-cap reports relay.
func TestC7StatusFanInQuota(t *testing.T) {
	sink := &stubSink{}
	fx := startHubLog(t, nil, sink)
	ctx := context.Background()

	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatalf("register cluster: %v", err)
	}
	certPEM, keyPEM := register(t, fx, cluster)
	agent, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	stream := agent.client.Connect(ctx)
	defer func() { _ = stream.CloseResponse() }()
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send: %v", err)
	}

	statusFrame := func(n int) *v1.StreamFrame {
		rep := &v1.StatusReport{AgentVersion: "agent-1.0"}
		for i := 0; i < n; i++ {
			rep.Conditions = append(rep.Conditions, &v1.ConditionSnapshot{Kind: "AgentRelease", Name: "r", Status: "True"})
		}
		return &v1.StreamFrame{Envelope: mustEnvelope(t, TypeAgentStatus, agentSource(cluster.Name)),
			Payload: &v1.StreamFrame_Status{Status: rep}}
	}
	if err := stream.Send(statusFrame(maxStatusConditions + 1)); err != nil {
		t.Fatalf("over-cap status send: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sink.count() > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if sink.count() != 0 {
		t.Fatalf("over-cap report relayed %d times, want 0", sink.count())
	}

	if err := stream.Send(statusFrame(maxStatusConditions)); err != nil {
		t.Fatalf("under-cap status send: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sink.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if sink.count() != 1 {
		t.Fatalf("under-cap report relayed %d times, want 1", sink.count())
	}
}
