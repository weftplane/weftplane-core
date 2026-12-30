package controlstream

// C7 contract tests: the generated Connect client as a stub Weft Agent
// over a real TLS httptest server — §5.2 register, §5.6 replay + ack,
// per-cluster authz, identity-class partitioning, revocation cut.
// Backed by the same postgres testcontainer discipline as the store
// package (skipped without docker).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1"
	"github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1/controlstreamv1connect"
	"github.com/weftplane/weftplane-core/internal/store"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// hubPG starts the shared postgres testcontainer for the controlstream
// package (mirrors the store package's harness; skipped without docker).
func hubPG() (st *store.Store, startErr, fatalErr error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pgc, err := postgres.Run(ctx, "postgres:17-alpine",
		postgres.WithDatabase("weftplane_test"),
		postgres.WithUsername("weft"),
		postgres.WithPassword("weft"),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		return nil, fmt.Errorf("container start: %w", err), nil
	}
	dsn, err := pgc.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return nil, nil, fmt.Errorf("container dsn: %w", err)
	}
	st, err = store.New(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	if err := st.Migrate(ctx); err != nil {
		return nil, nil, fmt.Errorf("migrate: %w", err)
	}
	return st, nil, nil
}

// hubFixture is one test hub: store + ephemeral CA + TLS server with the
// agent CA in the client pool and the hub mounted agent-class.
type hubFixture struct {
	st      *store.Store
	ca      *AgentCA
	hub     *Hub
	rootCAs *x509.CertPool
	srv     *httptest.Server
	url     string
}

func startHub(t *testing.T) *hubFixture {
	return startHubLog(t, nil, nil)
}

func startHubLog(t *testing.T, log *slog.Logger, sink StatusSink) *hubFixture {
	t.Helper()
	st := hubStore(t)
	ca, err := NewEphemeralAgentCA()
	if err != nil {
		t.Fatalf("ephemeral CA: %v", err)
	}
	h := NewHub(st, ca, log, "https://hub.test", sink)
	// Bidi streaming is HTTP/2-only: EnableHTTP2 must precede StartTLS.
	srv := httptest.NewUnstartedServer(h.Handler())
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	srv.TLS.ClientCAs = x509.NewCertPool()
	if !srv.TLS.ClientCAs.AppendCertsFromPEM(caCertPEM(ca)) {
		t.Fatal("agent CA not added to client pool")
	}
	srv.TLS.ClientAuth = tls.VerifyClientCertIfGiven

	root := x509.NewCertPool()
	root.AddCert(srv.Certificate())
	return &hubFixture{st: st, ca: ca, hub: h, rootCAs: root, srv: srv, url: srv.URL}
}

func caCertPEM(ca *AgentCA) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

func uniqueClusterName() string { return "cluster-" + strings.ReplaceAll(store.UUIDv7(), "-", "")[:20] }

var hubPGState struct {
	sync.Mutex
	st       *store.Store
	startErr error
	fatalErr error
	done     bool
}

func hubPGRun() {
	hubPGState.done = true
	hubPGState.st, hubPGState.startErr, hubPGState.fatalErr = hubPG()
}

func hubStore(t *testing.T) *store.Store {
	t.Helper()
	if testing.Short() {
		t.Skip("contract test: skipped with -short")
	}
	hubPGState.Lock()
	if !hubPGState.done {
		hubPGRun()
	}
	startErr, fatalErr, st := hubPGState.startErr, hubPGState.fatalErr, hubPGState.st
	hubPGState.Unlock()
	switch {
	case fatalErr != nil:
		t.Fatalf("postgres integration: %v", fatalErr)
	case startErr != nil:
		t.Skipf("postgres testcontainer unavailable: %v", startErr)
	}
	return st
}

// stubAgent is the fleet side of C7, enough of it to pin the contract.
type stubAgent struct {
	client controlstreamv1connect.ControlStreamClient
}

func dialAgent(fx *hubFixture, certPEM, keyPEM []byte) (*stubAgent, error) {
	tlsCfg := &tls.Config{RootCAs: fx.rootCAs}
	if certPEM != nil {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true}}
	return &stubAgent{client: controlstreamv1connect.NewControlStreamClient(hc, fx.url)}, nil
}

// register performs §5.2 for the fixture's fresh cluster and returns the
// issued credential.
func register(t *testing.T, fx *hubFixture, cluster store.Cluster) (certPEM, keyPEM []byte) {
	t.Helper()
	ctx := context.Background()
	token := "wfpag_" + cluster.ID
	hash := sha256.Sum256([]byte(token))
	if _, err := fx.st.MintAgentBootstrapToken(ctx, cluster.ID, hash[:], "wfpag_", cluster.ID, time.Hour); err != nil {
		t.Fatalf("mint: %v", err)
	}
	agent, err := dialAgent(fx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := connect.NewRequest(&v1.RegisterRequest{
		Nonce: "nonce-1", AgentVersion: "agent-0.1.0",
		Capabilities: []string{"log-proxy"}, SupportedWefteventversion: 1,
		Cluster: cluster.Name,
	})
	req.Header().Set("Authorization", "Bearer "+token)
	resp, err := agent.client.Register(ctx, req)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if resp.Msg.Nonce != "nonce-1" {
		t.Errorf("nonce not reflected: %q", resp.Msg.Nonce)
	}
	return []byte(resp.Msg.ClientCertPem), []byte(resp.Msg.ClientKeyPem)
}

func jsonUnmarshal(b []byte, v any) { _ = json.Unmarshal(b, v) }

func mustEnvelope(t *testing.T, typ, source string) *structpb.Struct {
	t.Helper()
	env, err := envelopeFor(typ, source, subjectCluster("x"))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestC7RegisterConnectReplayAck(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()

	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatalf("register cluster: %v", err)
	}
	certPEM, keyPEM := register(t, fx, cluster)
	got, err := fx.st.GetClusterByID(ctx, cluster.ID)
	if err != nil || got.Status != "connected" || got.ActiveCertFingerprint == nil {
		t.Fatalf("cluster after register = %+v, %v", got, err)
	}

	// The token is burned: a second register is uniformly refused (§5.2
	// rule 1 — a replay is refused and audited).
	agent0, err := dialAgent(fx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = agent0.client.Register(ctx, connect.NewRequest(&v1.RegisterRequest{Nonce: "n2", Cluster: cluster.Name}))
	if err == nil || !strings.Contains(err.Error(), "unauthenticated") {
		t.Errorf("replayed register = %v, want unauthenticated", err)
	}

	// §5.6: connect with the issued cert; first frame is the watermark
	// sync; appended revisions replay in order; the ack advances the hub
	// watermark (only "applied", §5.5).
	agent, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	stream := agent.client.Connect(ctx)
	defer func() { _ = stream.CloseResponse() }()

	manifest := json.RawMessage(`{"crs":["a"]}`)
	if err := fx.st.AppendDesiredState(ctx, cluster.ID, 1, manifest); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send: %v", err)
	}

	f, err := stream.Receive()
	if err != nil {
		t.Fatalf("replay receive: %v", err)
	}
	ds := f.GetDesiredState()
	// jsonb normalizes whitespace — compare the parsed payload.
	var delivered, appended any
	jsonUnmarshal(ds.GetManifestSet(), &delivered)
	jsonUnmarshal(manifest, &appended)
	if ds == nil || ds.Revision != 1 || ds.Cluster != cluster.Name || !reflect.DeepEqual(delivered, appended) {
		t.Fatalf("replayed frame = %+v", ds)
	}
	if envelopeString(f.Envelope, "type") != TypeDesiredState ||
		envelopeString(f.Envelope, "source") != fleetSource() {
		t.Errorf("replay envelope = %v", f.Envelope)
	}

	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 1, Outcome: "applied"}}}); err != nil {
		t.Fatalf("ack send: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := fx.st.GetClusterByID(ctx, cluster.ID)
		if err == nil && c.LastAckedRevision == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("last_acked_revision never advanced (err %v)", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// A frame whose source names another cluster is refused and audited.
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, "/clusters/other-cluster"),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 1, Outcome: "applied"}}}); err != nil {
		t.Fatalf("s1.3 probe send: %v", err)
	}
	if _, err := stream.Receive(); err == nil || !strings.Contains(err.Error(), "permission_denied") {
		t.Errorf("s1.3 violation = %v, want permission_denied", err)
	}
	var n int
	if err := fx.st.Pool.QueryRow(ctx,
		`select count(*) from events.audit_log where action = 'controlstream.frame.refused'`).Scan(&n); err != nil || n == 0 {
		t.Errorf("s1.3 refusal not audited (n=%d, err=%v)", n, err)
	}
}

func TestC7ConnectRequiresAgentCert(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()

	// No client cert: the identity-class check fails closed at the path.
	agent, err := dialAgent(fx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	stream := agent.client.Connect(ctx)
	serr := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, "/clusters/x"),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{}}})
	if serr == nil {
		_, serr = stream.Receive()
	}
	if serr == nil || !strings.Contains(serr.Error(), "unauthenticated") {
		t.Errorf("cert-less connect = %v, want unauthenticated", serr)
	}
}

func TestC7RevocationCutsStream(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()

	oldPoll, oldAppend := revocationPoll.Load(), appendPoll.Load()
	revocationPoll.Store(int64(100 * time.Millisecond))
	appendPoll.Store(int64(50 * time.Millisecond))
	defer func() { revocationPoll.Store(oldPoll); appendPoll.Store(oldAppend) }()

	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
	}

	if err := fx.st.RevokeClusterAtomically(ctx, cluster.ID); err != nil {
		t.Fatal(err)
	}

	// The cut arrives within the poll — a goaway frame or a closed
	// stream is contract-conformant termination.
	deadline := time.Now().Add(5 * time.Second)
	cut := false
	for !cut && time.Now().Before(deadline) {
		f, err := stream.Receive()
		if err != nil {
			cut = true
			break
		}
		if g := f.GetGoaway(); g != nil && g.Reason == "revoked" {
			cut = true
		}
	}
	if !cut {
		t.Fatal("revocation never cut the stream")
	}
}

func TestC7EnvelopeUnit(t *testing.T) {
	env, err := envelopeFor(TypeDesiredState, fleetSource(), subjectCluster("c1"))
	if err != nil {
		t.Fatal(err)
	}
	if envelopeString(env, "type") != TypeDesiredState || envelopeVersion(env) != 1 {
		t.Errorf("envelope = %v", env)
	}
	if err := checkAgentEnvelope(env, "c1"); err == nil {
		t.Error("hub frame accepted on the agent path")
	}
	ack, _ := envelopeFor(TypeAck, agentSource("c1"), "s")
	if err := checkAgentEnvelope(ack, "c1"); err != nil {
		t.Errorf("agent ack refused: %v", err)
	}
	if bearerToken(http.Header{"Authorization": {"Bearer wfpag_x"}}) != "wfpag_x" {
		t.Error("bearer parse")
	}
	if fmt.Sprint(len(agentToHub)) != "5" {
		t.Errorf("agent→hub catalog = %d", len(agentToHub))
	}
}

// connectAgent dials with the given credential and completes the §5.6
// rule 4 watermark handshake.
func connectAgent(t *testing.T, fx *hubFixture, certPEM, keyPEM []byte, cluster store.Cluster) *connect.BidiStreamForClient[v1.StreamFrame, v1.StreamFrame] {
	t.Helper()
	agent, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	stream := agent.client.Connect(context.Background())
	t.Cleanup(func() { _ = stream.CloseResponse() })
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send: %v", err)
	}
	return stream
}

// TestC7RegisterRefusalsAudited pins §5.2 rule 1: every refusal is
// audited, and the wire response is uniform — a stolen valid token cannot
// probe which cluster it belongs to (no validity oracle, review N1).
func TestC7RegisterRefusalsAudited(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()
	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := dialAgent(fx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(reason string) int {
		t.Helper()
		var n int
		if err := fx.st.Pool.QueryRow(ctx,
			`select count(*) from events.audit_log
			  where action = 'controlstream.register.refused' and payload->>'reason' = $1`,
			reason).Scan(&n); err != nil {
			t.Fatalf("audit probe: %v", err)
		}
		return n
	}
	uniform := func(err error, stage string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "unauthenticated") {
			t.Fatalf("%s = %v, want uniform unauthenticated", stage, err)
		}
	}
	// Refusals are counted as deltas: the package shares one testcontainer
	// DB across tests, so other tests' refusal rows are in the table.
	audited := func(reason, stage string, before int) {
		t.Helper()
		if n := refused(reason); n != before+1 {
			t.Errorf("%s refusal audited %d times since baseline %d", stage, n, before)
		}
	}

	// Missing token.
	n0 := refused("missing_token")
	_, err = agent.client.Register(ctx, connect.NewRequest(&v1.RegisterRequest{Nonce: "n", Cluster: cluster.Name}))
	uniform(err, "missing token")
	audited("missing_token", "missing-token", n0)

	// Unknown token.
	n0 = refused("token_refused")
	req := connect.NewRequest(&v1.RegisterRequest{Nonce: "n", Cluster: cluster.Name})
	req.Header().Set("Authorization", "Bearer wfpag_nonesuch")
	_, err = agent.client.Register(ctx, req)
	uniform(err, "unknown token")
	audited("token_refused", "unknown-token", n0)

	// A valid token naming another cluster: refused with the same uniform
	// error — never a distinct permission_denied.
	token := "wfpag_" + store.UUIDv7()
	hash := sha256.Sum256([]byte(token))
	if _, err := fx.st.MintAgentBootstrapToken(ctx, cluster.ID, hash[:], "wfpag_", cluster.ID, time.Hour); err != nil {
		t.Fatal(err)
	}
	n0 = refused("cluster_mismatch")
	req = connect.NewRequest(&v1.RegisterRequest{Nonce: "n", Cluster: cluster.Name + "-elsewhere"})
	req.Header().Set("Authorization", "Bearer "+token)
	_, err = agent.client.Register(ctx, req)
	uniform(err, "cluster mismatch")
	audited("cluster_mismatch", "mismatch", n0)

	// The burned-token replay (§5.2 rule 1) is refused and audited.
	register(t, fx, cluster)
	n0 = refused("token_refused")
	req = connect.NewRequest(&v1.RegisterRequest{Nonce: "n", Cluster: cluster.Name})
	req.Header().Set("Authorization", "Bearer wfpag_"+cluster.ID)
	_, err = agent.client.Register(ctx, req)
	uniform(err, "burned replay")
	audited("token_refused", "burned replay", n0)
}

// TestC7CertRenewalGrace pins §5.10's 24 h dual-cert window in both
// failure orders: the renewal frame lost to a disconnect (old cert still
// accepted, reconnect re-requests renewal) and the frame delivered (new
// cert active).
func TestC7CertRenewalGrace(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()
	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}

	// An agent inside the renewal lead: its cert is active and near expiry.
	oldCert, oldKey, _, oldFP, err := fx.ca.IssueAgentCert(cluster.ID, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.st.RotateAgentCert(ctx, cluster.ID, "sha256:none", oldFP, dualCertGrace); err != nil {
		t.Fatal(err)
	}

	// Order A — the renewal frame is delivered: the agent returns on the
	// new cert, which is active.
	stream := connectAgent(t, fx, oldCert, oldKey, cluster)
	f, err := stream.Receive()
	if err != nil {
		t.Fatalf("renewal frame: %v", err)
	}
	cr := f.GetCertRenewal()
	if cr == nil {
		t.Fatalf("first frame = %T, want cert_renewal", f.Payload)
	}
	if err := fx.st.AppendDesiredState(ctx, cluster.ID, 1, json.RawMessage(`{"r":1}`)); err != nil {
		t.Fatal(err)
	}
	s2 := connectAgent(t, fx, []byte(cr.GetClientCertPem()), []byte(cr.GetClientKeyPem()), cluster)
	if f, err = s2.Receive(); err != nil || f.GetDesiredState().GetRevision() != 1 {
		t.Fatalf("new-cert connect = %v/%v, want replayed revision 1", f.GetDesiredState(), err)
	}

	// Order B — the frame was lost: the agent retries on the old cert
	// inside the window; the reconnect is accepted and re-requests
	// renewal (§5.10: retried on every reconnect).
	if err := fx.st.AppendDesiredState(ctx, cluster.ID, 2, json.RawMessage(`{"r":2}`)); err != nil {
		t.Fatal(err)
	}
	s3 := connectAgent(t, fx, oldCert, oldKey, cluster)
	if f, err = s3.Receive(); err != nil || f.GetDesiredState() == nil {
		t.Fatalf("grace reconnect refused: %v (%v)", f.GetDesiredState(), err)
	}
	if f, err = s3.Receive(); err != nil || f.GetDesiredState().GetRevision() != 2 {
		t.Fatalf("grace replay = %v/%v, want revision 2", f.GetDesiredState(), err)
	}
	if f, err = s3.Receive(); err != nil || f.GetCertRenewal() == nil {
		t.Fatalf("grace reconnect renewal = %T/%v, want cert_renewal", f.Payload, err)
	}

	// The window closes: the replaced cert is dead after 24 h.
	if _, err := fx.st.Pool.Exec(ctx,
		`update iam.clusters set prev_cert_accepted_until = now() - interval '1 second' where id = $1`,
		cluster.ID); err != nil {
		t.Fatal(err)
	}
	agent4, err := dialAgent(fx, oldCert, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	stream4 := agent4.client.Connect(ctx)
	defer func() { _ = stream4.CloseResponse() }()
	serr := stream4.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}})
	if serr == nil {
		_, serr = stream4.Receive()
	}
	if serr == nil || !strings.Contains(serr.Error(), "permission_denied") {
		t.Errorf("post-grace old cert = %v, want permission_denied", serr)
	}
}

// TestC7ResumeWatermarkStatusReport pins the fleet agent's §5.6 rule 4
// carrier: the durable watermark rides StatusReport.applied_fleet_revision
// on connect (Heartbeat has no revision field); revisions through it are
// acked and only the remainder replays.
func TestC7ResumeWatermarkStatusReport(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()
	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := register(t, fx, cluster)
	agent, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	// Not connectAgent: the StatusReport must be the FIRST frame —
	// connectAgent's Ack would take the watermark slot.
	stream := agent.client.Connect(ctx)
	defer func() { _ = stream.CloseResponse() }()

	for rev := int64(1); rev <= 3; rev++ {
		if err := fx.st.AppendDesiredState(ctx, cluster.ID, rev, json.RawMessage(fmt.Sprintf(`{"r":%d}`, rev))); err != nil {
			t.Fatal(err)
		}
	}
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAgentStatus, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Status{Status: &v1.StatusReport{AppliedFleetRevision: 2}}}); err != nil {
		t.Fatal(err)
	}

	if f, err := stream.Receive(); err != nil || f.GetDesiredState().GetRevision() != 3 {
		t.Fatalf("post-watermark replay = %v/%v, want only revision 3", f.GetDesiredState(), err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := fx.st.GetClusterByID(ctx, cluster.ID)
		if err == nil && c.LastAckedRevision == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("watermark never advanced to 2 (err %v)", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestC7LogChunkCapSkipsOversize pins the ruled §5.6 cap: a chunk over
// 256 KiB is skipped so the resume-buffer bound always holds.
func TestC7LogChunkCapSkipsOversize(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()
	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := register(t, fx, cluster)
	stream := connectAgent(t, fx, certPEM, keyPEM, cluster)

	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeLogChunk, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_LogChunk{LogChunk: &v1.LogChunk{Offset: 0, Data: bytes.Repeat([]byte("x"), logChunkCap+1)}}}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeLogChunk, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_LogChunk{LogChunk: &v1.LogChunk{Offset: logChunkCap + 1, Data: []byte("kept")}}}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		fx.hub.mu.Lock()
		r := fx.hub.ring[cluster.ID]
		var got string
		if r != nil {
			r.mu.Lock()
			got = r.buf.String()
			r.mu.Unlock()
		}
		fx.hub.mu.Unlock()
		if got == "kept" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("resume buffer holds %d bytes after oversize skip, want exactly %q", len(got), "kept")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type auditForwardFunc func(ctx context.Context, clusterID string, frame []byte, bundleHash string) error

func (f auditForwardFunc) VerifyAuditForward(ctx context.Context, clusterID string, frame []byte, bundleHash string) error {
	return f(ctx, clusterID, frame, bundleHash)
}

func waitAuditCount(t *testing.T, st *store.Store, clusterID, action, reason string, want int) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		if err := st.Pool.QueryRow(ctx,
			`select count(*) from events.audit_log
			  where action = $1 and resource_id = $2 and coalesce(payload->>'reason','') = $3`,
			action, clusterID, reason).Scan(&n); err != nil {
			t.Fatalf("audit probe: %v", err)
		}
		if n >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s count = %d, want >= %d", action, n, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func sendAuditForward(t *testing.T, fx *hubFixture, cluster store.Cluster, frame []byte, bundleHash string) {
	t.Helper()
	certPEM, keyPEM := register(t, fx, cluster)
	stream := connectAgent(t, fx, certPEM, keyPEM, cluster)
	if err := stream.Send(&v1.StreamFrame{
		Envelope: mustEnvelope(t, TypeAuditForward, agentSource(cluster.Name)),
		Payload:  &v1.StreamFrame_AuditForward{AuditForward: &v1.AuditForward{DecisionFrame: frame, BundleHash: bundleHash}},
	}); err != nil {
		t.Fatal(err)
	}
}

// TestC7AuditForwardReverify pins §5.8 fail-closed relay: frames are never
// appended as verified without an injected re-verifier, and a verifier
// refusal records a denied audit row instead of a success.
func TestC7AuditForwardReverify(t *testing.T) {
	ctx := context.Background()
	frame := []byte(`{"decision":"allow","decisionId":"0192-decision"}`)

	fx := startHub(t)
	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sendAuditForward(t, fx, cluster, frame, "sha256:bundle-a")
	waitAuditCount(t, fx.st, cluster.ID, "controlstream.audit_forward.refused", "verifier_unavailable", 1)

	fx2 := startHub(t)
	fx2.hub.SetAuditForwardVerifier(auditForwardFunc(func(context.Context, string, []byte, string) error { return nil }))
	cluster2, err := fx2.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sendAuditForward(t, fx2, cluster2, frame, "sha256:bundle-b")
	waitAuditCount(t, fx2.st, cluster2.ID, "agent.audit_forward", "", 1)
	var verified string
	if err := fx2.st.Pool.QueryRow(ctx,
		`select payload->>'verified' from events.audit_log
		  where action = 'agent.audit_forward' and resource_id = $1 limit 1`, cluster2.ID).Scan(&verified); err != nil {
		t.Fatal(err)
	}
	if verified != "true" {
		t.Fatalf("verified = %q, want true", verified)
	}

	fx3 := startHub(t)
	fx3.hub.SetAuditForwardVerifier(auditForwardFunc(func(context.Context, string, []byte, string) error {
		return errors.New("bundle revoked")
	}))
	cluster3, err := fx3.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sendAuditForward(t, fx3, cluster3, frame, "sha256:bundle-c")
	waitAuditCount(t, fx3.st, cluster3.ID, "controlstream.audit_forward.refused", "verification_failed", 1)
	var appended int
	if err := fx3.st.Pool.QueryRow(ctx,
		`select count(*) from events.audit_log where action = 'agent.audit_forward' and resource_id = $1`,
		cluster3.ID).Scan(&appended); err != nil {
		t.Fatal(err)
	}
	if appended != 0 {
		t.Fatalf("refused audit-forward appended %d success rows", appended)
	}
}

// TestC7RegisterDropsPrivateKey pins the condition on hub-side key
// generation: generate → marshal → send → DROP. No log line and no store
// column carries the key material.
func TestC7RegisterDropsPrivateKey(t *testing.T) {
	logs := &bytes.Buffer{}
	fx := startHubLog(t, slog.New(slog.NewTextHandler(logs, nil)), nil)
	ctx := context.Background()
	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, keyPEM := register(t, fx, cluster)
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("issued key is not PEM")
	}
	keyDER := block.Bytes
	leaks := []string{string(keyPEM),
		base64.StdEncoding.EncodeToString(keyDER),
		base64.RawStdEncoding.EncodeToString(keyDER),
		hex.EncodeToString(keyDER)}
	for _, s := range leaks {
		if strings.Contains(logs.String(), s) {
			t.Error("agent private key material found in hub logs")
		}
	}
	persisted := func(query string, args ...any) {
		t.Helper()
		rows, err := fx.st.Pool.Query(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			vals, err := rows.Values()
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range vals {
				switch b := v.(type) {
				case []byte:
					if bytes.Contains(b, keyDER) {
						t.Error("agent private key DER persisted in store")
					}
				case string:
					for _, s := range leaks {
						if strings.Contains(b, s) {
							t.Error("agent private key material persisted in store")
						}
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	persisted(`select * from iam.clusters where id = $1`, cluster.ID)
	persisted(`select * from iam.agent_bootstrap_tokens where cluster_id = $1`, cluster.ID)
}

// TestC7DesiredStateQuota pins the §5.6 rule 1 per-message quota
// (hub-enforced): an oversize manifest is refused at append — the
// projector re-derives — and nothing is stored.
func TestC7DesiredStateQuota(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()
	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatal(err)
	}
	oversize := json.RawMessage(bytes.Repeat([]byte("a"), store.MaxDesiredStateBytes+1))
	if err := fx.st.AppendDesiredState(ctx, cluster.ID, 1, oversize); !errors.Is(err, store.ErrDesiredStateTooLarge) {
		t.Fatalf("oversize append = %v, want ErrDesiredStateTooLarge", err)
	}
	if rows, err := fx.st.UnackedDesiredState(ctx, cluster.ID); err != nil || len(rows) != 0 {
		t.Fatalf("oversize row stored: %d rows, %v", len(rows), err)
	}
	// A valid-JSON manifest at exactly the quota is accepted.
	atQuota := json.RawMessage(`{"pad":"` + strings.Repeat("a", store.MaxDesiredStateBytes-10) + `"}`)
	if err := fx.st.AppendDesiredState(ctx, cluster.ID, 1, atQuota); err != nil {
		t.Fatalf("at-quota append refused: %v", err)
	}
}

// TestC7FleetDesiredStateDelivery pins the push path: a
// Fleet-produced row (jsonb-wrapped) delivers on the wire as the verbatim
// manifest_set with its digest/signature (§5.5) — the envelope never
// leaks to the agent.
func TestC7FleetDesiredStateDelivery(t *testing.T) {
	fx := startHub(t)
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

	manifestSet := bytes.Repeat([]byte{0x1f, 0x8b, 0x03, 0x00}, 64)
	if err := fx.st.AppendFleetDesiredState(ctx, cluster.ID, 1, manifestSet, "sha256:deadbeef", "kms://sig"); err != nil {
		t.Fatalf("fleet append: %v", err)
	}
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send: %v", err)
	}
	f, err := stream.Receive()
	if err != nil {
		t.Fatalf("replay receive: %v", err)
	}
	ds := f.GetDesiredState()
	if ds == nil || ds.Revision != 1 || ds.Cluster != cluster.Name {
		t.Fatalf("delivered frame = %+v", ds)
	}
	if ds.DigestSet != "sha256:deadbeef" || ds.SignatureRef != "kms://sig" {
		t.Errorf("digest/sig = %q/%q, want sha256:deadbeef/kms://sig", ds.DigestSet, ds.SignatureRef)
	}
	if !bytes.Equal(ds.ManifestSet, manifestSet) {
		t.Errorf("manifest_set = %d bytes, want the verbatim %d-byte set", len(ds.ManifestSet), len(manifestSet))
	}
}

// Cursor-paged replay: 130 unacked rows (replayBatch+2) deliver each
// revision exactly once, in order — the earlier refill re-SELECTed the
// whole backlog on every appends tick and re-sent unacked rows (the
// duplicate-resend window the cursor closes).
func TestC7ReplayPagesPastCursor(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()

	oldPoll := appendPoll.Load()
	appendPoll.Store(int64(50 * time.Millisecond))
	t.Cleanup(func() { appendPoll.Store(oldPoll) })

	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatalf("register cluster: %v", err)
	}
	certPEM, keyPEM := register(t, fx, cluster)

	const total = replayBatch + 2
	manifest := json.RawMessage(`{"crs":["page"]}`)
	for rev := int64(1); rev <= total; rev++ {
		if err := fx.st.AppendDesiredState(ctx, cluster.ID, rev, manifest); err != nil {
			t.Fatalf("append %d: %v", rev, err)
		}
	}

	agent, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	stream := agent.client.Connect(ctx)
	defer func() { _ = stream.CloseResponse() }()

	// §5.6 rule 4: the first frame is the watermark sync.
	if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send: %v", err)
	}

	seen := map[int64]int{}
	deadline := time.Now().Add(20 * time.Second)
	for len(seen) < total && time.Now().Before(deadline) {
		f, err := stream.Receive()
		if err != nil {
			t.Fatalf("receive (%d of %d delivered): %v", len(seen), total, err)
		}
		if ds := f.GetDesiredState(); ds != nil {
			seen[int64(ds.Revision)]++
			if err := stream.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
				Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: ds.Revision, Outcome: "applied"}}}); err != nil {
				t.Fatalf("ack send: %v", err)
			}
		}
	}
	if len(seen) != total {
		t.Fatalf("delivered %d of %d revisions within deadline", len(seen), total)
	}
	for rev := int64(1); rev <= total; rev++ {
		if n := seen[rev]; n != 1 {
			t.Fatalf("revision %d delivered %d times, want exactly once", rev, n)
		}
	}
}

// A rejected apply must not strand the revision —
// the next connection replays it; once applied, it stops.
func TestC7FailedApplyAckRedelivers(t *testing.T) {
	fx := startHub(t)
	ctx := context.Background()

	oldPoll := appendPoll.Load()
	appendPoll.Store(int64(50 * time.Millisecond))
	t.Cleanup(func() { appendPoll.Store(oldPoll) })

	cluster, err := fx.st.RegisterCluster(ctx, uniqueClusterName(), nil)
	if err != nil {
		t.Fatalf("register cluster: %v", err)
	}
	certPEM, keyPEM := register(t, fx, cluster)

	if err := fx.st.AppendDesiredState(ctx, cluster.ID, 1, json.RawMessage(`{"crs":["rd"]}`)); err != nil {
		t.Fatalf("append: %v", err)
	}
	awaitAck := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var n int
			if err := fx.st.Pool.QueryRow(ctx,
				`select count(*) from events.agent_desired_state
				 where cluster_id = $1::uuid and revision = 1 and acked_at is not null and ack_outcome = $2`,
				cluster.ID, want).Scan(&n); err == nil && n == 1 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("ack %q never landed", want)
	}

	// Attempt 1: delivered, agent rejects.
	agent, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	stream1 := agent.client.Connect(ctx)
	if err := stream1.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send: %v", err)
	}
	var got *v1.DesiredState
	deadline := time.Now().Add(10 * time.Second)
	for got == nil && time.Now().Before(deadline) {
		f, err := stream1.Receive()
		if err != nil {
			t.Fatalf("receive 1: %v", err)
		}
		if ds := f.GetDesiredState(); ds != nil {
			got = ds
		}
	}
	if got == nil || got.Revision != 1 {
		t.Fatalf("first delivery = %+v, want revision 1", got)
	}
	if err := stream1.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 1, Outcome: "rejected:schema"}}}); err != nil {
		t.Fatalf("reject send: %v", err)
	}
	awaitAck("rejected:schema")
	_ = stream1.CloseResponse()

	// Attempt 2 (reconnect): the rejected revision is redelivered.
	agent2, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	stream2 := agent2.client.Connect(ctx)
	defer func() { _ = stream2.CloseResponse() }()
	if err := stream2.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send 2: %v", err)
	}
	got = nil
	deadline = time.Now().Add(10 * time.Second)
	for got == nil && time.Now().Before(deadline) {
		f, err := stream2.Receive()
		if err != nil {
			t.Fatalf("receive 2: %v", err)
		}
		if ds := f.GetDesiredState(); ds != nil {
			got = ds
		}
	}
	if got == nil || got.Revision != 1 {
		t.Fatalf("redelivery = %+v, want revision 1 again", got)
	}
	if err := stream2.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 1, Outcome: "applied"}}}); err != nil {
		t.Fatalf("applied send: %v", err)
	}
	awaitAck("applied")

	// Attempt 3: applied — no further delivery while the window runs.
	agent3, err := dialAgent(fx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ctx3, cancel3 := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel3()
	stream3 := agent3.client.Connect(ctx3)
	defer func() { _ = stream3.CloseResponse() }()
	if err := stream3.Send(&v1.StreamFrame{Envelope: mustEnvelope(t, TypeAck, agentSource(cluster.Name)),
		Payload: &v1.StreamFrame_Ack{Ack: &v1.Ack{Revision: 0, Outcome: "applied"}}}); err != nil {
		t.Fatalf("watermark send 3: %v", err)
	}
	for {
		f, err := stream3.Receive()
		if err != nil {
			break // context/window expiry ends the probe
		}
		if ds := f.GetDesiredState(); ds != nil {
			t.Fatalf("unexpected delivery after applied: revision %d", ds.Revision)
		}
	}
}
