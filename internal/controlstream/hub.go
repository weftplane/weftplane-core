package controlstream

// The C7 control-stream hub (design-fleet.md §5, design-core.md §3.3):
// registration (§5.2) and the bidirectional control stream (§5.4-§5.6).
// Delivery is at-least-once: unacked rows replay in revision
// order on (re)connect; the hub holds frames under backpressure, never
// drops. Per-cluster authz and identity-class partitioning
// are enforced on every frame; violations are denied+audited.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	v1 "github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1"
	"github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1/controlstreamv1connect"
	"github.com/weftplane/weftplane-core/internal/metrics"
	"github.com/weftplane/weftplane-core/internal/store"
)

const (
	// maxInFlight is the per-connection quota: ≤ 16 unacked desired-state
	// revisions (§5.6 rule 1).
	maxInFlight = 16
	// certRenewalLead: renew when < 7 d of validity remains (§5.10).
	certRenewalLead = 7 * 24 * time.Hour
	agentCertTTL    = 30 * 24 * time.Hour
	// dualCertGrace is the §5.10 acceptance window for the replaced cert:
	// a renewal frame lost to a disconnect cannot brick the agent — the
	// reconnect on the old cert is accepted and re-requests renewal.
	dualCertGrace = 24 * time.Hour
	// logBufferBytes is the per-cluster LogChunk resume buffer
	// (design-core.md §5.7).
	logBufferBytes = 256 * 1024
	// logChunkCap is the ruled §5.6 LogChunk payload cap: the hub skips
	// larger chunks so the resume-buffer bound always holds.
	logChunkCap = 256 * 1024
	// replayBatch bounds one refill page (cursor-paged replay — the
	// hub never re-SELECTs the whole unacked backlog).
	replayBatch = 128
	// maxStatusConditions bounds the fan-in relay leg: conditions beyond
	// this (or a report over the per-message quota) are dropped, not
	// relayed to Fleet.
	maxStatusConditions = 64
)

// Timers are vars so the contract tests can run the real loops fast; the
// production values are set at boot. The retunable ones are atomics:
// lingering ticker goroutines from a torn-down stream in one test race
// the next test's retune of a plain package var (race-detector finding,
// fleet-relay round).
var (
	// heartbeatDeadline: unreachable after 3 missed 15 s heartbeats (§5.6).
	heartbeatDeadline = 45 * time.Second
	// revocationPoll bounds revocation propagation (§5.1: within 60 s).
	revocationPoll = newDuration(15 * time.Second)
	// appendPoll drives the ring owner's push loop (the projector's notify
	// is an optimization; polling is correct at-least-once).
	appendPoll = newDuration(2 * time.Second)
)

func newDuration(d time.Duration) *atomic.Int64 {
	var a atomic.Int64
	a.Store(int64(d))
	return &a
}

// StatusSink receives agent condition fan-in (§6.6 step 6: Core is the
// sole .status writer; FleetStatusSink relays to Fleet's StatusIngest).
type StatusSink interface {
	ReportStatus(ctx context.Context, clusterID string, rep *v1.StatusReport) error
}

// Hub implements weftplane.controlstream.v1.ControlStream.
type Hub struct {
	st            *store.Store
	ca            *AgentCA
	log           *slog.Logger
	hubEndpoint   string
	status        StatusSink
	auditVerifier AuditForwardVerifier

	mu   sync.Mutex
	ring map[string]*logRing
}

// AuditForwardVerifier re-verifies a per-cluster Gate decision frame
// before the hub appends it to the management audit chain (§5.8). The
// management-Gate profile injects the semantic verifier via
// SetAuditForwardVerifier; with no verifier configured frames are refused
// fail-closed, never appended as verified.
type AuditForwardVerifier interface {
	VerifyAuditForward(ctx context.Context, clusterID string, frame []byte, bundleHash string) error
}

// NewHub wires the hub. A nil ca disables Register (fail closed at the
// method); a nil status sink drops condition fan-in.
func NewHub(st *store.Store, ca *AgentCA, log *slog.Logger, hubEndpoint string, status StatusSink) *Hub {
	if log == nil {
		log = slog.Default()
	}
	return &Hub{st: st, ca: ca, log: log, hubEndpoint: hubEndpoint, status: status, ring: map[string]*logRing{}}
}

// SetAuditForwardVerifier injects the management-chain re-verifier.
func (h *Hub) SetAuditForwardVerifier(v AuditForwardVerifier) {
	h.auditVerifier = v
}

func (h *Hub) refreshMetrics() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	connected, lag, err := h.st.HubConnectionStats(ctx)
	if err != nil {
		h.log.Warn("hub metrics refresh failed", "err", err)
		return
	}
	metrics.HubConnectedAgents.Set(float64(connected))
	metrics.HubDispatchLagSeconds.Set(lag)
}

// Handler mounts the ControlStream service with per-path identity-class
// enforcement: Connect demands a verified agent/{cluster-id} client
// certificate; Register authenticates by bootstrap token alone (§5.1
// authn mode 1). On a plaintext dev listener Connect refuses everything
// (fail closed) and Register works — the documented dev posture.
func (h *Hub) Handler() http.Handler {
	_, next := controlstreamv1connect.NewControlStreamHandler(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == controlstreamv1connect.ControlStreamConnectProcedure {
			peer, err := agentPeer(r)
			if err != nil {
				httpxProblem(w, http.StatusUnauthorized, err.Error())
				return
			}
			next.ServeHTTP(w, r.WithContext(withAgentPeer(r.Context(), peer)))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Register performs §5.2: validate the one-time token (hashed, unexpired,
// unused, unrevoked cluster), check the nonce, issue the agent cert, burn
// the token, flip the registry to connected, and return the resume
// watermark. Uniform unauthenticated on every refusal — burned, expired,
// unknown, and cluster-mismatched are indistinguishable on the wire (§7.1
// rejection discipline; §5.2 rule 1: every refusal is audited).
func (h *Hub) Register(ctx context.Context, req *connect.Request[v1.RegisterRequest]) (*connect.Response[v1.RegisterResponse], error) {
	if h.ca == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("agent cert issuance is not configured"))
	}
	if req.Msg.Nonce == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("nonce required"))
	}
	token := bearerToken(req.Header())
	if token == "" {
		return nil, h.refuse(ctx, "", "missing_token", nil)
	}
	hash := sha256.Sum256([]byte(token))

	cluster, err := h.st.TokenCluster(ctx, hash[:])
	if err != nil {
		return nil, h.refuse(ctx, "", "token_refused", nil)
	}
	if req.Msg.Cluster != cluster.Name {
		// Pre-burn refusal: the uniform response keeps a stolen valid token
		// from probing which cluster it belongs to (no validity oracle).
		return nil, h.refuse(ctx, cluster.ID, "cluster_mismatch", map[string]any{
			"declared": req.Msg.Cluster, "token_cluster": cluster.Name,
		})
	}

	certPEM, keyPEM, caBundle, fingerprint, err := h.ca.IssueAgentCert(cluster.ID, agentCertTTL)
	if err != nil {
		return nil, h.internalErr("register.cert_issuance", err)
	}

	// The burn is the single-winner serialization point: a concurrent
	// registration (or a revocation landing mid-handshake) loses here.
	burnedID, err := h.st.BurnAgentBootstrapToken(ctx, hash[:])
	if err != nil {
		return nil, h.refuse(ctx, cluster.ID, "burn_refused", nil)
	}
	if burnedID != cluster.ID {
		return nil, connect.NewError(connect.CodeInternal, errors.New("token resolved to a foreign cluster"))
	}

	if err := h.st.ClusterConnected(ctx, cluster.ID, req.Msg.AgentVersion, fingerprint, req.Msg.SupportedWefteventversion, req.Msg.Capabilities); err != nil {
		return nil, h.internalErr("register.cluster_connected", err)
	}
	h.refreshMetrics()
	watermark, err := h.st.HighestDesiredRevision(ctx, cluster.ID)
	if err != nil {
		return nil, h.internalErr("register.highest_revision", err)
	}
	cfg, err := hubConfig(h.hubEndpoint)
	if err != nil {
		return nil, h.internalErr("register.hub_config", err)
	}
	return connect.NewResponse(&v1.RegisterResponse{
		ClientCertPem:     string(certPEM),
		ClientKeyPem:      string(keyPEM),
		CaBundle:          string(caBundle),
		HubConfig:         cfg,
		RevisionWatermark: uint64(watermark), // #nosec G115 -- watermark is a non-negative revision counter
		Nonce:             req.Msg.Nonce,
	}), nil
}

// pushState is one connection's replay window: rows held for push, the
// unacked-in-flight count, and the replay cursor — the highest revision
// fetched so far; the next page fetches strictly past it, so a held page
// is never re-SELECTed (and never re-sent) while the connection lives.
type pushState struct {
	rows     []store.DesiredStateRow
	inFlight int
	cursor   int64
}

// Connect runs one agent's control stream (§5.4-§5.6).
func (h *Hub) Connect(ctx context.Context, stream *connect.BidiStream[v1.StreamFrame, v1.StreamFrame]) error {
	peer := agentPeerFrom(ctx)
	if peer == nil {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("verified agent client certificate required"))
	}
	cluster, err := h.st.GetClusterByID(ctx, peer.ClusterID)
	if errors.Is(err, store.ErrNotFound) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("unknown cluster"))
	}
	if err != nil {
		return h.internalErr("connect.get_cluster", err)
	}
	if cluster.RevokedAt != nil {
		h.deny(ctx, cluster.ID, "controlstream.connect.revoked", nil)
		return connect.NewError(connect.CodePermissionDenied, errors.New("cluster revoked"))
	}
	// §5.2 rule 5 + §5.10: the active fingerprint is required; the replaced
	// cert stays acceptable through the 24 h dual-cert window so a renewal
	// frame lost to a disconnect cannot brick the agent. A fresh bootstrap
	// clears the window — the pre-renewal cert is dead at re-registration.
	if !agentCertAccepted(cluster, peer.Fingerprint) {
		h.deny(ctx, cluster.ID, "controlstream.connect.stale_cert", nil)
		return connect.NewError(connect.CodePermissionDenied, errors.New("superseded client certificate"))
	}
	h.refreshMetrics()
	defer h.refreshMetrics()

	// One writer owns stream.Send (connect handler conns are not safe for
	// concurrent Send). The handler must never return while the writer
	// still holds a frame: connect finalizes the h2 response on return and
	// a late write panics the process. drain() closes the channel then
	// waits (bounded — the agent may have vanished) for the writer to
	// finish handing frames to the transport; the writer recovers the h2
	// stack's write-after-reset panic and reports it as a send error.
	send := make(chan *v1.StreamFrame, maxInFlight)
	streamErr := make(chan error, 1)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer func() {
			if r := recover(); r != nil {
				select {
				case streamErr <- fmt.Errorf("send failed: %v", r):
				default:
				}
			}
		}()
		for f := range send {
			if err := sendFrame(ctx, stream, f); err != nil {
				select {
				case streamErr <- err:
				default:
				}
				return
			}
		}
	}()
	var closeOnce sync.Once
	drain := func() {
		closeOnce.Do(func() { close(send) })
		select {
		case <-writerDone:
		case <-time.After(5 * time.Second):
		}
	}
	defer drain()

	// §5.6 rule 4: the agent's first frame is its durable watermark.
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	if err := checkAgentEnvelope(first.Envelope, cluster.Name); err != nil {
		h.deny(ctx, cluster.ID, "controlstream.frame.refused", map[string]any{"reason": err.Error()})
		return connect.NewError(connect.CodePermissionDenied, err)
	}
	// §5.6 rule 4: the agent's first frame is its durable watermark, on
	// either carrier — an applied Ack, or the fleet agent's
	// StatusReport.applied_fleet_revision (Heartbeat carries no revision).
	// A StatusReport later in the stream is a status read, not a watermark
	// command; only the connect frame syncs.
	if ack := first.GetAck(); ack != nil && ack.Outcome == "applied" {
		rev, err := wireRevision(ack.Revision)
		if err != nil {
			return err
		}
		if err := h.st.AckThrough(ctx, cluster.ID, rev); err != nil {
			return h.internalErr("connect.ack_through", err)
		}
	} else if st := first.GetStatus(); st != nil && st.GetAppliedFleetRevision() > 0 {
		rev, err := wireRevision(st.GetAppliedFleetRevision())
		if err != nil {
			return err
		}
		if err := h.st.AckThrough(ctx, cluster.ID, rev); err != nil {
			return h.internalErr("connect.ack_through", err)
		}
	}

	push := &pushState{}
	// Refill drains the held page, or — once it drained — fetches the
	// next replayBatch-sized page strictly past the cursor. Rows are held,
	// never dropped: a page that doesn't drain blocks the next
	// fetch instead of losing frames. Fetch failures log on state transition:
	// the appends tick would otherwise warn every
	// interval per stuck connection for the whole outage.
	fetchFailing := false
	refill := func() {
		if len(push.rows) > 0 {
			h.push(ctx, cluster, push, send)
			return
		}
		rows, err := h.st.UnackedDesiredStateAfter(ctx, cluster.ID, push.cursor, replayBatch)
		if err != nil {
			if !fetchFailing {
				h.log.Warn("replay page fetch failing", "cluster", cluster.ID, "err", err)
				fetchFailing = true
			}
			return
		}
		if fetchFailing {
			h.log.Info("replay page fetch recovered", "cluster", cluster.ID)
			fetchFailing = false
		}
		if len(rows) == 0 {
			return
		}
		push.cursor = rows[len(rows)-1].Revision
		push.rows = rows
		h.push(ctx, cluster, push, send)
	}
	refill()

	// Renewal (§5.10): a cert inside the lead window is renewed over the
	// established stream — never over a fresh bootstrap connection.
	if peer.ExpiresAt != nil && time.Until(*peer.ExpiresAt) < certRenewalLead {
		if err := h.renew(ctx, cluster, peer.Fingerprint, send); err != nil {
			if errors.Is(err, errRenewalHeld) {
				return connect.NewError(connect.CodeInternal, err)
			}
			return h.internalErr("connect.renew", err)
		}
	}

	recv := make(chan *v1.StreamFrame, 8)
	go func() {
		for {
			f, err := stream.Receive()
			if err != nil {
				// Non-blocking: streamErr is cap-1 and the main loop may
				// already be gone (raced teardown) — a blocking send here
				// would leak this goroutine on the stream's own error.
				select {
				case streamErr <- err:
				default:
				}
				return
			}
			recv <- f
		}
	}()

	watchdog := time.NewTimer(heartbeatDeadline)
	defer watchdog.Stop()
	revocation := time.NewTicker(time.Duration(revocationPoll.Load()))
	defer revocation.Stop()
	appends := time.NewTicker(time.Duration(appendPoll.Load()))
	defer appends.Stop()

	for {
		select {
		case err := <-streamErr:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case f := <-recv:
			watchdog.Reset(heartbeatDeadline)
			if err := h.handleAgentFrame(ctx, cluster, push, send, refill, f); err != nil {
				return err
			}
		case <-appends.C:
			h.refreshMetrics()
			refill()
		case <-revocation.C:
			c, err := h.st.GetClusterByID(ctx, cluster.ID)
			if err == nil && c.RevokedAt != nil {
				_ = trySend(send, goawayFrame(cluster, "revoked"))
				return nil
			}
		case <-watchdog.C:
			if err := h.st.ClusterUnreachable(ctx, cluster.ID); err != nil {
				h.log.Warn("unreachable mark failed", "cluster", cluster.ID, "err", err)
			}
			return nil
		}
	}
}

// sendBackoff spaces the in-connection retries for a failed Send
// (ledgered from the C7 relay work): a sub-second transport hiccup no
// longer tears the stream down — a teardown costs the agent a reconnect
// plus a full replay pass. Past the retries the failure is terminal
// (streamErr → teardown); the sleeps yield to ctx so teardown is never
// delayed by a dying connection. Redelivery on an ambiguous failure is
// safe: delivery is at-least-once and acks are
// per-revision idempotent.
var sendBackoff = [...]time.Duration{100 * time.Millisecond, 400 * time.Millisecond}

// frameSender is the Send half of the bidi stream, extracted so the
// retry path is unit-testable without a transport.
type frameSender interface {
	Send(*v1.StreamFrame) error
}

func sendFrame(ctx context.Context, s frameSender, f *v1.StreamFrame) error {
	err := s.Send(f)
	for _, delay := range sendBackoff {
		if err == nil {
			return nil
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return err
		}
		err = s.Send(f)
	}
	return err
}

// push drains ready rows into the send window (≤ maxInFlight unacked,
// §5.6 rule 1); frames the window can't take stay queued — held, never
// dropped. Non-blocking: a stalled agent blocks HTTP/2 flow control, not
// the hub's read loop.
func (h *Hub) push(ctx context.Context, cluster store.Cluster, push *pushState, send chan<- *v1.StreamFrame) {
	for push.inFlight < maxInFlight && len(push.rows) > 0 {
		row := push.rows[0]
		env, err := envelopeFor(TypeDesiredState, fleetSource(), subjectCluster(cluster.Name))
		if err != nil {
			return
		}
		// Fleet-produced rows arrive wrapped (jsonb holds text; §5.9) — the
		// push unwraps to the wire fields. The manifest_set itself is
		// delivered verbatim, never rewritten (§5.5); rows from other
		// producers pass through unchanged.
		manifestSet, digestSet, signatureRef, wrapped := store.DecodeFleetManifest(row.Manifest)
		if !wrapped {
			manifestSet = row.Manifest
		}
		frame := &v1.StreamFrame{Envelope: env,
			Payload: &v1.StreamFrame_DesiredState{DesiredState: &v1.DesiredState{
				Revision:     uint64(row.Revision), // #nosec G115 -- row.Revision is a non-negative DB revision counter
				Cluster:      cluster.Name,
				DigestSet:    digestSet,
				SignatureRef: signatureRef,
				ManifestSet:  manifestSet,
			}}}
		select {
		case send <- frame:
			push.rows = push.rows[1:]
			push.inFlight++
			if err := h.st.MarkDispatched(ctx, cluster.ID, row.Revision); err != nil {
				h.log.Warn("dispatch stamp failed", "cluster", cluster.ID, "revision", row.Revision, "err", err)
			}
		default:
			return
		}
	}
}

// handleAgentFrame validates and dispatches one agent→hub frame (§5.4).
// The envelope source must name the authenticated cluster; a
// violation is refused and audited. refill is the connection's page
// fetch (the low-water ack path tops the pipe up without waiting for the
// appends tick).
func (h *Hub) handleAgentFrame(ctx context.Context, cluster store.Cluster, push *pushState, send chan<- *v1.StreamFrame, refill func(), f *v1.StreamFrame) error {
	if err := checkAgentEnvelope(f.Envelope, cluster.Name); err != nil {
		h.deny(ctx, cluster.ID, "controlstream.frame.refused", map[string]any{
			"reason": err.Error(), "frame": shortType(f.Envelope),
		})
		return connect.NewError(connect.CodePermissionDenied, err)
	}
	switch p := f.Payload.(type) {
	case *v1.StreamFrame_Ack:
		if p.Ack.GetRevision() == 0 {
			return nil
		}
		rev, err := wireRevision(p.Ack.Revision)
		if err != nil {
			return err
		}
		if err := h.st.AckDesiredState(ctx, cluster.ID, rev, p.Ack.Outcome); err != nil {
			return h.internalErr("connect.ack_desired_state", err)
		}
		if push.inFlight > 0 {
			push.inFlight--
		}
		// A low-water ack fetches the next page now rather than at the
		// next appends tick; above the low water the held rows drain and
		// the next page waits for the tick.
		if push.inFlight < maxInFlight/2 {
			refill()
		} else {
			h.push(ctx, cluster, push, send)
		}
	case *v1.StreamFrame_Status:
		if h.status != nil {
			// Fan-in is a bounded side channel: an over-quota report is
			// dropped at the hub, never relayed to Fleet (the agent's next
			// status tick re-reports).
			if len(p.Status.GetConditions()) > maxStatusConditions || proto.Size(p.Status) > store.MaxDesiredStateBytes {
				h.log.Warn("status report over quota; dropped", "cluster", cluster.ID)
			} else if err := h.status.ReportStatus(ctx, cluster.ID, p.Status); err != nil {
				h.log.Warn("status fan-in failed", "cluster", cluster.ID, "err", err)
			}
		}
	case *v1.StreamFrame_Heartbeat:
		if err := h.st.ClusterHeartbeat(ctx, cluster.ID); err != nil {
			return h.internalErr("connect.heartbeat", err)
		}
	case *v1.StreamFrame_LogChunk:
		h.appendLog(cluster.ID, p.LogChunk)
	case *v1.StreamFrame_AuditForward:
		h.handleAuditForward(ctx, cluster, p.AuditForward)
	default:
		h.deny(ctx, cluster.ID, "controlstream.frame.refused", map[string]any{"frame": shortType(f.Envelope)})
	}
	return nil
}

// handleAuditForward re-verifies and appends one per-cluster Gate decision
// frame to the management audit chain (§5.8). Malformed or unverifiable
// frames are refused and audited, never appended as success.
func (h *Hub) handleAuditForward(ctx context.Context, cluster store.Cluster, af *v1.AuditForward) {
	if af == nil || len(af.DecisionFrame) == 0 || af.BundleHash == "" ||
		len(af.DecisionFrame) > logChunkCap || len(af.BundleHash) > 256 {
		h.deny(ctx, cluster.ID, "controlstream.audit_forward.refused", map[string]any{
			"reason": "invalid_audit_forward",
		})
		return
	}
	if h.auditVerifier == nil {
		h.deny(ctx, cluster.ID, "controlstream.audit_forward.refused", map[string]any{
			"reason": "verifier_unavailable",
		})
		return
	}
	if err := h.auditVerifier.VerifyAuditForward(ctx, cluster.ID, af.DecisionFrame, af.BundleHash); err != nil {
		h.deny(ctx, cluster.ID, "controlstream.audit_forward.refused", map[string]any{
			"reason": "verification_failed", "bundleHash": af.BundleHash, "err": err.Error(),
		})
		return
	}
	sum := sha256.Sum256(af.DecisionFrame)
	raw, _ := json.Marshal(map[string]any{
		"envelope":    TypeAuditForward,
		"bundleHash":  af.BundleHash,
		"frameSha256": fmt.Sprintf("%x", sum[:]),
		"frameBytes":  len(af.DecisionFrame),
		"verified":    true,
	})
	e := &store.AuditEntry{ActorType: "agent", ActorID: cluster.ID,
		Action: "agent.audit_forward", ResourceType: "cluster", ResourceID: cluster.ID,
		Payload: raw}
	if err := h.st.Append(ctx, e); err == nil {
		_ = h.st.Complete(ctx, e.ID, "success", nil)
	}
}

// renew issues a replacement cert mid-stream (§5.10). The fingerprint
// rotation lands in the store BEFORE the frame is sent — a failed rotation
// leaves the current cert active so no frame goes out, and a frame lost to
// a disconnect leaves the agent on the replaced cert, which the 24 h
// dual-cert window keeps acceptable while the reconnect re-requests
// renewal. The rotation's "previous" is the cert the agent authenticated
// with (the one being replaced), which keeps the window honest when a
// grace-path reconnect re-requests renewal.
func (h *Hub) renew(ctx context.Context, cluster store.Cluster, fromFingerprint string, send chan<- *v1.StreamFrame) error {
	if h.ca == nil {
		return nil
	}
	certPEM, keyPEM, _, fingerprint, err := h.ca.IssueAgentCert(cluster.ID, agentCertTTL)
	if err != nil {
		return err
	}
	if err := h.st.RotateAgentCert(ctx, cluster.ID, fromFingerprint, fingerprint, dualCertGrace); err != nil {
		return err
	}
	env, err := envelopeFor(TypeCertRenewal, fleetSource(), subjectCluster(cluster.Name))
	if err != nil {
		return err
	}
	if !trySend(send, &v1.StreamFrame{Envelope: env,
		Payload: &v1.StreamFrame_CertRenewal{CertRenewal: &v1.CertRenewal{ClientCertPem: string(certPEM), ClientKeyPem: string(keyPEM)}}}) {
		return errRenewalHeld
	}
	return nil
}

// errRenewalHeld is agent-facing protocol text (the §5.10 renewal frame
// couldn't be queued because the agent stalled), not store detail — it is
// the one renew failure allowed through the wire unwrapped.
var errRenewalHeld = errors.New("agent stalled; renewal held")

// internalErr keeps store and CA failure detail off the hub wire: the
// agent sees static text; the op and the underlying error land in the
// server log only. Raw pgx/pgconn errors previously crossed the boundary
// verbatim (schema, constraint, and DSN fragments included).
func (h *Hub) internalErr(op string, err error) error {
	h.log.Error("controlstream internal failure", "op", op, "err", err)
	return connect.NewError(connect.CodeInternal, errors.New("internal error"))
}

// agentCertAccepted checks the presented fingerprint against the active
// cert and the §5.10 dual-cert grace window.
func agentCertAccepted(c store.Cluster, fingerprint string) bool {
	if c.ActiveCertFingerprint != nil && *c.ActiveCertFingerprint == fingerprint {
		return true
	}
	return c.PrevCertFingerprint != nil && *c.PrevCertFingerprint == fingerprint &&
		c.PrevCertAcceptedUntil != nil && time.Now().Before(*c.PrevCertAcceptedUntil)
}

// goawayFrame is the §5.3 cut frame; reason "revoked" is revocation
// propagation, "drain"/"rebalance" are ring events.
func goawayFrame(cluster store.Cluster, reason string) *v1.StreamFrame {
	env, err := envelopeFor(TypeFleetGoaway, fleetSource(), subjectCluster(cluster.Name))
	if err != nil {
		return nil
	}
	return &v1.StreamFrame{Envelope: env, Payload: &v1.StreamFrame_Goaway{Goaway: &v1.Goaway{Reason: reason}}}
}

// trySend is a non-blocking put on the stream channel.
func trySend(send chan<- *v1.StreamFrame, f *v1.StreamFrame) bool {
	if f == nil {
		return false
	}
	select {
	case send <- f:
		return true
	default:
		return false
	}
}

// refuse records an audited registration refusal and returns the uniform
// §7.1 error — burned, expired, unknown, mismatched tokens are
// indistinguishable on the wire (§5.2 rule 1: refused AND audited).
// An unknown clusterID reaches the chain as a null actor (audit.go).
func (h *Hub) refuse(ctx context.Context, clusterID, reason string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["reason"] = reason
	h.deny(ctx, clusterID, "controlstream.register.refused", detail)
	return connect.NewError(connect.CodeUnauthenticated, errors.New("invalid bootstrap token"))
}

// deny records a refused frame or registration in the audit chain
// (denied+audited, §5.1).
func (h *Hub) deny(ctx context.Context, clusterID, action string, detail map[string]any) {
	raw, _ := json.Marshal(detail)
	if detail == nil {
		raw = []byte(`{}`)
	}
	e := &store.AuditEntry{ActorType: "agent", ActorID: clusterID,
		Action: action, ResourceType: "cluster", ResourceID: clusterID, Payload: raw}
	if err := h.st.Append(ctx, e); err != nil {
		h.log.Warn("hub audit append failed", "action", action, "err", err)
		return
	}
	_ = h.st.Complete(ctx, e.ID, "denied", raw)
}

// logRing is the per-cluster 256 KiB LogChunk resume buffer
// (design-core.md §5.7); offset-stamped chunks append, the window slides.
type logRing struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	high uint64
}

func (h *Hub) appendLog(clusterID string, chunk *v1.LogChunk) {
	if chunk == nil || len(chunk.Data) == 0 || len(chunk.Data) > logChunkCap {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.ring[clusterID]
	if !ok {
		r = &logRing{}
		h.ring[clusterID] = r
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if chunk.Offset > r.high {
		r.buf.Reset() // gap: older bytes are unanswerable; keep the newest
	}
	r.high = chunk.Offset + uint64(len(chunk.Data))
	if r.buf.Len()+len(chunk.Data) > logBufferBytes {
		drop := r.buf.Len() + len(chunk.Data) - logBufferBytes
		r.buf.Next(drop)
	}
	r.buf.Write(chunk.Data)
}

// bearerToken extracts the §5.2 bearer credential from call metadata.
func bearerToken(h http.Header) string {
	auth := h.Get("Authorization")
	if rest, ok := strings.CutPrefix(auth, "Bearer "); ok {
		return strings.TrimSpace(rest)
	}
	return ""
}

func wireRevision(rev uint64) (int64, error) {
	if rev > math.MaxInt64 {
		return 0, connect.NewError(connect.CodeInvalidArgument, errors.New("revision out of range"))
	}
	return int64(rev), nil // #nosec G115 -- rev is bounded by math.MaxInt64 above
}

func httpxProblem(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "agent-identity-required", "title": detail, "status": status})
}

// peerCertFingerprint hashes the leaf cert DER the way
// iam.clusters.active_cert_fingerprint stores it.
func peerCertFingerprint(cert *x509.Certificate) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(cert.Raw))
}
