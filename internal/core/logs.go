package core

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 WebSocket handshake requires SHA-1
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/kube"
	"github.com/weftplane/weftplane-core/internal/ratelimit"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

const (
	logTicketTTL      = 30 * time.Second
	logResumeBytes    = 256 * 1024
	logSubChanCap     = 256
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	logWriteTimeout   = 15 * time.Second
	logKeepaliveEvery = 15 * time.Second
)

// ErrLogProxyUnavailable is returned when proxy mode is configured without
// a hub-backed LogSource.
var ErrLogProxyUnavailable = errors.New("log proxy source unavailable")

// LogStreamRequest identifies the release stream to tail.
type LogStreamRequest struct {
	WorkspaceID string
	Namespace   string
	ReleaseName string
	ReleaseUID  string
	Since       time.Time
	TailLines   int64
	Follow      bool
}

// LogChunk is one offset-assigned log line emitted by a LogSource.
type LogChunk struct {
	Time time.Time
	Line string
}

// LogSource abstracts direct (T1 apiserver) and proxy (T2+ hub) log tails.
type LogSource interface {
	Stream(ctx context.Context, req LogStreamRequest) (<-chan LogChunk, error)
}

func (s *Server) logRoutes(mux routeRegistrar) {
	mux.HandleFunc("POST /v1/workspaces/{workspace}/releases/{namespace}/{name}/logs/ticket",
		s.authenticated(s.idempotent(s.handleLogTicket)))
	mux.HandleFunc("GET /v1/workspaces/{workspace}/releases/{namespace}/{name}/logs",
		s.handleReleaseLogs)
}

func (s *Server) logSourceFor() (LogSource, error) {
	if s.logSource != nil {
		return s.logSource, nil
	}
	if s.logSourceMode == "proxy" {
		return nil, ErrLogProxyUnavailable
	}
	return &directLogSource{}, nil
}

func ticketHash(ticket string) []byte {
	h := sha256.Sum256([]byte(ticket))
	return h[:]
}

func (s *Server) loadReleaseMeta(w http.ResponseWriter, r *http.Request) (store.Workspace, store.Project, *kube.AgentRelease, bool) {
	ws, p, ok := s.resolveReleaseScope(w, r)
	if !ok {
		return store.Workspace{}, store.Project{}, nil, false
	}
	if s.gateway == nil {
		s.writeProblemKube(w, r, ErrNoKube)
		return store.Workspace{}, store.Project{}, nil, false
	}
	rel, err := s.gateway.GetRelease(r.Context(), p.Namespace, r.PathValue("name"))
	if err != nil {
		s.writeProblemKube(w, r, err)
		return store.Workspace{}, store.Project{}, nil, false
	}
	return ws, p, rel, true
}

func (s *Server) handleLogTicket(w http.ResponseWriter, r *http.Request) {
	ws, p, rel, ok := s.loadReleaseMeta(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionLogsRead, releaseTarget(ws, p, r.PathValue("name"))) {
		return
	}
	pr, _ := principalOf(r)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		internal(w, r)
		return
	}
	ticket := "wfp_log_" + base64.RawURLEncoding.EncodeToString(raw)
	lt := store.LogTicket{
		WorkspaceID: ws.ID, Namespace: p.Namespace,
		ReleaseName: r.PathValue("name"), ReleaseUID: string(rel.UID),
		SessionID: pr.SessionID, PrincipalID: pr.ID, PrincipalType: pr.Type,
	}
	audit := &store.AuditEntry{
		ActorType: pr.Type, ActorID: pr.ID, WorkspaceID: ws.ID,
		Action: "logs.ticket.create", ResourceType: "release", ResourceID: p.Namespace + "/" + r.PathValue("name"),
		RequestID: httpx.RequestID(r), Payload: mustJSON(map[string]any{"namespace": p.Namespace, "name": r.PathValue("name")}),
	}
	if err := s.st.Append(r.Context(), audit); err != nil {
		internal(w, r)
		return
	}
	if err := s.st.CreateLogTicket(r.Context(), ticketHash(ticket), lt, logTicketTTL); err != nil {
		s.completeAudit(r.Context(), audit, "failure", err)
		internal(w, r)
		return
	}
	s.completeAudit(r.Context(), audit, "success", nil)
	writeJSON(w, http.StatusCreated, map[string]any{
		"ticket": ticket, "expiresAt": time.Now().Add(logTicketTTL).UTC().Format(timeRFC3339),
		"ttlSeconds": int(logTicketTTL / time.Second),
	})
}

func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, part := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
			return true
		}
	}
	return false
}

func websocketLogTicketRequest(r *http.Request) bool {
	if r.Method != http.MethodGet || !isWebSocketUpgrade(r) {
		return false
	}
	if !strings.HasSuffix(r.URL.Path, "/logs") {
		return false
	}
	return r.URL.Query().Get("ticket") != "" || r.Header.Get("Sec-WebSocket-Protocol") != ""
}

func (s *Server) handleReleaseLogs(w http.ResponseWriter, r *http.Request) {
	ws, p, rel, ok := s.loadReleaseMeta(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	var pr Principal
	if isWebSocketUpgrade(r) {
		ticket := r.URL.Query().Get("ticket")
		proto := ""
		if ticket == "" {
			for _, part := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
				t := strings.TrimSpace(part)
				if t == "" || t == "weftplane.logs" {
					continue
				}
				if ticket == "" {
					ticket = t
				}
			}
		}
		if strings.Contains(r.Header.Get("Sec-WebSocket-Protocol"), "weftplane.logs") {
			proto = "weftplane.logs"
		}
		if ticket == "" {
			s.unauthenticated(w, r)
			return
		}
		lt, err := s.st.ConsumeLogTicket(r.Context(), ticketHash(ticket))
		if err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "unauthenticated", Title: "Log ticket is invalid, expired or already used",
				Status: http.StatusUnauthorized,
			})
			return
		}
		if lt.WorkspaceID != ws.ID || lt.Namespace != p.Namespace ||
			lt.ReleaseName != name || lt.ReleaseUID != string(rel.UID) {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "forbidden", Title: "Log ticket does not match this release",
				Status: http.StatusForbidden,
			})
			return
		}
		if lt.SessionID != "" && s.deny.Denied(r.Context(), lt.SessionID) {
			s.writeUnauthenticated(w, r)
			return
		}
		pt := lt.PrincipalType
		if pt == "" {
			pt = rbac.SubjectServiceAccount
			if lt.SessionID != "" {
				pt = rbac.SubjectUser
			}
		}
		pr = Principal{Type: pt, ID: lt.PrincipalID, SessionID: lt.SessionID}
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, pr))
		if !s.authorize(w, r, rbac.ActionLogsRead, releaseTarget(ws, p, name)) {
			return
		}
		s.serveWSLogs(w, r, ws, p, rel, proto)
		return
	}
	var hasPrincipal bool
	pr, hasPrincipal = principalOf(r)
	if !hasPrincipal {
		s.unauthenticated(w, r)
		return
	}
	if !strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Logs require Accept: text/event-stream or a WebSocket upgrade",
			Status: http.StatusNotAcceptable,
		})
		return
	}
	if !s.authorize(w, r, rbac.ActionLogsRead, releaseTarget(ws, p, name)) {
		return
	}
	s.serveSSELogs(w, r, ws, p, rel, pr)
}

// acquireStream enforces §7.4 stream concurrency caps.
func (s *Server) acquireStream(w http.ResponseWriter, r *http.Request, p Principal, ticketAuth bool) (func(), bool) {
	if s.streams == nil {
		s.streams = ratelimit.NewStreams()
	}
	releases := []func(){}
	if ticketAuth {
		ipRel, ok := s.streams.Acquire("ip", s.clientIP(r), ratelimit.StreamsPerIPUnauth)
		if !ok {
			s.streamLimitProblem(w, r, ratelimit.StreamsPerIPUnauth)
			return nil, false
		}
		releases = append(releases, ipRel)
		tokenKey := p.SessionID
		if tokenKey == "" {
			tokenKey = p.ID
		}
		if tokenKey != "" {
			tokRel, ok := s.streams.Acquire("token", tokenKey, ratelimit.StreamsPerToken)
			if !ok {
				ipRel()
				s.streamLimitProblem(w, r, ratelimit.StreamsPerToken)
				return nil, false
			}
			releases = append(releases, tokRel)
		}
	} else {
		key := p.TokenID
		if key == "" {
			key = p.SessionID
		}
		if key == "" {
			key = p.ID
		}
		rel, ok := s.streams.Acquire("token", key, ratelimit.StreamsPerToken)
		if !ok {
			s.streamLimitProblem(w, r, ratelimit.StreamsPerToken)
			return nil, false
		}
		releases = append(releases, rel)
	}
	return func() {
		for _, rel := range releases {
			if rel != nil {
				rel()
			}
		}
	}, true
}

func (s *Server) streamLimitProblem(w http.ResponseWriter, r *http.Request, limit int) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("RateLimit-Limit", strconv.Itoa(limit))
	w.Header().Set("RateLimit-Remaining", "0")
	w.Header().Set("RateLimit-Reset", "1")
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "rate-limited", Title: "Concurrent stream limit exceeded",
		Detail: "Per-token/per-IP stream caps (§7.4)", Status: http.StatusTooManyRequests,
	})
}

func (s *Server) logReqFrom(r *http.Request, ws store.Workspace, p store.Project, rel *kube.AgentRelease) LogStreamRequest {
	req := LogStreamRequest{
		WorkspaceID: ws.ID, Namespace: p.Namespace, ReleaseName: r.PathValue("name"),
		ReleaseUID: string(rel.UID), Follow: true,
	}
	if raw := firstNonEmpty(r.URL.Query().Get("since"), r.Header.Get("Last-Event-ID-Since")); raw != "" {
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			req.Since = t
		} else if t, err := time.Parse(time.RFC3339, raw); err == nil {
			req.Since = t
		}
	}
	if tl := queryInt(r, "tail"); tl > 0 {
		req.TailLines = int64(tl)
	}
	return req
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func logEventPayload(offset int64, ts time.Time, line string) map[string]any {
	return map[string]any{
		"offset": offset,
		"ts":     ts.UTC().Format(time.RFC3339Nano),
		"line":   line,
	}
}

func (s *Server) serveSSELogs(w http.ResponseWriter, r *http.Request, ws store.Workspace, p store.Project, rel *kube.AgentRelease, pr Principal) {
	src, err := s.logSourceFor()
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "log-proxy-unavailable", Title: "Log streaming source unavailable",
			Detail: err.Error(), Status: http.StatusServiceUnavailable,
		})
		return
	}
	release, ok := s.acquireStream(w, r, pr, false)
	if !ok {
		return
	}
	defer release()

	var lastID int64
	if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
			lastID = n
		}
	}
	req := s.logReqFrom(r, ws, p, rel)
	key := p.Namespace + "/" + req.ReleaseName + "/" + req.ReleaseUID
	ch, replay, resync, unsub := s.logsHub().subscribe(key, req, src, lastID)
	defer unsub()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()

	writeSSE := func(event string, id string, data any) bool {
		raw, err := json.Marshal(data)
		if err != nil {
			return false
		}
		var b strings.Builder
		if id != "" {
			b.WriteString("id: ")
			b.WriteString(id)
			b.WriteByte('\n')
		}
		b.WriteString("event: ")
		b.WriteString(event)
		b.WriteString("\ndata: ")
		b.Write(raw)
		b.WriteString("\n\n")
		_ = rc.SetWriteDeadline(time.Now().Add(logWriteTimeout))
		if _, err := io.WriteString(w, b.String()); err != nil {
			return false
		}
		if err := rc.Flush(); err != nil {
			return false
		}
		_ = rc.SetWriteDeadline(time.Time{})
		return true
	}
	emit := func(ev logStreamEvent) bool {
		switch ev.Kind {
		case "log":
			return writeSSE("log", strconv.FormatInt(ev.Offset, 10), logEventPayload(ev.Offset, ev.TS, ev.Line))
		case "status":
			return writeSSE("status", "", ev.Status)
		default:
			return writeSSE("error", "", ev.Problem)
		}
	}
	if resync {
		if !emit(logStreamEvent{Kind: "status", Status: map[string]any{
			"state": "resync", "message": "resume offset older than the 256 KiB buffer; continuing live",
		}}) {
			return
		}
	}
	for _, entry := range replay {
		if !emit(logStreamEvent{Kind: "log", Offset: entry.Offset, TS: entry.TS, Line: entry.Line}) {
			return
		}
	}
	keepalive := time.NewTicker(logKeepaliveEvery)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_ = rc.SetWriteDeadline(time.Now().Add(logWriteTimeout))
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
			_ = rc.SetWriteDeadline(time.Time{})
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if !emit(ev) {
				return
			}
		}
	}
}

func (s *Server) serveWSLogs(w http.ResponseWriter, r *http.Request, ws store.Workspace, p store.Project, rel *kube.AgentRelease, proto string) {
	src, err := s.logSourceFor()
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "log-proxy-unavailable", Title: "Log streaming source unavailable",
			Detail: err.Error(), Status: http.StatusServiceUnavailable,
		})
		return
	}
	pr, _ := principalOf(r)
	release, ok := s.acquireStream(w, r, pr, true)
	if !ok {
		return
	}
	defer release()

	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Invalid WebSocket handshake", Status: http.StatusBadRequest,
		})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "internal", Title: "Streaming unsupported", Status: http.StatusInternalServerError,
		})
		return
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	// nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-sha1 -- RFC 6455 WebSocket Sec-WebSocket-Accept handshake
	sum := sha1.Sum([]byte(key + wsGUID)) // #nosec G401 -- RFC 6455 WebSocket Sec-WebSocket-Accept handshake
	accept := base64.StdEncoding.EncodeToString(sum[:])
	var handshake strings.Builder
	handshake.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	handshake.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	handshake.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n")
	if proto != "" {
		handshake.WriteString("Sec-WebSocket-Protocol: " + proto + "\r\n")
	}
	handshake.WriteString("\r\n")
	_ = conn.SetWriteDeadline(time.Now().Add(logWriteTimeout))
	if _, err := conn.Write([]byte(handshake.String())); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	var writeMu sync.Mutex
	writeFrame := func(opcode byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(logWriteTimeout))
		defer conn.SetWriteDeadline(time.Time{})
		var hdr []byte
		hdr = append(hdr, 0x80|opcode)
		n := len(payload)
		switch {
		case n < 126:
			hdr = append(hdr, byte(n)) // #nosec G115 -- n is in [0, 126) in this branch
		case n <= 65535:
			hdr = append(hdr, 126, byte(n>>8), byte(n)) // #nosec G115 -- n is in [126, 65535] in this branch
		default:
			hdr = append(hdr, 127)
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], uint64(n)) // #nosec G115 -- payload length is a non-negative int
			hdr = append(hdr, b[:]...)
		}
		if _, err := conn.Write(hdr); err != nil {
			return err
		}
		_, err := conn.Write(payload)
		return err
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// Client frame reader: reassembles fragmented messages, answers
	// interleaved pings immediately, echoes close, and cancels the stream
	// when the browser disappears.
	go func() {
		defer cancel()
		reader := &wsClientReader{br: bufrw.Reader}
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
			fin, opcode, payload, err := reader.readFrame()
			if err != nil {
				if !websocketReadDone(err) {
					_ = writeFrame(0x8, []byte{0x03, 0xEA})
				}
				return
			}
			switch opcode {
			case 0x8:
				_ = writeFrame(0x8, payload)
				return
			case 0x9:
				if fin && len(payload) <= 125 {
					if writeFrame(0xA, payload) != nil {
						return
					}
				}
			}
		}
	}()

	var lastID int64
	if raw := r.URL.Query().Get("lastEventId"); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
			lastID = n
		}
	}
	req := s.logReqFrom(r, ws, p, rel)
	keyName := p.Namespace + "/" + req.ReleaseName + "/" + req.ReleaseUID
	ch, replay, resync, unsub := s.logsHub().subscribe(keyName, req, src, lastID)
	defer unsub()

	send := func(ev logStreamEvent) bool {
		var frame struct {
			Event string `json:"event"`
			ID    string `json:"id,omitempty"`
			Data  any    `json:"data"`
		}
		switch ev.Kind {
		case "log":
			frame.Event, frame.ID = "log", strconv.FormatInt(ev.Offset, 10)
			frame.Data = logEventPayload(ev.Offset, ev.TS, ev.Line)
		case "status":
			frame.Event, frame.Data = "status", ev.Status
		default:
			frame.Event, frame.Data = "error", ev.Problem
		}
		raw, err := json.Marshal(frame)
		if err != nil {
			return false
		}
		return writeFrame(0x1, raw) == nil
	}
	if resync {
		if !send(logStreamEvent{Kind: "status", Status: map[string]any{
			"state": "resync", "message": "resume offset older than the 256 KiB buffer; continuing live",
		}}) {
			return
		}
	}
	for _, entry := range replay {
		if !send(logStreamEvent{Kind: "log", Offset: entry.Offset, TS: entry.TS, Line: entry.Line}) {
			return
		}
	}
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			if writeFrame(0x9, nil) != nil {
				return
			}
		case ev, ok := <-ch:
			if !ok {
				_ = writeFrame(0x8, []byte{0x03, 0xE8})
				return
			}
			if !send(ev) {
				return
			}
		}
	}
}

// wsClientReader parses client-to-server RFC6455 frames, reassembling
// fragmented text/binary messages across continuation frames while returning
// interleaved control frames immediately.
type wsClientReader struct {
	br         *bufio.Reader
	fragmented bool
	fragOpcode byte
	fragBuf    []byte
}

// readWSFrame parses one complete client message from br (single frame or
// reassembled fragments). Callers handling interleaved control frames across
// fragments must retain a wsClientReader instead.
func readWSFrame(br *bufio.Reader) (bool, byte, []byte, error) {
	return (&wsClientReader{br: br}).readFrame()
}

func (r *wsClientReader) readFrame() (bool, byte, []byte, error) {
	for {
		fin, opcode, payload, err := readWSRawFrame(r.br, true, true)
		if err != nil {
			return false, 0, nil, err
		}
		if opcode >= 0x8 {
			return fin, opcode, payload, nil
		}
		switch opcode {
		case 0x0:
			if !r.fragmented {
				return false, 0, nil, errors.New("websocket continuation without fragmented message start")
			}
			if len(r.fragBuf)+len(payload) > logResumeBytes {
				return false, 0, nil, errors.New("websocket reassembled message too large")
			}
			r.fragBuf = append(r.fragBuf, payload...)
			if !fin {
				continue
			}
			op := r.fragOpcode
			msg := r.fragBuf
			r.fragmented, r.fragOpcode, r.fragBuf = false, 0, nil
			return true, op, msg, nil
		case 0x1, 0x2:
			if r.fragmented {
				return false, 0, nil, errors.New("websocket new data frame during fragmented message")
			}
			if fin {
				return true, opcode, payload, nil
			}
			r.fragmented, r.fragOpcode = true, opcode
			r.fragBuf = append([]byte(nil), payload...)
			if len(r.fragBuf) > logResumeBytes {
				return false, 0, nil, errors.New("websocket reassembled message too large")
			}
		}
	}
}

// readServerWSFrame parses a server-to-client frame strictly: unmasked,
// unfragmented, and minimally length-encoded.
func readServerWSFrame(br *bufio.Reader) (bool, byte, []byte, error) {
	return readWSRawFrame(br, false, false)
}

// websocketReadDone reports transport-level read termination (peer gone or
// deadline), which closes without a protocol-error frame.
func websocketReadDone(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}

func readWSRawFrame(br *bufio.Reader, requireMasked, allowContinuation bool) (bool, byte, []byte, error) {
	h, err := br.ReadByte()
	if err != nil {
		return false, 0, nil, err
	}
	if h&0x70 != 0 {
		return false, 0, nil, errors.New("websocket reserved bits set")
	}
	fin := h&0x80 != 0
	opcode := h & 0x0f
	switch opcode {
	case 0x1, 0x2, 0x8, 0x9, 0xA:
	case 0x0:
		if !allowContinuation {
			return false, 0, nil, errors.New("unsupported websocket opcode")
		}
	default:
		return false, 0, nil, errors.New("unsupported websocket opcode")
	}
	if opcode >= 0x8 {
		if !fin {
			return false, 0, nil, errors.New("fragmented websocket control frame")
		}
		if opcode == 0x0 {
			return false, 0, nil, errors.New("unsupported websocket opcode")
		}
	} else if !allowContinuation && !fin {
		return false, 0, nil, errors.New("fragmented websocket frames are not supported")
	}
	h2, err := br.ReadByte()
	if err != nil {
		return false, 0, nil, err
	}
	masked := h2&0x80 != 0
	if requireMasked && !masked {
		return false, 0, nil, errors.New("client websocket frame must be masked")
	}
	if !requireMasked && masked {
		return false, 0, nil, errors.New("server websocket frame must not be masked")
	}
	n := int64(h2 & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return false, 0, nil, err
		}
		u := int64(binary.BigEndian.Uint16(b[:]))
		if u < 126 {
			return false, 0, nil, errors.New("websocket frame length is not minimally encoded")
		}
		n = u
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return false, 0, nil, err
		}
		u := binary.BigEndian.Uint64(b[:])
		if u&(1<<63) != 0 {
			return false, 0, nil, errors.New("websocket frame length has MSB set")
		}
		if u <= 0xFFFF {
			return false, 0, nil, errors.New("websocket frame length is not minimally encoded")
		}
		n = int64(u)
	}
	if opcode >= 0x8 && n > 125 {
		return false, 0, nil, errors.New("websocket control frame too large")
	}
	if n > int64(logResumeBytes) {
		return false, 0, nil, errors.New("websocket frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, opcode, payload, nil
}

// --- replay buffer / fan-out hub ------------------------------------------

type logBufferEntry struct {
	Offset int64
	TS     time.Time
	Line   string
	Size   int
}

type logStreamEvent struct {
	Kind    string
	Offset  int64
	TS      time.Time
	Line    string
	Status  map[string]any
	Problem httpx.Problem
}

type logStream struct {
	mu      sync.Mutex
	entries []logBufferEntry
	bytes   int
	nextID  int64
	subs    map[chan logStreamEvent]struct{}
	refs    int
	running bool
	cancel  context.CancelFunc
}

const maxRetainedLogStreams = 64

type logHub struct {
	mu         sync.Mutex
	streams    map[string]*logStream
	ended      map[string]*logStream
	endedOrder []string
}

func newLogHub() *logHub {
	return &logHub{streams: map[string]*logStream{}, ended: map[string]*logStream{}}
}

func (s *Server) logsHub() *logHub {
	if s.logHub == nil {
		s.logHub = newLogHub()
	}
	return s.logHub
}

// subscribe attaches a consumer to the per-release stream, replaying any
// buffered entries after lastID; resync reports a resume older than the
// 256 KiB buffer.
func (h *logHub) subscribe(key string, req LogStreamRequest, src LogSource, lastID int64) (<-chan logStreamEvent, []logBufferEntry, bool, func()) {
	h.mu.Lock()
	st, ok := h.streams[key]
	if !ok {
		if retained, found := h.ended[key]; found {
			st = retained
			delete(h.ended, key)
			kept := h.endedOrder[:0]
			for _, k := range h.endedOrder {
				if k != key {
					kept = append(kept, k)
				}
			}
			h.endedOrder = kept
		} else {
			st = &logStream{subs: map[chan logStreamEvent]struct{}{}}
		}
		h.streams[key] = st
	}
	st.mu.Lock()
	var replay []logBufferEntry
	resync := false
	if lastID > 0 {
		if len(st.entries) > 0 {
			oldest := st.entries[0].Offset
			if lastID+1 < oldest {
				resync = true
			}
			for _, e := range st.entries {
				if e.Offset > lastID {
					replay = append(replay, e)
				}
			}
		} else if st.nextID > lastID {
			resync = true
		}
	}
	ch := make(chan logStreamEvent, logSubChanCap)
	st.subs[ch] = struct{}{}
	st.refs++
	startPump := !st.running
	var pumpCtx context.Context
	if startPump {
		st.running = true
		ctx, cancel := context.WithCancel(context.Background())
		st.cancel = cancel
		pumpCtx = ctx
	}
	st.mu.Unlock()
	h.mu.Unlock()

	if startPump {
		if len(replay) > 0 || lastID > 0 {
			req.Since = time.Now()
			req.TailLines = 0
		}
		go h.pump(key, pumpCtx, st, req, src)
	}
	unsub := func() {
		h.mu.Lock()
		st.mu.Lock()
		if _, ok := st.subs[ch]; ok {
			delete(st.subs, ch)
			if st.refs > 0 {
				st.refs--
			}
		}
		if st.refs <= 0 {
			if st.cancel != nil {
				st.cancel()
				st.cancel = nil
			}
			if h.streams[key] == st {
				delete(h.streams, key)
			}
		}
		st.mu.Unlock()
		h.mu.Unlock()
	}
	return ch, replay, resync, unsub
}

func (h *logHub) retainEndedLocked(key string, st *logStream) {
	if _, ok := h.ended[key]; ok {
		kept := h.endedOrder[:0]
		for _, k := range h.endedOrder {
			if k != key {
				kept = append(kept, k)
			}
		}
		h.endedOrder = kept
	}
	h.ended[key] = st
	h.endedOrder = append(h.endedOrder, key)
	for len(h.endedOrder) > maxRetainedLogStreams {
		old := h.endedOrder[0]
		h.endedOrder = h.endedOrder[1:]
		if _, ok := h.ended[old]; ok {
			delete(h.ended, old)
		}
	}
}

// dropSlow removes a subscriber whose bounded channel is full, signals a
// resync status, and closes its channel so the consumer reconnects with its
// last offset instead of silently missing lines.
func (h *logHub) dropSlow(key string, st *logStream, ch chan logStreamEvent) {
	h.mu.Lock()
	st.mu.Lock()
	_, present := st.subs[ch]
	if present {
		delete(st.subs, ch)
		if st.refs > 0 {
			st.refs--
		}
	}
	if st.refs <= 0 {
		if st.cancel != nil {
			st.cancel()
			st.cancel = nil
		}
		if h.streams[key] == st {
			delete(h.streams, key)
		}
	}
	st.mu.Unlock()
	h.mu.Unlock()
	if !present {
		return
	}
	for {
		select {
		case <-ch:
			continue
		default:
		}
		break
	}
	resync := logStreamEvent{Kind: "status", Status: map[string]any{
		"state": "resync", "message": "live log consumer fell behind; reconnect to resume from the last received offset",
	}}
	select {
	case ch <- resync:
	default:
	}
	close(ch)
}

func (h *logHub) pump(key string, ctx context.Context, st *logStream, req LogStreamRequest, src LogSource) {
	finish := func(terminal *logStreamEvent) {
		h.mu.Lock()
		st.mu.Lock()
		st.running = false
		st.cancel = nil
		subs := make([]chan logStreamEvent, 0, len(st.subs))
		for ch := range st.subs {
			subs = append(subs, ch)
		}
		st.subs = map[chan logStreamEvent]struct{}{}
		st.refs = 0
		if h.streams[key] == st {
			delete(h.streams, key)
			if terminal != nil {
				h.retainEndedLocked(key, st)
			}
		}
		st.mu.Unlock()
		h.mu.Unlock()
		if terminal != nil {
			for _, ch := range subs {
				select {
				case ch <- *terminal:
				default:
				}
			}
		}
		for _, ch := range subs {
			close(ch)
		}
	}
	source, err := src.Stream(ctx, req)
	if err != nil {
		finish(&logStreamEvent{Kind: "error", Problem: httpx.Problem{
			Type: httpx.ProblemBase + "log-source-unavailable", Status: http.StatusServiceUnavailable,
			Title: "Log source unavailable", Detail: err.Error(),
		}})
		return
	}
	for {
		select {
		case <-ctx.Done():
			finish(nil)
			return
		case chunk, ok := <-source:
			if !ok {
				finish(&logStreamEvent{Kind: "status", Status: map[string]any{"state": "ended"}})
				return
			}
			if len(chunk.Line) > logResumeBytes {
				chunk.Line = chunk.Line[:logResumeBytes]
			}
			line := strings.TrimRight(chunk.Line, "\r\n")
			st.mu.Lock()
			st.nextID++
			entry := logBufferEntry{Offset: st.nextID, TS: chunk.Time.UTC(), Line: line,
				Size: len(line) + 64}
			st.entries = append(st.entries, entry)
			st.bytes += entry.Size
			for st.bytes > logResumeBytes && len(st.entries) > 1 {
				st.bytes -= st.entries[0].Size
				st.entries = st.entries[1:]
			}
			subs := make([]chan logStreamEvent, 0, len(st.subs))
			for ch := range st.subs {
				subs = append(subs, ch)
			}
			st.mu.Unlock()
			ev := logStreamEvent{Kind: "log", Offset: entry.Offset, TS: entry.TS, Line: entry.Line}
			for _, ch := range subs {
				select {
				case ch <- ev:
				default:
					h.dropSlow(key, st, ch)
				}
			}
		}
	}
}

// directLogSource tails pod logs through the apiserver (T1 mode).
type directLogSource struct {
	mu     sync.Mutex
	client kubernetes.Interface
}

func (d *directLogSource) kubeClient() (kubernetes.Interface, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client != nil {
		return d.client, nil
	}
	cfg, err := kube.ClientConfig()
	if err != nil {
		return nil, err
	}
	c, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	d.client = c
	return c, nil
}

func releasePodMatches(pod corev1.Pod, releaseName string) bool {
	if pod.Labels["app.kubernetes.io/instance"] == releaseName ||
		pod.Labels["agents.weftplane.io/release"] == releaseName ||
		pod.Labels["app.kubernetes.io/name"] == releaseName {
		return true
	}
	return strings.HasPrefix(pod.Name, releaseName+"-")
}

func (d *directLogSource) Stream(ctx context.Context, req LogStreamRequest) (<-chan LogChunk, error) {
	client, err := d.kubeClient()
	if err != nil {
		return nil, fmt.Errorf("kube client unavailable: %w", err)
	}
	pods, err := client.CoreV1().Pods(req.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	var pod *corev1.Pod
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.DeletionTimestamp == nil && releasePodMatches(*p, req.ReleaseName) {
			if pod == nil || p.Status.Phase == corev1.PodRunning {
				pod = p
			}
		}
	}
	if pod == nil {
		return nil, fmt.Errorf("no pods found for release %s/%s", req.Namespace, req.ReleaseName)
	}
	opts := &corev1.PodLogOptions{Follow: req.Follow, Timestamps: true}
	if req.TailLines > 0 {
		opts.TailLines = &req.TailLines
	}
	if !req.Since.IsZero() {
		since := metav1.NewTime(req.Since.Truncate(time.Second))
		opts.SinceTime = &since
	}
	stream, err := client.CoreV1().Pods(req.Namespace).GetLogs(pod.Name, opts).Stream(ctx)
	if err != nil {
		return nil, fmt.Errorf("pod logs: %w", err)
	}
	out := make(chan LogChunk, 64)
	go func() {
		defer close(out)
		defer stream.Close()
		br := bufio.NewReaderSize(stream, 64*1024)
		for {
			line, err := br.ReadString('\n')
			if len(line) > 0 {
				line = strings.TrimRight(line, "\r\n")
				ts := time.Now().UTC()
				text := line
				if i := strings.IndexByte(line, ' '); i > 0 {
					if parsed, perr := time.Parse(time.RFC3339Nano, line[:i]); perr == nil {
						ts = parsed.UTC()
						text = line[i+1:]
					}
				}
				select {
				case out <- LogChunk{Time: ts, Line: text}:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				if err != io.EOF && ctx.Err() == nil {
					select {
					case out <- LogChunk{Time: time.Now().UTC(), Line: "log source closed: " + err.Error()}:
					case <-ctx.Done():
					}
				}
				return
			}
		}
	}()
	return out, nil
}
