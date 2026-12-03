package controlstream

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1"
)

// The hub wire must not carry store/CA failure detail: the agent sees
// static text, the underlying error lands in the server log only.
func TestInternalErrStaticWire(t *testing.T) {
	var buf bytes.Buffer
	h := &Hub{log: slog.New(slog.NewTextHandler(&buf, nil))}
	underlying := errors.New("pgx: relation \"iam.clusters\" does not exist")

	err := h.internalErr("test.op", underlying)
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("code = %v, want Internal", connect.CodeOf(err))
	}
	if msg := err.Error(); !strings.Contains(msg, "internal error") || strings.Contains(msg, "clusters") {
		t.Fatalf("wire error carries detail: %q", msg)
	}
	if !strings.Contains(buf.String(), "test.op") || !strings.Contains(buf.String(), "iam.clusters") {
		t.Fatalf("server log missing op/detail: %q", buf.String())
	}
}

// flakySender fails its first N Sends, then delivers.
type flakySender struct {
	fails  int
	err    error
	sends  int
	frames []*v1.StreamFrame
}

func (s *flakySender) Send(f *v1.StreamFrame) error {
	s.sends++
	if s.fails > 0 {
		s.fails--
		return s.err
	}
	s.frames = append(s.frames, f)
	return nil
}

func TestSendFrameRetriesTransient(t *testing.T) {
	fs := &flakySender{fails: 1, err: errors.New("h2 hiccup")}
	f := &v1.StreamFrame{}
	if err := sendFrame(context.Background(), fs, f); err != nil {
		t.Fatalf("sendFrame: %v", err)
	}
	if fs.sends != 2 {
		t.Fatalf("sends = %d, want 2 (one retry)", fs.sends)
	}
	if len(fs.frames) != 1 || fs.frames[0] != f {
		t.Fatalf("frame not delivered exactly once: %d", len(fs.frames))
	}
}

func TestSendFrameTerminalAfterBackoff(t *testing.T) {
	fs := &flakySender{fails: 1 + len(sendBackoff), err: errors.New("gone")}
	start := time.Now()
	err := sendFrame(context.Background(), fs, &v1.StreamFrame{})
	if err == nil || err.Error() != "gone" {
		t.Fatalf("err = %v, want the send failure", err)
	}
	if fs.sends != 1+len(sendBackoff) {
		t.Fatalf("sends = %d, want %d", fs.sends, 1+len(sendBackoff))
	}
	if el := time.Since(start); el < time.Duration(len(sendBackoff))*sendBackoff[0] {
		t.Fatalf("returned in %v; backoff not applied", el)
	}
}

func TestSendFrameContextCancelStopsRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fs := &flakySender{fails: 2, err: errors.New("down")}
	if err := sendFrame(ctx, fs, &v1.StreamFrame{}); err == nil {
		t.Fatal("want the send failure")
	}
	if fs.sends != 1 {
		t.Fatalf("sends = %d, want 1 (cancelled ctx must not retry)", fs.sends)
	}
}
