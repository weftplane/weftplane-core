package core

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/weftplane/weftplane-core/internal/spoke"
)

type gapTombstoneCall struct {
	WorkspaceID string
	ArtifactID  string
	VersionID   string
	Reason      string
	Detail      string
	ActorType   string
	ActorID     string
	Role        string
	RequestID   string
}

type gapTombstoneServer struct {
	mu       sync.Mutex
	calls    []gapTombstoneCall
	failNext int
}

func (g *gapTombstoneServer) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/admin/tombstones" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var body struct {
			ArtifactID string `json:"artifactId"`
			VersionID  string `json:"versionId"`
			Reason     string `json:"reason"`
			Detail     string `json:"detail"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		g.mu.Lock()
		if g.failNext > 0 {
			g.failNext--
			g.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"type":"unavailable"}`))
			return
		}
		g.calls = append(g.calls, gapTombstoneCall{
			WorkspaceID: r.Header.Get(spoke.HeaderWorkspaceID),
			ArtifactID:  body.ArtifactID, VersionID: body.VersionID,
			Reason: body.Reason, Detail: body.Detail,
			ActorType: r.Header.Get(spoke.HeaderActorType),
			ActorID:   r.Header.Get(spoke.HeaderActorID),
			Role:      r.Header.Get(spoke.HeaderRole),
			RequestID: r.Header.Get(spoke.HeaderRequestID),
		})
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}
}

func (g *gapTombstoneServer) callsFor(workspaceID string) []gapTombstoneCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []gapTombstoneCall
	for _, c := range g.calls {
		if c.WorkspaceID == workspaceID {
			out = append(out, c)
		}
	}
	return out
}

func tombstoneRegistry(t *testing.T, g *gapTombstoneServer) *spoke.Registry {
	t.Helper()
	srv := newGapTestServer(t, g.handler())
	reg, err := spoke.NewRegistry(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func newGapTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func httpErrorHandler(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, http.StatusText(code), code)
	})
}

type gapAuditSink struct {
	mu          sync.Mutex
	Body        []byte
	ContentType string
	AuthHeader  string
}

type gapAuditSinkRecord struct {
	Body        []byte
	ContentType string
	AuthHeader  string
}

func (g *gapAuditSink) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		g.mu.Lock()
		g.Body = body
		g.ContentType = r.Header.Get("Content-Type")
		g.AuthHeader = r.Header.Get("Authorization")
		g.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}
}

func (g *gapAuditSink) last() gapAuditSinkRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gapAuditSinkRecord{Body: append([]byte(nil), g.Body...), ContentType: g.ContentType, AuthHeader: g.AuthHeader}
}

func gapHex(b []byte) string { return hex.EncodeToString(b) }
