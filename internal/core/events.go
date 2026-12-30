package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/store"
)

// eventRoutes registers the §5.6 events feed: workspace-scoped (V) and
// platform-wide (PA), cursor-paged with type/since filters.
func (s *Server) eventRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/workspaces/{workspace}/events", s.authenticated(s.handleWorkspaceEvents))
	mux.HandleFunc("GET /v1/events", s.authenticated(s.handlePlatformEvents))
}

type eventJSON struct {
	SpecVersion     string          `json:"specversion"`
	ID              string          `json:"id"`
	Source          string          `json:"source"`
	Type            string          `json:"type"`
	Subject         string          `json:"subject,omitempty"`
	DataSchema      string          `json:"dataschema"`
	WefEventVersion int             `json:"wefteventversion"`
	Time            string          `json:"time"`
	WorkspaceID     string          `json:"workspaceId,omitempty"`
	Data            json.RawMessage `json:"data"`
}

func renderEvent(ev store.Event) eventJSON {
	data := ev.Data
	if len(data) == 0 {
		data = json.RawMessage("{}")
	}
	return eventJSON{
		SpecVersion: "1.0", ID: ev.ID, Source: ev.Source, Type: ev.Type,
		Subject: ev.Subject, DataSchema: ev.DataSchema, WefEventVersion: ev.WefEventVersion,
		Time: ev.Time.UTC().Format(time.RFC3339Nano), WorkspaceID: ev.WorkspaceID, Data: data,
	}
}

func (s *Server) emitEvent(ctx context.Context, ev store.Event) {
	if ev.Type == "" {
		return
	}
	if _, err := s.st.EmitEvent(ctx, ev); err != nil && s.log != nil {
		s.log.Warn("event emit failed", "type", ev.Type, "err", err)
	}
}

func (s *Server) handleWorkspaceEvents(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.resolveWorkspace(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, rbac.ActionEventsRead, rbac.Target{WorkspaceID: ws.ID}) {
		return
	}
	s.writeEventsFeed(w, r, ws.ID)
}

func (s *Server) handlePlatformEvents(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, rbac.ActionEventsRead, platformTarget(r)) {
		return
	}
	s.writeEventsFeed(w, r, "")
}

func (s *Server) writeEventsFeed(w http.ResponseWriter, r *http.Request, workspaceID string) {
	q := r.URL.Query()
	filter := store.EventFilter{
		WorkspaceID: workspaceID,
		Type:        q.Get("type"),
		TypePrefix:  q.Get("prefix"),
		Cursor:      q.Get("cursor"),
		Limit:       queryInt(r, "limit"),
	}
	if raw := q.Get("since"); raw != "" {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			t, err = time.Parse(time.RFC3339, raw)
		}
		if err != nil {
			httpx.WriteProblem(w, r, httpx.Problem{
				Type: "validation-failed", Title: "Invalid since timestamp",
				Status: http.StatusBadRequest,
			})
			return
		}
		filter.Since = t
	}
	events, next, total, err := s.st.ListEvents(r.Context(), filter)
	if err != nil {
		if errors.Is(err, store.ErrInvalidCursor) {
			invalidCursorProblem(w, r)
			return
		}
		internal(w, r)
		return
	}
	items := make([]eventJSON, 0, len(events))
	for _, ev := range events {
		items = append(items, renderEvent(ev))
	}
	writeList(w, r, items, next, total)
}
