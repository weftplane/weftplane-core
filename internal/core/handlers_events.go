package core

// §4.2 gate-event ingest (C6/S4, FLAG A): the receiver half of Gate's
// at-least-once forwarder. Internal-route posture — mounted only on the
// mTLS internal listener (the sa/gate pin is the only identity Gate can
// present there), never on the public surface. The validator accepts
// exactly the shape scaffold's sink pins (structured mode
// application/cloudevents+json, wefteventversion=1, source
// weftplane://gate); anything else 400s and gate's stall-never-skip
// cursor holds rather than losing the row.

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/store"
)

// cloudEvent is the CloudEvents 1.0 structured envelope (+ the
// wefteventversion extension).
type cloudEvent struct {
	SpecVersion string `json:"specversion"`
	ID          string `json:"id"`
	Source      string `json:"source"`
	Type        string `json:"type"`
	Subject     string `json:"subject,omitempty"`
	DataSchema  string `json:"dataschema"`
	// design-core.md:612: wefteventversion is INTEGER,
	// major-only. Gate sends a number — typing it as string made every
	// forwarded event a decode 400.
	WefEventVersion int             `json:"wefteventversion"`
	Time            string          `json:"time"`
	Data            json.RawMessage `json:"data"`
}

func (s *Server) handleGateEvent(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/cloudevents+json") {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "CloudEvents structured mode required",
			Status: http.StatusUnsupportedMediaType,
		})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyJSON+1))
	if err != nil || len(raw) > maxBodyJSON {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Unreadable event body",
			Status: http.StatusBadRequest,
		})
		return
	}
	var ev cloudEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Undecodable CloudEvent",
			Status: http.StatusBadRequest,
		})
		return
	}
	if ev.SpecVersion != "1.0" || ev.ID == "" || !strings.HasPrefix(ev.Type, "io.weftplane.") ||
		!strings.HasPrefix(ev.Source, "weftplane://gate") || ev.WefEventVersion != 1 ||
		ev.Time == "" || len(ev.Data) == 0 || string(ev.Data) == "null" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "CloudEvent fails the Gate sink contract",
			Status: http.StatusBadRequest,
		})
		return
	}
	// RFC3339 is part of the sink contract: a bad clock format is a 400 the
	// gate side can see and fix, never a 500 its stall-never-skip cursor
	// would retry forever.
	if _, err := time.Parse(time.RFC3339, ev.Time); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "CloudEvent time is not RFC3339",
			Status: http.StatusBadRequest,
		})
		return
	}
	wsID := ""
	var dataObj map[string]any
	if json.Unmarshal(ev.Data, &dataObj) == nil {
		if v, ok := dataObj["workspaceId"].(string); ok && isUUID(v) {
			wsID = v
		}
	}
	t, _ := time.Parse(time.RFC3339, ev.Time)
	_, err = s.st.IngestGateEventWithMirror(r.Context(), &store.GateEvent{
		ID:              ev.ID,
		Type:            ev.Type,
		Source:          ev.Source,
		DataSchema:      ev.DataSchema,
		WefEventVersion: strconv.Itoa(ev.WefEventVersion),
		Time:            ev.Time,
		Data:            ev.Data,
	}, store.Event{
		Source: ev.Source, Type: ev.Type, Subject: ev.Subject,
		DataSchema: ev.DataSchema, WefEventVersion: ev.WefEventVersion,
		Time: t, WorkspaceID: wsID, Data: ev.Data,
	})
	if err != nil {
		// 500 (not 2xx) is deliberate: gate's cursor stalls and retries, and
		// the mirrored event commits atomically with the ingress row.
		internal(w, r)
		return
	}
	// 200 on insert AND dedupe: redelivery is a no-op by contract.
	w.WriteHeader(http.StatusOK)
}
