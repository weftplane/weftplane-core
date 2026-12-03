package core

// Gate-event ingest tests (C6/S4): dedupe-on-id is the receiver half of
// gate's at-least-once redelivery contract — the same envelope twice
// lands exactly one row and both requests answer 200.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const c6EventTemplate = `{
	"specversion": "1.0",
	"id": %q,
	"source": "weftplane://gate/approval",
	"type": "io.weftplane.approval.decided",
	"dataschema": "https://weftplane.io/schemas/gate/approval-decided.json",
	"wefteventversion": 1,
	"time": "2026-11-21T12:00:00Z",
	"data": {"approvalId": "01920000-0000-7000-8000-00000000c6a1"}
}`

func postEvent(t *testing.T, s *Server, id, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/events", strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	s.handleGateEvent(w, r)
	return w
}

func TestGateEventIngestDedupe(t *testing.T) {
	f := newApprovalFixture(t)
	s := f.s

	body := fmt.Sprintf(c6EventTemplate, "01920000-0000-7000-8000-00000000ev01")
	if w := postEvent(t, s, "", "application/cloudevents+json", body); w.Code != http.StatusOK {
		t.Fatalf("first ingest status %d: %s", w.Code, w.Body.String())
	}
	if w := postEvent(t, s, "", "application/cloudevents+json", body); w.Code != http.StatusOK {
		t.Fatalf("redelivery status %d: %s", w.Code, w.Body.String())
	}

	n := 0
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.gate_events where id = $1`,
		"01920000-0000-7000-8000-00000000ev01").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("gate_events rows for the id = %d, want 1 (redelivery is a no-op)", n)
	}
}

func TestGateEventIngestValidation(t *testing.T) {
	f := newApprovalFixture(t)
	s := f.s

	if w := postEvent(t, s, "", "application/json", fmt.Sprintf(c6EventTemplate, "01920000-0000-7000-8000-00000000bad0")); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("plain json status %d, want 415", w.Code)
	}
	if w := postEvent(t, s, "", "application/cloudevents+json", `{not json`); w.Code != http.StatusBadRequest {
		t.Errorf("garbage status %d, want 400", w.Code)
	}

	const id = "01920000-0000-7000-8000-00000000bad1"
	bad := map[string]string{
		"specversion": strings.Replace(fmt.Sprintf(c6EventTemplate, id), `"specversion": "1.0"`, `"specversion": "0.3"`, 1),
		"source":      strings.Replace(fmt.Sprintf(c6EventTemplate, id), `weftplane://gate/approval`, `weftplane://other/approval`, 1),
		"weftevent":   strings.Replace(fmt.Sprintf(c6EventTemplate, id), `"wefteventversion": 1`, `"wefteventversion": 2`, 1),
		// Integer major-only — the string form is not a valid
		// envelope (it decode-fails, the same 400 class).
		"wefteventstr": strings.Replace(fmt.Sprintf(c6EventTemplate, id), `"wefteventversion": 1`, `"wefteventversion": "1"`, 1),
		"nodata":       strings.Replace(fmt.Sprintf(c6EventTemplate, id), `"data": {"approvalId": "01920000-0000-7000-8000-00000000c6a1"}`, `"data": null`, 1),
		"notype":       strings.Replace(fmt.Sprintf(c6EventTemplate, id), `io.weftplane.approval.decided`, `com.other.decided`, 1),
	}
	for name, body := range bad {
		if w := postEvent(t, s, "", "application/cloudevents+json", body); w.Code != http.StatusBadRequest {
			t.Errorf("%s status %d, want 400", name, w.Code)
		}
	}
}

// TestGateEventIngestBadTime pins the ingest contract: a non-RFC3339 time is
// a 400 problem the gate side can fix — never a 500 its stall-never-skip
// cursor would retry forever.
func TestGateEventIngestBadTime(t *testing.T) {
	f := newApprovalFixture(t)
	body := strings.Replace(fmt.Sprintf(c6EventTemplate, "01920000-0000-7000-8000-00000000bad2"),
		`"time": "2026-11-21T12:00:00Z"`, `"time": "yesterday-ish"`, 1)
	w := postEvent(t, f.s, "", "application/cloudevents+json", body)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "not RFC3339") {
		t.Errorf("body %s, want the time-format problem", w.Body.String())
	}
}

// TestGateEventIngestCompositeDedupe pins the (source,id) dedupe key
// (sec-review INFO-4): the same id under a different gate source is a
// distinct event, while redelivery within one source stays a no-op.
func TestGateEventIngestCompositeDedupe(t *testing.T) {
	f := newApprovalFixture(t)
	other := strings.Replace(fmt.Sprintf(c6EventTemplate, "01920000-0000-7000-8000-00000000ev02"),
		`weftplane://gate/approval`, `weftplane://gate/fleet`, 1)
	for _, body := range []string{
		fmt.Sprintf(c6EventTemplate, "01920000-0000-7000-8000-00000000ev02"),
		other, other,
	} {
		if w := postEvent(t, f.s, "", "application/cloudevents+json", body); w.Code != http.StatusOK {
			t.Fatalf("ingest status %d: %s", w.Code, w.Body.String())
		}
	}
	n := 0
	if err := f.st.Pool.QueryRow(context.Background(),
		`select count(*) from events.gate_events where id = $1`,
		"01920000-0000-7000-8000-00000000ev02").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("rows for the id = %d, want 2 (one per source)", n)
	}
}
