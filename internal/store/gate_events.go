package store

// Gate-event ingest (C6/S4, design-core §4.2): the receiver half of
// Gate's at-least-once forwarder. Dedupe on the CloudEvent id is the
// idempotency pin — gate redelivers byte-identical envelopes with row-id
// ids, so a redelivery must land as no-op, never an error or a dupe row.

import (
	"context"
	"time"
)

// GateEvent is one validated CloudEvents envelope from Gate.
type GateEvent struct {
	ID              string
	Type            string
	Source          string
	DataSchema      string
	WefEventVersion string
	Time            string // RFC3339; empty = receive time
	Data            []byte // raw JSON data member
}

// IngestGateEvent persists one event; inserted is false when the id was
// already recorded (idempotent redelivery).
func (s *Store) IngestGateEvent(ctx context.Context, e *GateEvent) (bool, error) {
	var ts time.Time
	if e.Time == "" {
		ts = time.Now()
	} else {
		t, err := time.Parse(time.RFC3339, e.Time)
		if err != nil {
			return false, err
		}
		ts = t
	}
	tag, err := s.Pool.Exec(ctx, `
		insert into events.gate_events (id, event_type, source, dataschema, weft_event_version, event_time, data)
		values ($1, $2, $3, nullif($4, ''), nullif($5, ''), $6, $7)
		on conflict (source, id) do nothing`,
		e.ID, e.Type, e.Source, e.DataSchema, e.WefEventVersion, ts, e.Data)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
