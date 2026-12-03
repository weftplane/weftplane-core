-- §4.2 gate-event ingest (C6/S4): Gate exports io.weftplane.approval.*
-- CloudEvents at-least-once over the Gate→Core channel (D-core-04).
-- The event id is the dedupe key — gate's redelivery contract is
-- byte-identical envelopes with row-id event ids, so ON CONFLICT makes
-- redelivery a no-op. No feed/query surface yet (wave 2); the durable
-- record is the point.
create table if not exists events.gate_events (
  id text primary key,
  event_type text not null,
  source text not null,
  dataschema text,
  weft_event_version text,
  event_time timestamptz,
  data jsonb not null,
  received_at timestamptz not null default now()
);
create index if not exists idx_gate_events_time on events.gate_events (event_time);
