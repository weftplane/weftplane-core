-- events schema per design-core.md §4.2 (audit chain D8) — the wave-2
-- slice. Webhook/eventing tables (events.events, webhook_*) land with 3b;
-- the audit tables are D8's write-ahead record and verifier substrate.
-- Partitioned parents need live partitions: the store ensures the current
-- month partition before inserts (events.ensure_audit_partition).
create table if not exists events.audit_log (
  -- D10 (deviation from design §4.3): a unique constraint on a partitioned
  -- table must include all partitioning columns, so `id primary key` on a
  -- `partition by range (time)` table cannot be created (SQLSTATE 0A000).
  -- The PK is (id, time); chain order still = id order (uuidv7), and a
  -- non-unique id index serves the guarded completion UPDATE.
  id uuid,
  time timestamptz not null default now(),
  actor_type text not null,
  actor_id uuid,
  actor_display text,
  workspace_id uuid,
  action text not null,
  resource_type text,
  resource_id text,
  request_id text not null,
  decision_id uuid,
  prev_hash bytea not null,
  entry_hash bytea not null,
  payload jsonb not null,
  outcome text,
  completed_at timestamptz,
  outcome_detail jsonb,
  primary key (id, time)
) partition by range (time);
create index if not exists idx_audit_log_time on events.audit_log (time);
create index if not exists idx_audit_log_workspace_time on events.audit_log (workspace_id, time);
create index if not exists idx_audit_log_actor on events.audit_log (actor_id);
create index if not exists idx_audit_log_id on events.audit_log (id);

create table if not exists events.audit_anchors (
  id uuid primary key,
  anchored_at timestamptz not null,
  head_id uuid not null,
  head_hash bytea not null,
  verified_rows int not null
);

-- Month partition helper (security review I-G2/D4 discipline: the completion
-- UPDATE is a single guarded statement — WHERE outcome = 'pending' — and the
-- chain-hash columns are never updated).
create or replace function events.ensure_audit_partition(ts timestamptz)
returns void language plpgsql as $$
declare
  start_ts timestamptz := date_trunc('month', ts);
  end_ts timestamptz := start_ts + interval '1 month';
  name text := 'audit_log_' || to_char(start_ts, 'YYYY_MM');
begin
  execute format(
    'create table if not exists events.%I partition of events.audit_log for values from (%L) to (%L)',
    name, start_ts, end_ts);
end $$;
