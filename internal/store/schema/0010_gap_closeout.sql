-- Gap closeout (§5.1 displayName, §5.5 finalize, §5.6-6.7 events/webhooks,
-- §5.7 log tickets, §6.8 verifier record).
alter table iam.projects add column if not exists display_name text not null default '';
alter table iam.workspaces add column if not exists finalized_at timestamptz;
alter table iam.idempotency_keys add column if not exists response_content_type text not null default 'application/json';

create table if not exists events.events (
  id text primary key,
  source text not null default 'weftplane://core',
  type text not null,
  subject text not null default '',
  dataschema text not null default '',
  weft_event_version int not null default 1 check (weft_event_version = 1),
  event_time timestamptz not null default now(),
  workspace_id uuid,
  data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists idx_events_time on events.events (event_time desc, id desc);
create index if not exists idx_events_ws_time on events.events (workspace_id, event_time desc, id desc)
  where workspace_id is not null;
create index if not exists idx_events_type_time on events.events (type, event_time desc, id desc);

create table if not exists events.webhook_subscriptions (
  id uuid primary key,
  workspace_id uuid references iam.workspaces(id),
  endpoint_url text not null,
  description text not null default '',
  event_types text[] not null default '{}',
  event_types_prefix text[] not null default '{}',
  schema_versions int[] not null default '{1}',
  status text not null default 'pending_handshake'
    check (status in ('active','paused','auto_paused','pending_handshake')),
  disabled_reason text not null default '',
  secret_ciphertext bytea not null,
  primary_secret_ciphertext bytea not null,
  secondary_secret_ciphertext bytea,
  secondary_expires_at timestamptz,
  rotated_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz
);
create index if not exists idx_webhook_subs_ws on events.webhook_subscriptions (workspace_id)
  where deleted_at is null;

create table if not exists events.webhook_deliveries (
  id uuid primary key,
  subscription_id uuid not null references events.webhook_subscriptions(id) on delete cascade,
  event_id text not null,
  event_source text not null default 'weftplane://core',
  event_type text not null,
  workspace_id uuid,
  payload jsonb not null default '{}'::jsonb,
  status text not null default 'pending' check (status in ('pending','delivered','dead')),
  attempt_count int not null default 0,
  next_attempt_at timestamptz not null default now(),
  last_status_code int,
  last_error text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  delivered_at timestamptz,
  unique (subscription_id, event_source, event_id)
);
create index if not exists idx_webhook_deliveries_due on events.webhook_deliveries (next_attempt_at)
  where status = 'pending';
create index if not exists idx_webhook_deliveries_sub on events.webhook_deliveries (subscription_id, created_at);

create table if not exists events.audit_verifications (
  id uuid primary key,
  mode text not null check (mode in ('tail','full')),
  valid boolean not null,
  verified_rows int not null,
  head_id uuid,
  head_hash bytea,
  broken_at uuid,
  error text not null default '',
  interrupted_pending int not null default 0,
  anchored boolean not null default false,
  started_at timestamptz not null default now(),
  finished_at timestamptz not null default now()
);
create index if not exists idx_audit_verifications_finished on events.audit_verifications (finished_at desc);

create table if not exists events.log_tickets (
  ticket_hash bytea primary key,
  workspace_id uuid not null,
  namespace text not null,
  release_name text not null,
  release_uid text not null default '',
  session_id text not null,
  principal_id text not null,
  principal_type text not null default '',
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists idx_log_tickets_expiry on events.log_tickets (expires_at);

-- Reserved queue for future namespace cleanup automation. Core currently
-- inserts pending intent rows only: there is no consumer/routing, C7 has no
-- cleanup frame, agents lack Namespace delete RBAC, and Fleet has no
-- workload-cluster credentials.
create table if not exists events.workspace_namespace_cleanups (
  id uuid primary key,
  workspace_id uuid not null,
  namespace text not null,
  status text not null default 'pending' check (status in ('pending','scheduled','done')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (workspace_id, namespace)
);
