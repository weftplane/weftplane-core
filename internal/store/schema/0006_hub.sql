-- Hub state per design-core.md §4.3 (S1.4 keeps Core to iam + events).
-- Cluster identity and agent credentials live in iam; delivery
-- bookkeeping (shard-ring leases, desired-state projection log) in
-- events. C7 semantics live in design-fleet.md §5.
create table if not exists events.replica_leases (         -- shard-ring membership (§3.3)
  replica_id text primary key,              -- pod name
  expires_at timestamptz not null           -- TTL 15 s, refreshed every 5 s
);

create table if not exists iam.clusters (                  -- connection registry + agent identity (Core-owned)
  id uuid primary key,
  name citext not null unique,
  labels jsonb not null default '{}',
  status text not null default 'registered', -- registered|connected|unreachable|retired
  agent_version text,
  wefteventversion integer not null default 1, -- agent-declared max envelope major (§5.2 rule 2)
  capabilities text[] not null default '{}',   -- agent-declared capability set (§5.2 rule 3)
  last_seen_at timestamptz,
  last_acked_revision bigint not null default 0,
  active_cert_fingerprint text,             -- currently valid agent client cert
  prev_cert_fingerprint text,               -- §5.10 dual-cert grace: the replaced cert…
  prev_cert_accepted_until timestamptz,     -- …stays acceptable until now()+24h (lost renewal frame)
  revoked_at timestamptz,                   -- S2.8: set on delete/retire → instant revocation
  created_at timestamptz not null default now()
);

create table if not exists iam.agent_bootstrap_tokens (    -- one-time, hashed; replacement via :rotate-token (D10, S2.8)
  id uuid primary key,
  cluster_id uuid not null references iam.clusters(id),
  token_hash bytea not null unique,
  token_prefix text not null,
  issued_at timestamptz not null default now(),
  expires_at timestamptz not null,          -- issued_at + 30d max validity (§7.1)
  used_at timestamptz,                      -- one-time use
  revoked_at timestamptz,
  issued_by uuid not null
);
create index if not exists idx_agent_bootstrap_tokens_cluster on iam.agent_bootstrap_tokens (cluster_id);

create table if not exists events.agent_desired_state (    -- per-cluster delivery projection (§3.3)
  cluster_id uuid not null references iam.clusters(id),
  revision bigint not null,                 -- monotonic per cluster (per-cluster sequence)
  manifest jsonb not null,                  -- C7 desired-state message (rendered manifests ref)
  created_at timestamptz not null default now(),
  dispatched_at timestamptz,
  acked_at timestamptz,
  primary key (cluster_id, revision)
);
create index if not exists idx_agent_desired_state_unacked
  on events.agent_desired_state (cluster_id, acked_at) where acked_at is null;
