-- Review fixes: durable endpoint-handshake proof for webhook activation.
alter table events.webhook_subscriptions
  add column if not exists handshake_completed_at timestamptz,
  add column if not exists handshake_endpoint_url text not null default '';

-- Active rows predating the durable marker completed the ownership handshake
-- under the previous worker; preserve their activation while new/resumed rows
-- must prove ownership affirmatively.
update events.webhook_subscriptions
   set handshake_completed_at = updated_at,
       handshake_endpoint_url = endpoint_url
 where status = 'active' and handshake_completed_at is null;


-- Workspace-scoped cluster quota accounting (review finding 15).
alter table iam.clusters
  add column if not exists workspace_id uuid references iam.workspaces(id);
create index if not exists idx_clusters_workspace on iam.clusters (workspace_id);


-- Durable tombstone queue so Registry failures during workspace finalize are
-- retried on maintenance passes instead of being dropped after finalized_at.
create table if not exists events.workspace_artifact_tombstones (
  workspace_id uuid not null references iam.workspaces(id),
  artifact_id text not null,
  version_id text not null default '',
  status text not null default 'pending' check (status in ('pending', 'done')),
  attempts integer not null default 0,
  last_error text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (workspace_id, artifact_id, version_id)
);
create index if not exists idx_workspace_artifact_tombstones_pending
  on events.workspace_artifact_tombstones (status, created_at);
