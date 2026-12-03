-- Wave-2 (Core-3a) iam schema per design-core.md §4.1. S1.4/D-core-09:
-- Core's DB role writes exactly iam + events. All PKs are app-generated
-- UUIDv7; citext for names; jsonb payloads; timestamptz everywhere.
create extension if not exists citext;

create table if not exists iam.workspaces (
  id uuid primary key,
  name citext not null unique,
  display_name text not null,
  status text not null default 'active',
  quota jsonb not null default '{}',
  settings jsonb not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz
);

create table if not exists iam.projects (
  id uuid primary key,
  workspace_id uuid not null references iam.workspaces(id),
  name citext not null,
  namespace text not null unique,
  status text not null default 'active',
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  unique (workspace_id, name)
);
create index if not exists idx_projects_workspace on iam.projects (workspace_id);

create table if not exists iam.users (
  id uuid primary key,
  issuer text not null,
  subject text not null,
  email citext,
  display_name text,
  status text not null default 'active',
  last_login_at timestamptz,
  created_at timestamptz not null default now(),
  unique (issuer, subject)
);

create table if not exists iam.groups (
  id uuid primary key,
  source text not null,
  external_id text,
  name text not null,
  created_at timestamptz not null default now(),
  unique (source, external_id)
);
create table if not exists iam.group_members (
  group_id uuid references iam.groups(id),
  user_id uuid references iam.users(id),
  primary key (group_id, user_id)
);

create table if not exists iam.service_accounts (
  id uuid primary key,
  workspace_id uuid not null references iam.workspaces(id),
  name citext not null,
  description text,
  created_by uuid not null,
  status text not null default 'active',
  last_used_at timestamptz,
  created_at timestamptz not null default now(),
  unique (workspace_id, name)
);

create table if not exists iam.api_tokens (
  id uuid primary key,
  service_account_id uuid not null references iam.service_accounts(id),
  name text not null,
  token_hash bytea not null unique,
  token_prefix text not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);
create index if not exists idx_api_tokens_sa on iam.api_tokens (service_account_id);

create table if not exists iam.custom_roles (
  id uuid primary key,
  workspace_id uuid references iam.workspaces(id),
  name citext not null,
  rules jsonb not null,
  version int not null default 1,
  created_at timestamptz not null default now(),
  unique (workspace_id, name)
);

create table if not exists iam.role_bindings (
  id uuid primary key,
  workspace_id uuid references iam.workspaces(id),
  project_id uuid references iam.projects(id),
  resource_type text,
  resource_id text,
  scope text not null check (scope in ('platform','workspace','project','resource')),
  role_name text,
  custom_role_id uuid references iam.custom_roles(id),
  subject_type text not null check (subject_type in ('user','group','service_account')),
  subject_id uuid not null,
  created_by uuid not null,
  created_at timestamptz not null default now(),
  check ((workspace_id is null) = (scope = 'platform')),
  check (
    (scope = 'platform'  and workspace_id is null and project_id is null and resource_id is null) or
    (scope = 'workspace' and workspace_id is not null and project_id is null and resource_id is null) or
    (scope = 'project'   and workspace_id is not null and project_id is not null and resource_id is null) or
    (scope = 'resource'  and workspace_id is not null and resource_id is not null)
  ),
  check (subject_type <> 'service_account' or coalesce(role_name, '') not in ('admin', 'approver'))
);
create index if not exists idx_role_bindings_subject on iam.role_bindings (subject_type, subject_id);
create index if not exists idx_role_bindings_workspace on iam.role_bindings (workspace_id);

create table if not exists iam.k8s_identity_mappings (
  cluster_name citext not null,
  k8s_principal text not null,
  principal_id uuid references iam.users(id),
  created_by uuid not null,
  created_at timestamptz not null default now(),
  primary key (cluster_name, k8s_principal)
);

create table if not exists iam.sessions (
  id uuid primary key,
  user_id uuid not null references iam.users(id),
  client text not null,
  device_label text,
  token_family_id uuid not null,
  refresh_token_hash bytea not null unique,
  created_at timestamptz not null default now(),
  last_refreshed_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  revoke_reason text
);
create index if not exists idx_sessions_user on iam.sessions (user_id);

create table if not exists iam.idempotency_keys (
  key_hash bytea not null unique,
  request_hash bytea not null,
  response_status int not null,
  response_body jsonb not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create table if not exists iam.bootstrap_tokens (
  id uuid primary key,
  token_hash bytea not null unique,
  issued_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz
);
