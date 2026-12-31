# Weftplane Core — Design

> Design record for weftplane-core. Platform-wide context: [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md). Sibling records: [design-registry.md](https://github.com/weftplane/weftplane-registry/blob/main/docs/design-registry.md), [design-operator.md](https://github.com/weftplane/weftplane-operator/blob/main/docs/design-operator.md), [design-gate.md](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md), [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md), [design-gateway.md](https://github.com/weftplane/weftplane-gateway/blob/main/docs/design-gateway.md), [design-lens.md](https://github.com/weftplane/weftplane-lens/blob/main/docs/design.md), [design-cli.md](https://github.com/weftplane/weftplane-cli/blob/main/docs/design-cli.md).

---

## 1. Purpose

Weftplane Core is the platform's central API server and the entry point for every human and machine client (Console, `wftctl`, CI systems, Studio). Per [design-platform.md §6](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md), it owns:

1. **The platform REST API**: workspaces, projects, IAM, role bindings, service accounts, orchestration verbs, and proxy endpoints to Registry/Gate/Lens.
2. **Workspace/IAM**: tenants (workspace → project), principals, roles, RoleBindings, deny-by-default authorization.
3. **Orchestration hub**: hub-and-spoke sequencing of Registry and Gate calls for publish and deploy; spokes never call each other or Core.
4. **Control-stream hub host**: the endpoint Weft Agents dial (protocol owned by [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md) — referenced, not redefined). Core duties: agent authentication (bootstrap token → cert), connection registry, desired-state dispatch, status fan-in.
5. **Event + webhook hub**: canonical CloudEvents, webhook subscriptions, HMAC-signed at-least-once delivery.
6. **Sole Kubernetes touchpoint**: only Core touches the management cluster (`agents.weftplane.io` CRDs, pod logs). Console/CLI never receive kubeconfigs.

Non-goals: Core does not store artifacts (Registry), evaluate policy (Gate), place across clusters (Fleet), or execute anything.

## 2. Goals and Non-Goals

### 2.1 Goals

| # | Goal |
|---|---|
| GC-1 | Serve the complete platform REST surface: OpenAPI 3.1, RFC 9457 errors, cursor pagination, `Idempotency-Key`, `X-Request-Id`. |
| GC-2 | Enforce deny-by-default workspace/project/resource/platform-scoped RBAC for every request. |
| GC-3 | Sequence publish and deploy across Registry/Gate/CR-apiserver with write-ahead audit for every mutation. |
| GC-4 | Host the control-stream hub at horizontally scalable cost with zero desired-state loss across replica restarts. |
| GC-5 | Deliver events to webhook subscriptions at-least-once, HMAC-signed, with versioned payloads. |
| GC-6 | Meet the platform SLOs: 99.9% availability, p99 read < 300 ms, p99 write < 800 ms (T2 topology). |
| GC-7 | Run on Postgres only in v0.x — no Redis/message broker/extra infra; single Deployment, scale-out by replicas. |

### 2.2 Non-Goals

1. Policy evaluation or approval logic (Gate). Core transmits and records, never decides.
2. Artifact storage, search index internals, referral validation (Registry). Core proxies.
3. Placement computation and rollout strategy (Fleet, a later phase). Core dispatches what CRs/Fleet produce.
4. Token-cost analytics and trace storage (Lens). Proxied reads deferred (§11).
5. Serving Console/CLI UI assets or CLI contract ([design-cli.md](https://github.com/weftplane/weftplane-cli/blob/main/docs/design-cli.md)).

## 3. Architecture

### 3.1 Internal decomposition

```
                     Console / wftctl / CI (TLS, OIDC / api_token)
                                      │
                 ┌────────────────────▼───────────────────────┐  :PORT REST + ops (default 8081)
                 │                weftplane-core              │       (/healthz,/readyz,/metrics)
                 │ ┌────────────────────────────────────────┐ │  :9443 ConnectRPC + hub (mTLS)
                 │ │ middleware: request-id · traceparent · │ │
                 │ │ authn · authz(RBAC) · ratelimit ·      │ │
                 │ │ problem+json · security headers        │ │
                 │ └────────────────────────────────────────┘ │
                 │  ┌─────────┐ ┌──────────┐ ┌─────────────┐  │
                 │  │ IAM svc │ │ Orchest. │ │ CR gateway  │──┼──▶ management-cluster apiserver
                 │  │ (iam)   │ │ svc      │ │ (informer   │  │    (agents.weftplane.io, pods/log)
                 │  └─────────┘ └────┬─────┘ │  cache)     │  │
                 │  ┌─────────┐ ┌────▼─────┐ └─────────────┘  │
                 │  │ Audit   │ │ Registry/│   ┌────────────┐ │
                 │  │ (WA +   │ │ Gate/    │   │ Hub: conn  │ │◀── Weft Agents (egress mTLS)
                 │  │ chain)  │ │ Lens     │   │ registry,  │ │    (control stream)
                 │  └─────────┘ │ clients  │   │ shard ring,│ │
                 │  ┌─────────┐ └──────────┘   │ dispatch,  │ │
                 │  │ Eventing│ ┌──────────┐   │ fan-in     │ │
                 │  │ + webhook│ │ Streaming│  └────────────┘ │
                 │  │ worker  │ │ (SSE/WS) │                  │
                 │  └─────────┘ └──────────┘                  │
                 └───────┬──────────────────┬─────────────────┘
                         ▼                  ▼
              Postgres (iam|events)       Registry / Gate (ConnectRPC 9443, mTLS)
```

Module responsibilities:

| Module | Responsibility | Notes |
|---|---|---|
| Authn | Validate bearer: Core-signed access JWT (15 min, JWKS), `wfp_` api token, or bootstrap token; ID tokens accepted only at session creation | JWKS cached, refresh-on-unknown-kid (§7.2) |
| Authz | RBAC engine over cached RoleBinding snapshot; deny-by-default (§6.2) | 15–30 s TTL cache, invalidated on binding writes |
| IAM svc | workspaces, projects, users, groups, service accounts, api tokens, role bindings, custom roles, sessions | sqlc + pgx, `iam` schema |
| Orchestration svc | publish sequencer, deploy sequencer, approvals proxy | Registry/Gate clients over ConnectRPC 9443 mTLS |
| CR gateway | Read/write `agents.weftplane.io` CRs via controller-runtime typed client; shared informer caches for reads | Sole K8s access; least-privilege ServiceAccount |
| Hub | 9443 listener for Weft Agents: auth (bootstrap token → cert), per-connection registry, consistent-hash shard ring, desired-state dispatch, status fan-in | Wire protocol defined by [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md) |
| Eventing | Transactional outbox into `events`; LISTEN/NOTIFY wake; webhook delivery worker pool; subscription CRUD | `events` schema |
| Audit | Write-ahead decision recorder, hash chain, anchors, verifier job | `events.audit_log` (§4.2) |
| Streaming | Logs SSE (CLI) / WebSocket (Console) broker over pluggable LogSource | §5.7, §6.5 |
| Rate limiter | Per-pod in-process sliding windows (§7.4) | No shared store |

### 3.2 Scale unit and state placement

Single stateless Deployment `weftplane-core`; replicas 2–5 (HPA on CPU + concurrent hub connections). **Scale unit = one replica.**

| Concern | Placement | Rationale |
|---|---|---|
| Live agent connections, shard ring membership, log stream buffers, rate-limit counters, IAM cache | Per-pod (in-memory) | Cheap, no shared infra; correctness does not depend on them (§3.3) |
| All durable state (IAM, events, audit, hub queues, sessions, idempotency) | Shared Postgres — `iam` + `events` schemas only; Core's distinct least-privilege DB role writes exactly these two | Single writer discipline per schema |
| Core token-signing keys | Shared K8s Secret (any replica can sign/verify) | 90-day rotation, dual-key overlap (§7.2) |
| Webhook delivery workers | Every replica (claims work via `FOR UPDATE SKIP LOCKED`) | No leader election needed |
| Audit chain head | Shared Postgres row, serialized by `SELECT … FOR UPDATE` | Low volume (mutations only); correctness over throughput (§4.3) |

**Schema alignment:** v0.x Postgres schemas are exactly `iam` and `events`. Core's distinct least-privilege DB role writes only these two, and no other component's credentials can write them. Hub state is folded in: cluster identity and agent credentials live in `iam`, delivery bookkeeping (replica leases, desired-state projection log) lives in `events`. The earlier draft's separate `hub` schema is dropped.

### 3.3 Hub scale-out: shard ring + Postgres desired-state log

The requirement: any Core replica may serve REST, but desired-state push to a connected agent requires the replica holding that agent's stream. Decision (per recommended option):

1. **Consistent-hash ring over cluster ID.** Each replica registers its identity (pod IP/hostname) in a lease table (`events.replica_leases`, TTL 15 s, refreshed 5 s). All replicas compute the same ring (1000 virtual nodes); replica R owns cluster C iff hash(C) maps to R. Only the owner pushes live.
2. **Postgres-backed desired-state log** (`events.agent_desired_state`): CR-watch events and API-driven messages are written per cluster with a monotonically increasing `revision` by *any* replica (writer of the CR does it inline). Push is at-least-once; the agent acks revisions; `iam.clusters.last_acked_revision` tracks progress. On reconnect, the owner replays unacked revisions.
3. **Correctness does not depend on the ring.** Desired state is a *delivery projection* of CRs: if the log is lost or a replica dies mid-push, a reconnecting agent is re-synced from CRs (full desired-state resync on connect + on revision gap). The log exists for ordering and replay efficiency, not as truth.
4. **Topology changes:** on scale-up/down the ring rebalances; displaced agents receive GOAWAY and reconnect with backoff+jitter (≤ 5 s), then replay. No LB sticky sessions are required; ingress needs only TCP/TLS-passthrough.

Alternatives rejected: Redis pub/sub (extra infra); single hub leader via lease (availability bottleneck, defeats multi-replica SLO); LB sticky sessions only (invisible to app, breaks on rollout).

### 3.4 Request paths (mapping to [design-platform.md §6.2](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md))

- **Control path (§6.2.1):** Console/CLI → Core REST → Core dispatches to Registry/Gate (ConnectRPC). Console never reaches Postgres, CRDs, or spokes directly.
- **Reconcile path (§6.2.2):** Core writes `AgentRelease`/`AgentDefinition` CRs; Gate's validating webhook enforces at write time — the authoritative enforcement even for GitOps writers. Core additionally performs a **Gate pre-check** *before* writing (fast feedback) — two Gate roles, kept distinct (§6.4).
- **Cluster path (§6.2.4):** Weft Agent → mTLS ConnectRPC → Core hub (§3.3).
- **Data path (§6.2.3):** not Core's (Gateway). Core only meters nothing, sees nothing.

### 3.5 SLO engineering (§11 mapping)

| SLO | Mechanism |
|---|---|
| p99 read < 300 ms | CR reads served from informer caches (no apiserver round-trip); IAM binding snapshot cache (TTL 20 s); pgxpool (20 conns/replica, 5 replicas = 100 ≤ Postgres `max_connections` 200 in T1 sizing); primary-key/covering indexes per §4 |
| p99 write < 800 ms | Publish path validates request/session, runs Gate pre-check, then stages (inline only, descriptor bytes verbatim) and commits (§6.3); a deny/expectedVersion mismatch returns before any Registry stage so no orphan session is created: budget validate 250 ms + pre-check 250 ms + stage/commit 500 ms ≈ 1 s worst case (stagingRef skips stage); CR writes budgeted 300 ms (apiserver p99 incl. Gate webhook); audit insert shares the mutation transaction (no extra round-trip) |
| 99.9% availability | ≥2 replicas, PDB `minAvailable: 1`, graceful drain (hub GOAWAY + 30 s), stateless JWT validation (any replica), Postgres HA in T2/T3 (managed or patroni); T1 is best-effort (single-node Postgres) |

## 4. Data model

Postgres, accessed via sqlc. Schemas: `iam` and `events` only — Core's DB role may write exactly these two (§3.2). All PKs are app-generated UUIDv7 (time-ordered, index-locality). `citext` for names; `jsonb` for payloads. Timestamps `timestamptz`. Sketch level: keys, indexes, integrity columns.

### 4.1 `iam` schema

```sql
create table iam.workspaces (
  id uuid primary key,
  name citext not null unique,              -- slug, used in /v1/workspaces/{workspace}
  display_name text not null,
  status text not null default 'active',    -- active|suspended|deleting
  quota jsonb not null default '{}',        -- {max_projects, max_releases, max_api_tokens,
                                            --  max_webhook_subscriptions, max_clusters}
  settings jsonb not null default '{}',     -- workspace settings, e.g. publish.fail-closed (§6.3)
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz                    -- soft delete, 7-day grace
);

create table iam.projects (
  id uuid primary key,
  workspace_id uuid not null references iam.workspaces(id),
  name citext not null,
  namespace text not null unique,           -- wp-{ws}-{proj}-{hash8} uniqueness scheme
  status text not null default 'active',
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  unique (workspace_id, name)
);
create index on iam.projects (workspace_id);

create table iam.users (                     -- JIT-provisioned on first OIDC login
  id uuid primary key,
  issuer text not null,                     -- OIDC issuer URL
  subject text not null,                    -- OIDC `sub` claim
  email citext,
  display_name text,
  status text not null default 'active',    -- active|disabled
  last_login_at timestamptz,
  created_at timestamptz not null default now(),
  unique (issuer, subject)
);

create table iam.groups (
  id uuid primary key,
  source text not null,                     -- oidc|local
  external_id text,                         -- claim group name (null for local)
  name text not null,
  created_at timestamptz not null default now(),
  unique (source, external_id)
);
create table iam.group_members (
  group_id uuid references iam.groups(id),
  user_id uuid references iam.users(id),
  primary key (group_id, user_id)
);

create table iam.service_accounts (
  id uuid primary key,
  workspace_id uuid not null references iam.workspaces(id),
  name citext not null,
  description text,
  created_by uuid not null,                 -- principal id
  status text not null default 'active',
  last_used_at timestamptz,
  created_at timestamptz not null default now(),
  unique (workspace_id, name)
);

create table iam.api_tokens (                -- opaque, `wfp_` prefix, SHA-256 at rest
  id uuid primary key,
  service_account_id uuid not null references iam.service_accounts(id),
  name text not null,
  token_hash bytea not null unique,         -- sha256(token)
  token_prefix text not null,               -- first 12 chars, display/audit only
  expires_at timestamptz not null,          -- mandatory expiry: default 90 d, max 365 d
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);
create index on iam.api_tokens (service_account_id);

create table iam.custom_roles (
  id uuid primary key,
  workspace_id uuid references iam.workspaces(id),  -- null = platform custom role (admin-gated)
  name citext not null,
  rules jsonb not null,                     -- [{action:"release.write", effect:"allow"|"deny"}]
  version int not null default 1,           -- bump on edit; bindings pin (role_id, version)
  created_at timestamptz not null default now(),
  unique (workspace_id, name)
);

-- The 'platform' scope exists so that workspace creation has an owner (it is
-- outside the workspace/project/resource scopes).
create table iam.role_bindings (
  id uuid primary key,
  workspace_id uuid references iam.workspaces(id),   -- null iff scope=platform
  project_id uuid references iam.projects(id),       -- set iff scope=project
  resource_type text,                                -- set iff scope=resource, e.g. "release"
  resource_id text,                                  -- "{namespace}/{name}"
  scope text not null check (scope in ('platform','workspace','project','resource')),
  role_name text,                                    -- built-in: admin|publisher|deployer|approver|viewer|auditor
  custom_role_id uuid references iam.custom_roles(id),
  subject_type text not null check (subject_type in ('user','group','service_account')),
  subject_id uuid not null,
  created_by uuid not null,
  created_at timestamptz not null default now(),
  -- Platform scope ⇔ null workspace; every other scope requires a workspace. (An earlier
  -- num_nonnulls form evaluated a single argument and made platform-scope bindings —
  -- including the bootstrap admin's — uninsertable.)
  check ((workspace_id is null) = (scope = 'platform')),
  check (
    (scope = 'platform'  and workspace_id is null and project_id is null and resource_id is null) or
    (scope = 'workspace' and workspace_id is not null and project_id is null and resource_id is null) or
    (scope = 'project'   and workspace_id is not null and project_id is not null and resource_id is null) or
    (scope = 'resource'  and workspace_id is not null and resource_id is not null)
  ),
  -- Admin and approver are human-only; custom-role denials are enforced app-side.
  check (subject_type <> 'service_account' or coalesce(role_name, '') not in ('admin', 'approver'))
);
create index on iam.role_bindings (subject_type, subject_id);
create index on iam.role_bindings (workspace_id);

create table iam.k8s_identity_mappings (    -- Core-owned admission mapping resource
  cluster_name citext not null,             -- management/workload cluster the principal authenticated against
  k8s_principal text not null,              -- raw AdmissionReview userInfo identity, e.g. "system:serviceaccount:ci:deployer"
  principal_id uuid references iam.users(id),  -- null = explicit deny row
  created_by uuid not null,
  created_at timestamptz not null default now(),
  primary key (cluster_name, k8s_principal)
);

create table iam.sessions (                  -- Core-issued CLI/Console sessions
  id uuid primary key,
  user_id uuid not null references iam.users(id),
  client text not null,                     -- cli|console
  device_label text,                        -- OS/hostname snapshot for user-visible session list
  token_family_id uuid not null,            -- refresh-token reuse detection (§7.1)
  refresh_token_hash bytea not null unique,
  created_at timestamptz not null default now(),
  last_refreshed_at timestamptz not null default now(),
  expires_at timestamptz not null,          -- 30-day sliding
  revoked_at timestamptz,
  revoke_reason text
);
create index on iam.sessions (user_id);

create table iam.idempotency_keys (          -- Idempotency-Key support
  key_hash bytea not null unique,           -- sha256(key + workspace + principal + method + path)
  request_hash bytea not null,
  response_status int not null,
  response_body jsonb not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null           -- 24 h
);

create table iam.bootstrap_tokens (          -- first-run admin (§7.5)
  id uuid primary key,
  token_hash bytea not null unique,
  issued_at timestamptz not null default now(),
  expires_at timestamptz not null,          -- 24 h
  used_at timestamptz                       -- single-use
);
```

### 4.2 `events` schema

```sql
create table events.events (                 -- CloudEvents 1.0 rows, monthly range partitions
  id uuid primary key,
  time timestamptz not null,
  type text not null,                       -- io.weftplane.*
  source text not null,                     -- e.g. "/v1/workspaces/{ws}" or component URI
  subject text,                             -- resource ref, e.g. "agentrelease/prod/sre-assistant"
  workspace_id uuid,                        -- null = platform-scope event
  wefteventversion int not null default 1,  -- payload schema version
  data jsonb not null,
  data_schema text not null                 -- https://weftplane.io/schemas/events/{type}/{v}.json
) partition by range (time);
create index on events.events (type, time);
create index on events.events (workspace_id, time);

create table events.webhook_subscriptions (
  id uuid primary key,
  workspace_id uuid references iam.workspaces(id),  -- null = platform subscription (admin-only)
  endpoint_url text not null,
  event_types text[],                       -- exact match; empty = all
  event_types_prefix text[],                -- e.g. {"io.weftplane.release."}
  schema_versions int[] not null default '{1}',     -- accepted `wefteventversion` majors
  status text not null default 'pending_handshake',  -- pending_handshake|active|paused|auto_paused (§5.6)
  secret_encrypted bytea not null,          -- AES-GCM, key from K8s Secret (retrievable: HMAC sign)
  primary_key_id text not null,
  secondary_key_id text,                    -- rotation overlap (§5.6)
  secondary_secret_encrypted bytea,
  secondary_expires_at timestamptz,
  created_at timestamptz not null default now(),
  check (event_types is not null or event_types_prefix is not null)
);
create index on events.webhook_subscriptions (workspace_id);

create table events.webhook_deliveries (
  id uuid primary key,
  subscription_id uuid not null references events.webhook_subscriptions(id),
  event_id uuid not null references events.events(id),
  status text not null default 'pending',   -- pending|delivered|dead|skipped
  attempt_count int not null default 0,
  next_attempt_at timestamptz,
  last_response_code int,
  last_error text,
  delivered_at timestamptz,
  unique (subscription_id, event_id)
);
create index on events.webhook_deliveries (status, next_attempt_at)
  where status in ('pending');
create index on events.webhook_deliveries (subscription_id, event_id);

create table events.audit_log (              -- write-ahead, hash-chained; monthly partitions
  id uuid primary key,                      -- uuidv7; chain order = id order
  time timestamptz not null default now(),
  actor_type text not null,                 -- user|service_account|system|agent
  actor_id uuid,
  actor_display text,                       -- email / sa name at action time
  workspace_id uuid,
  action text not null,                     -- "release.create", "iam.role_binding.delete", …
  resource_type text,
  resource_id text,
  request_id text not null,                 -- X-Request-Id
  decision_id uuid,                         -- Gate decision (pre-check or webhook), if any
  prev_hash bytea not null,                 -- chain: entry_hash of previous row (genesis = zeros)
  entry_hash bytea not null,                -- sha256(prev_hash || canonical(payload_cols))
  payload jsonb not null,                   -- decision details; INCLUDED in hash
  outcome text,                             -- pending|success|failure — EXCLUDED from hash
  completed_at timestamptz,                 -- EXCLUDED from hash (§6.8); UPDATE grant restricted to
  outcome_detail jsonb                      --   (outcome, completed_at, outcome_detail) — see §6.8
) partition by range (time);
create index on events.audit_log (time);
create index on events.audit_log (workspace_id, time);
create index on events.audit_log (actor_id);

create table events.audit_anchors (          -- nightly head anchor (§6.8, verifier job)
  id uuid primary key,
  anchored_at timestamptz not null,
  head_id uuid not null,
  head_hash bytea not null,
  verified_rows int not null
);
```

Canonical hash input: `prev_hash || canonical_json(time, actor_type, actor_id, action, resource_type, resource_id, request_id, decision_id, payload)` (RFC 8785 JSON canonicalization). `outcome*` columns are excluded so a single completion UPDATE cannot invalidate the chain; the decision itself is immutable and hashed.

### 4.3 Hub state (`iam` + `events` schemas; Core is limited to two writable schemas)

```sql
create table events.replica_leases (         -- shard-ring membership (§3.3)
  replica_id text primary key,              -- pod name
  expires_at timestamptz not null           -- TTL 15 s, refreshed every 5 s
);

create table iam.clusters (                  -- connection registry + agent identity (Core-owned)
  id uuid primary key,
  name citext not null unique,
  labels jsonb not null default '{}',
  status text not null default 'registered', -- registered|connected|unreachable|retired
  agent_version text,
  last_seen_at timestamptz,
  last_acked_revision bigint not null default 0,
  active_cert_fingerprint text,             -- currently valid agent client cert
  revoked_at timestamptz,                   -- set on delete/retire → instant revocation
  created_at timestamptz not null default now()
);

create table iam.agent_bootstrap_tokens (    -- one-time, hashed; replacement via :rotate-token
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
create index on iam.agent_bootstrap_tokens (cluster_id);

create table events.agent_desired_state (    -- per-cluster delivery projection (§3.3)
  cluster_id uuid not null references iam.clusters(id),
  revision bigint not null,                 -- monotonic per cluster (per-cluster sequence)
  manifest jsonb not null,                  -- C7 desired-state message (rendered manifests ref)
  created_at timestamptz not null default now(),
  dispatched_at timestamptz,
  acked_at timestamptz,
  primary key (cluster_id, revision)
);
create index on events.agent_desired_state (cluster_id, acked_at) where acked_at is null;
```

Growth bound: `events.agent_desired_state` grows unbounded otherwise — a GC job purges rows **acked** more than 7 days ago (default; configurable). Correctness is unaffected: the CR resync on connect (§3.3) is truth; the log is a delivery projection.

## 5. Interfaces and APIs

### 5.1 Conventions (platform-wide — restated for Core)

- REST/JSON, OpenAPI 3.1; the Core spec is the root of the generated contract suites.
- Errors: RFC 9457 `application/problem+json`; `type` URIs under `https://weftplane.io/problems/{slug}`; extension members `requestId`, `ruleIds` (policy denials), `details`. Example:

```json
{
  "type": "https://weftplane.io/problems/policy-denied",
  "title": "Policy pre-check denied",
  "status": 422,
  "detail": "Deploy blocked by policy 'require-signed-artifacts'",
  "requestId": "req_01HV8…",
  "ruleIds": ["gate.signing.require-cosign", "gate.sbom.required"]
}
```

- Pagination: opaque cursor `?cursor=…&limit=…` (default 50, max 500), with a bounded scan guard (50,000 rows / 100 pages → `422 list-too-large`) and numeric-aware sort-key comparison. Cursor = base64url JSON `{"k":"<last sort key>","i":"<last id>","d":"next"}`. Every list response: `{"items":[…], "nextCursor":"…", "totalEstimate": 1234}`.
- Field selection `?fields=` rejects unknown or empty-map projections with `400 validation-failed`; sorting `?sort=-createdAt` uses numeric-aware ordering on documented fields.
- `Idempotency-Key`: honored on all Core-owned unsafe methods; retried writes replay the original result for 24 h (§4.1 `iam.idempotency_keys`); key scoped to (principal, method, path, query string). Proxied Registry publish-session create/manifest/cancel routes forward the header but add no Core replay layer (Registry replays inline stage and commit only; §6.3). Non-JSON responses release the claim, completion uses a detached context so client cancellation still settles the replay row, errors and handler panics release the claim (panic re-propagated after a detached 5 s release), and empty bodies settle to `null`. A replayed response body never carries one-time credentials (`bootstrapToken`, `accessToken`, `refreshToken`, `token`): those fields are blanked before the replay row is persisted, so a client that lost the live response (e.g. a login replay) must re-authenticate without the key.
- Every response carries `X-Request-Id` (echoed or generated); W3C `traceparent` propagated to Registry/Gate calls.
- Authn: `Authorization: Bearer` — Core-signed access JWT (15 min, `aud=weftplane-core`), or `wfp_…` api token, or bootstrap token (bootstrap endpoints only). No cookies for API auth → CSRF N/A.

### 5.2 Resource inventory

Auth/scope column shows minimum role required; all roles are evaluated per §6.2. `PA`=platform admin, `A`=workspace admin, `P`=publisher, `D`=deployer, `AP`=approver, `V`=viewer, `AU`=auditor.

| Path | Methods | Role | Notes |
|---|---|---|---|
| `/v1/auth/sessions` | POST | public (+ID token) | Exchange OIDC ID token → Core session (§7.1) |
| `/v1/auth/sessions/refresh` | POST | refresh token | Rotating refresh; reuse detection kills family |
| `/v1/auth/sessions` · `/v1/auth/sessions/{id}` | GET · DELETE | any principal | List / revoke own sessions |
| `/v1/auth/bootstrap/session` | POST | bootstrap token | First-run only; single-use, 24 h (§7.5) |
| `/v1/whoami` | GET | any principal | Principal, bindings, quotas, feature flags |
| `/v1/workspaces` | GET · POST | any · PA | POST = platform scope |
| `/v1/workspaces/{workspace}` | GET · PATCH · DELETE | V · A · PA | DELETE = soft, 7-day grace |
| `/v1/workspaces/{workspace}/projects` · `…/{project}` | GET · POST · GET · PATCH · DELETE | V · `project.create` · V · `project.create` · `project.create` | Namespace auto-assigned; mutations require `project.create` (Admin or custom role) |
| `/v1/workspaces/{workspace}/role_bindings` · `…/{id}` | GET · POST · DELETE | V · A · A | Workspace/project/resource scopes |
| `/v1/workspaces/{workspace}/projects/{project}/role_bindings` | GET · POST · DELETE | V · A · A | Project-scoped bindings |
| `/v1/platform/role_bindings` · `…/{id}` | GET · POST · DELETE | PA · PA · PA | Platform-scope bindings |
| `/v1/workspaces/{workspace}/roles` · `…/{id}` | GET · POST · PATCH · DELETE | V · A · A · A | Custom roles (allow/deny rule sets) |
| `/v1/users` · `/v1/users/{id}` | GET · PATCH | PA | Disable/enable; JIT-provisioned users |
| `/v1/groups` · `/v1/groups/{id}/members` | GET · POST · POST · DELETE | PA | Local groups; OIDC groups synced from claims |
| `/v1/workspaces/{workspace}/service_accounts` · `…/{id}` | GET · POST · PATCH · DELETE | V · A · A · A | No default permissions on create (least privilege) |
| `/v1/workspaces/{workspace}/service_accounts/{id}/tokens` · `…/{token-id}` | POST · GET · DELETE | A | Secret returned once; hash at rest |
| `/v1/artifacts` · `/v1/artifacts/{type}/{name}` · `…/versions` · `…/versions/{version}` | GET | `artifact.read` (≥1 workspace or PA) | **Proxy → Registry**; response passthrough + request id |
| `/v1/workspaces/{workspace}/publishes` | POST | P | **Publish orchestration** (§6.3); accepts exactly one of `stagingRef` or inline `artifact` (`name`/`version`/raw `descriptor`/`layers`, optional `labels`/`channels`/`expectedVersion`); sync, 30 s timeout, idempotent; returns `digest`/`releaseDigest`, `policyState`, `policyPending`; Gate unreachable → `policy-pending` artifact or retryable `503` when `publish.fail-closed=true` (§6.3) |
| `/v1/workspaces/{workspace}/publish/sessions` · `/v1/publish/sessions/{id}` · `…/manifest` | POST · GET · DELETE · PUT | P | Core-proxied Registry two-phase publish-session routes for Console/CLI; raw descriptor bytes preserved, workspace UUID forwarded as context; `{session, report, pushPlan}` on create and `{session}` (or session-shaped) on read/manifest/delete; `Idempotency-Key` forwarded when present, Core adds no replay layer on these proxy routes, and Registry replays only inline stage and commit — not session create, manifest reconciliation, or cancel, so retries of those are not deduplicated |
| `/v1/workspaces/{workspace}/releases` | GET · POST | V · D | POST = deploy/rollback (new revision; body pins digest) |
| `/v1/workspaces/{workspace}/fleets` · `…/{name}` | GET | V | Workspace `release.read`; lists/reads AgentFleet CRs only in `CORE_FLEET_NAMESPACE` (default `weftplane-system`); Core does not create AgentFleets or patch them for placement/routing (its only AgentFleet patch is the key-scoped abort annotation `agents.weftplane.io/fleet-abort` applied by `POST /v1/workspaces/{workspace}/fleets/{name}:abort`, preserving existing annotations). Ownership is the AgentFleet metadata annotation `weftplane.io/workspace=<workspace UUID>`, mirrored by Fleet from the Core-stamped AgentRelease marker; only fleets whose annotation equals the path workspace UUID are included. Fleet's opaque `weftplane.io/release-namespace` annotation is preserved verbatim and not resolved by Core (Fleet resolves it). Missing or mismatched markers are unowned/foreign (fail closed) with no inference from AgentRelease names, namespaces, `weftplane.io/release-namespace`, or `releaseRef`; foreign/unowned fleets are omitted/404 |
| `/v1/workspaces/{workspace}/fleets/{name}:abort` | POST | D | Workspace `release.write`; requires the AgentFleet `weftplane.io/workspace` metadata annotation to equal the path workspace UUID (missing/mismatched or foreign = 404 before body read, audit, or mutation; no releaseRef/name/namespace inference). Reads current generation and applies a key-scoped JSON merge patch setting `agents.weftplane.io/fleet-abort` to `<generation>` or `<generation>:rollback`, preserving existing annotations including Fleet's workspace marker and opaque `weftplane.io/release-namespace` (Core does not resolve it; Fleet does); audits `fleet.abort` write-ahead; Fleet remains sole status writer |
| `/v1/workspaces/{workspace}/dashboard/links` | POST | V | Workspace `workspace.read`; mints 5-minute ES256 compact JWS for an allowlisted Lens view (`/lens/traces`, `/lens/usage`, `/lens/cost`, `/lens/reconciliation`, `/lens/deploy-events`); `iss=CORE_LINK_ISSUER`, `aud=weftplane-console`, `wfp_ws`, `wfp_view`; `Cache-Control: no-store`, optional `/link?slt=` URL when `CORE_CONSOLE_URL` is set; audit `dashboard.link` omits token |
| `/v1/workspaces/{workspace}/releases/{namespace}/{name}` | GET · PATCH · DELETE | V · D · D | PATCH: replicas/labels; DELETE: retire |
| `/v1/workspaces/{workspace}/releases/{namespace}/{name}/describe` | GET | V | CR + conditions + recent events + related AgentDefinition (informer cache) |
| `/v1/workspaces/{workspace}/agent_definitions` · `…/{namespace}/{name}` | GET · POST · GET · PATCH | V · D · V · D | AgentDefinition CR proxy |
| `/v1/workspaces/{workspace}/releases/{namespace}/{name}/logs` | GET (SSE) · GET (WS upgrade) | `logs.read` | §5.7; WS requires one-time ticket |
| `/v1/approvals` · `/v1/approvals/{id}/decision` | GET · POST | AP | **Proxy → Gate** |
| `/v1/sandboxes` | POST | author · studio SA | **SandboxRun CR proxy** (§5.2.1, OQ-studio-03); body = composed SandboxRun CR + lease token; strict-allowlist validated; lease Secret written first, CR in `weftplane-system` via Core's SA (D-13) |
| `/v1/sandboxes/{name}` | GET | author · studio SA | CR status relay; **404 until the Operator materializes** (executor retries with backoff) |
| `/v1/sandboxes/{name}/teardown` | POST | author · studio SA | Deletes the CR — the Operator finalizer does the rest; idempotent (repeat/unknown = `202`) |
| `/v1/audit` · `/v1/workspaces/{workspace}/audit` | GET | PA · A · AU | Query + filter; `GET /v1/audit/verify` (PA · AU) — latest chain verification |
| `/v1/workspaces/{workspace}/webhook_subscriptions` · `…/{id}` | GET · POST · GET · PATCH · DELETE | A | CRUD; PATCH pauses/resumes |
| `/v1/workspaces/{workspace}/webhook_subscriptions/{id}:rotate` · `:test` | POST | A | Key rotation; test delivery |
| `/v1/platform/webhook_subscriptions` | GET · POST · PATCH · DELETE | PA | Platform events |
| `/v1/workspaces/{workspace}/events` · `/v1/events` | GET | V · PA | Events feed (cursor, `type`/`since` filters) |
| `/v1/clusters` · `/v1/clusters/{name}` | GET · POST · GET · DELETE | PA | POST returns one-time bootstrap token (§6.6) and is workspace-scoped: pass `?workspace=<name>` when multiple live workspaces exist (`wftctl` passes it; missing → `400 validation-failed`, unknown → `404`); DELETE/retire immediately revokes the cluster's tokens and cert via the revocation list (§6.6, §7.1) |
| `/v1/clusters/{name}:rotate-token` | POST | PA | Replacement one-time token; idempotent replays omit the plaintext |
| `/v1/clusters/{name}/identity_mappings` · `…/{principal}` | GET · POST · DELETE | PA | Mappings keyed globally by k8s principal (Gate ignores `cluster_name`); POST refuses a principal mapped to a different user **or carrying an explicit deny row** (409 — delete first), DELETE removes every cluster's rows |
| `/.well-known/jwks.json` | GET | public | Core token-signing keys |
| `/healthz` · `/readyz` · `/metrics` (8081) | GET | ops | liveness / readiness (DB + informer sync) / Prometheus |

### 5.2.1 Sandbox provisioning (OQ-studio-03, design-studio §5)

Studio's executor provisions ephemeral test-run sandboxes through Core — **D-13: studio issues no Kubernetes API calls; Core's service account is the sanctioned CR writer.** The surface is a strict, validated proxy, not a generic CR write: a blind `SandboxRun` body would be admin-equivalent power (arbitrary workloads in `weftplane-system`), so every field is an explicit allowlist and anything Core would not write is refused (`422 sandbox-invalid`), never dropped.

**Contract.**

- `POST /v1/sandboxes` — capability `sandbox.write` (Core's `resource.verb` token form of the ratified `sandboxes:write`), scoped to the workspace named in `spec.workspace`. Body: `{"sandbox": <SandboxRun CR>, "leaseToken": <string>}`. The CR must carry `apiVersion: agents.weftplane.io/v1alpha1`, `kind: SandboxRun`, `metadata.name` matching `sbx-[a-z0-9](-[a-z0-9-]*)` (≤ 50-char suffix, maps to the Operator's `wp-sbx-{suffix}` namespace, §5.1 of design-studio), and exactly the `weftplane.io/sandbox: "true"` annotation plus an optional `weftplane.release.digest` annotation matching `^sha256:[a-f0-9]{64}$` (C9 revision identity). Unknown fields — including `metadata.namespace`, labels, and any `status` block — are refused outright. Validation before any write: `spec.definition` is valid JSON ≤ 256 KiB whose sha256 equals `spec.definitionDigest` (hash over the canonical JSON form — sorted keys, compact, number spelling preserved, no HTML escaping — so apiserver key reordering cannot produce a stored form the Operator refuses); `spec.ttl` > 0 and ≤ 8 h; `spec.egressProfile == "gateway+lens"` (the only ratified profile); `spec.resources` cpu/memory positive quantities and pods > 0; optional `spec.budget` (§5.5) carries `tokenCap`/`costCapMicros` together, neither negative, a zero-value budget stored as absent; and `spec.gatewayLease.secretName` is **pinned to the composer's derivation** `wp-sbx-<suffix>-lease` — any other value is refused `422`, so the lease write can never aim at a foreign Secret. `leaseToken` is required and ≤ 8 KiB — it never rides the CR, logs, or audit payload.
- On success the **lease Secret is written first** (namespace `weftplane-system`, name `spec.gatewayLease.secretName`, key `token` = the lease token — its only resting place), then the SandboxRun CR (D-13). `201 {"name", "namespace"}` with the derived `wp-sbx-<suffix>`. A duplicate live name is `409 conflict` **before the Secret write** — a replayed provision must never rotate a live sandbox's lease. The Secret is stamped with an owner marker (`weftplane.io/sandbox-name` = the CR name): an existing Secret owned by a *different* SandboxRun is refused (`409`), never overwritten — one workspace's author must not rotate another sandbox's lease token. `Idempotency-Key` replay per §5.1.
- `GET /v1/sandboxes/{name}` — capability `sandbox.read` scoped to the CR's workspace. Relays `{name, namespace, conditions, provisionedAt, expiresAt}` from CR status; the namespace is derived from the name until the Operator stamps status. **`404` until the CR exists** — the executor treats it as retryable and backs off.
- `POST /v1/sandboxes/{name}/teardown` — capability `sandbox.write`. Deletes the CR; the Operator's finalizer performs namespace teardown, lease revocation, and budget close (design-studio §5.6). Idempotent: a missing CR (already torn down or never existed) is a no-op `202` with no audit row — nothing changed, so nothing is recorded.

Every mutation writes the §6.8 write-ahead audit row naming the acting principal before the K8s write, with a payload of workspace/project/digest/secret-name only. No policy gate applies on these routes: the sandbox admission context is OQ-studio-10 and is enforced at materialization, not at provisioning. The CR path is covered by fake-client unit tests and by an envtest drill (`-tags envtest`, `test/envtest/crds` SandboxRun fixture) exercising lease-Secret write, CR create, read, duplicate refusal, and teardown against a real kube-apiserver.

### 5.3 Representative schemas (OpenAPI 3.1 excerpts)

```yaml
Workspace:
  type: object
  required: [id, name, status, createdAt]
  properties:
    id:        { type: string, format: uuid, readOnly: true }
    name:      { type: string, pattern: '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])$' }
    displayName: { type: string, maxLength: 128 }
    status:    { type: string, enum: [active, suspended, deleting] }
    quota:
      type: object
      properties:
        maxProjects:             { type: integer, minimum: 1 }
        maxReleases:             { type: integer }
        maxApiTokens:            { type: integer }
        maxWebhookSubscriptions: { type: integer }
        maxClusters:             { type: integer }
    createdAt: { type: string, format: date-time, readOnly: true }

RoleBinding:
  type: object
  required: [scope, subject, role]
  properties:
    scope:       { type: string, enum: [platform, workspace, project, resource] }
    workspaceId: { type: string, format: uuid, readOnly: true }
    workspace:   { type: string }            # name
    project:     { type: string }
    resource:    { type: string, pattern: '^[a-z]+/[\w.-]+/[\w.-]+$' }  # kind/ns/name
    role:
      oneOf:
        - type: string, enum: [admin, publisher, deployer, approver, viewer, auditor]
        - type: object, properties: { customRoleId: { type: string, format: uuid } }
    subject:
      type: object
      required: [type, id]
      properties:
        type: { type: string, enum: [user, group, serviceAccount] }
        id:   { type: string, format: uuid }

WebhookSubscription:
  type: object
  required: [endpointUrl, eventTypes]
  properties:
    endpointUrl:   { type: string, format: uri }   # https only
    description:   { type: string, maxLength: 1024 }
    eventTypes:        { type: array, items: { type: string } }        # exact, [] = all
    eventTypesPrefix:  { type: array, items: { type: string } }
    schemaVersions:    { type: array, items: { type: integer }, default: [1] }
    status:        { type: string, enum: [pending_handshake, active, paused, auto_paused] }
    disabledReason: { type: string }
    secondaryExpiresAt: { type: string, format: date-time }  # present during rotation overlap
    # secret never returned; only create and rotate reveal the new key once

PublishRequest:
  type: object
  required: [type, stagingRef]
  properties:
    type:       { type: string, enum: [agent, mcp, skill, prompt] }
    stagingRef: { type: string }   # staging manifest ref from the Registry push leg
    expectedVersion: { type: string }  # semver
    labels:     { type: object, additionalProperties: { type: string } }

DeployRequest (AgentRelease spec):
  type: object
  required: [project, artifact, target]
  properties:
    project:  { type: string }
    artifact:
      type: object
      required: [type, name, digest]
      properties:
        type:   { type: string, enum: [agent, mcp, skill, prompt] }
        name:   { type: string }
        digest: { type: string, pattern: '^sha256:[a-f0-9]{64}$' }  # digest pin (§5.1 rules)
        version: { type: string }    # optional display; digest is truth
    target:
      type: object
      properties:
        cluster:  { type: string }   # rejected 422 validation-failed when non-empty; absent/empty writes AgentRelease in project namespace (Core only patches AgentFleets via the key-scoped abort annotation)
        replicas: { type: integer, minimum: 0 }
    values:   { type: object }       # plain data only; secretKeyRef for secrets
```

**`target.cluster` routing:** Core writes the `AgentRelease` in the project namespace (`wp-{workspace}-{project}-{hash8}`) and does not create AgentFleets or patch them for placement/routing; its only AgentFleet patch is the key-scoped abort annotation `agents.weftplane.io/fleet-abort` applied by `POST /v1/workspaces/{workspace}/fleets/{name}:abort`, preserving existing annotations. `target.cluster` is never an `AgentRelease` field (placement is Fleet's — Operator design §4.7). In this release a non-empty `target.cluster` is rejected with `422 validation-failed` before project lookup, authz, audit, Registry/Gate calls, or CR writes; absent/empty proceeds on the project-namespace AgentRelease path, and Fleet placement is created separately by Fleet.

**Workspace ownership marker:** Core stamps `weftplane.io/workspace=<workspace UUID>` on every AgentRelease it creates, upserts, or replaces (caller PATCH only touches labels, so the annotation stays authoritative). AgentReleases live in project namespaces (`wp-*`) while Fleet runs in `weftplane-system`; an AgentFleet CR referencing a Core-created release outside the Fleet/Core fleet namespace carries the Fleet-owned opaque metadata annotation `weftplane.io/release-namespace=<project namespace>`. Fleet resolves `releaseRef.name` in that namespace (absent/empty falls back to the AgentFleet namespace; an invalid DNS-1123 label fails closed and Fleet removes the marker), renders CRs preserving that namespace, and mirrors that marker onto the AgentFleet metadata annotation `weftplane.io/workspace` in the AgentFleet/Core fleet namespace on each reconcile (watch/resync). Core reads/aborts AgentFleets only in `CORE_FLEET_NAMESPACE`, preserves `weftplane.io/release-namespace` opaquely without resolving or validating it (Fleet does), and treats the AgentFleet `weftplane.io/workspace` annotation as the sole ownership authority, including only fleets whose value equals the path workspace UUID and returning missing/mismatched fleets as unowned/foreign (omitted from lists, 404 on get/abort before body read, audit, or mutation). Unmarked fleets stay fail-closed until Fleet's next reconcile; Core does not backfill AgentFleet markers or provide an async backfill guarantee, and performs no inference from AgentRelease names, namespaces, `weftplane.io/release-namespace`, or `releaseRef`.

### 5.4 Built-in role permission matrix (deny-by-default; custom roles = explicit rule sets)

| Action | admin | publisher | deployer | approver | viewer |
|---|---|---|---|---|---|
| workspace.read / project.read / whoami | ✅ | ✅ | ✅ | ✅ | ✅ |
| workspace.create / platform bindings / users / clusters | ✅ (PA only) | — | — | — | — |
| project.create · iam bindings/roles · service accounts · api tokens · webhooks · workspace audit | ✅ | — | — | — | — |
| artifact.read | ✅ | ✅ | ✅ | ✅ | ✅ |
| artifact.publish | ✅ | ✅ | — | — | — |
| release.read / events.read | ✅ | ✅ | ✅ | ✅ | ✅ |
| release.write (deploy/scale/rollback/delete) | ✅ | — | ✅ | — | — |
| logs.read | ✅ | ✅ | ✅ | ✅ | — |
| approval.decide | ✅ | — | — | ✅ | — |
| audit.read (workspace) | ✅ | — | — | — | — |

Service accounts are created with **no bindings**; an admin must bind explicitly. SAs cannot create sessions (token-only), can never hold `admin` or `approver` (human-only — every approval traces to a person), and have no IAM-management actions in their usable permission set. At evaluation time a `service_account` subject additionally **never matches `approval.decide` or any `iam.*` management action, regardless of custom-role rules** — the §4.1 DB CHECK sees only built-in role_names and cannot catch a custom role granting those actions to an SA.

**Auditor role.** A built-in `auditor` role exists: `audit.read`, Gate decision reads, and verification-report reads — **no write actions**. It is granted `GET /v1/audit/verify`.

**Author role (OQ-studio-03).** A built-in `author` role exists for the Studio spoke (design-studio §7.3): Studio's own surfaces (drafts, eval sets, runs, transcripts, workflows) live in Studio's role table; Core-side the author carries `sandbox.read` / `sandbox.write` (§5.2.1) plus catalog reads — `workspace.read`, `project.read`, `artifact.read` (composition resolves pieces via Core C2/C3). It is deliberately absent from the §2.3 forwarding precedence: an author-only grant forwards as `viewer` on spoke calls. Studio's service principal (an `iam.service_accounts` row bound as `author`, the sa/studio credential class per §7.3) receives the same capability set.

### 5.5 Idempotency, quotas, concurrency

- Quotas: workspace `quota` counters checked on write (projects, releases, API tokens, webhook subscriptions, clusters) against `maxProjects`, `maxReleases`, `maxApiTokens`, `maxWebhookSubscriptions`, and `maxClusters`; `403 quota-exceeded` problem. Quota documents are canonicalized/validated on create/patch (known fields, integer minimums; `quota:null` clears to `{}`); workspace `settings` must be a JSON object (no NUL/unpaired-surrogate escapes; explicit `null` rejected). Cluster registration is workspace-scoped: with multiple live workspaces callers pass `?workspace=<name>` (missing → `400 validation-failed`, unknown → `404`; `wftctl` passes it), rows store `workspace_id`, and `maxClusters` counts only that workspace. Quota definitions are Core-owned single source; Gate admission reads a Core-served snapshot with ≤ 60 s staleness, and both quota-exceeded and quota-unavailable deny (fail closed). Admission-level enforcement remains Gate's.
- Workspace deletion: soft-delete with 7-day grace, then an irreversible finalize job (hourly maintenance loop, `CORE_WORKSPACE_FINALIZE_INTERVAL`) — revokes all role bindings and service accounts (and their tokens), deletes custom roles, soft-deletes projects and webhook subscriptions, inserts durable `events.workspace_artifact_tombstones` rows (retried by maintenance on Registry failure, backfilled from retained `artifact.published` events), records namespace-cleanup **pending-intent rows** for workspace project namespaces, sets `finalized_at`, and records an audited `workspace.deleted` event. Namespace cleanup is **not automated**: the queue is reserved and Core has no consumer/routing; C7 controlstream has no cleanup command frame, Cluster Agents apply/prune CRs but have no Namespace delete path or RBAC, and the Fleet controller has no workload-cluster credentials. Rows remain `pending` until an operator/external reconciler deletes them (runbook §7); real automation requires a hub→agent cleanup frame plus acknowledgement contract amendment, so do not claim agents process these rows. Tombstone failures do not roll back finalization. Finalization is idempotent and safe to retry.
- CR write concurrency: Core CR updates use optimistic concurrency (resourceVersion); Fleet abort uses a key-scoped JSON merge patch that preserves concurrently patched annotations (including Fleet's workspace marker and other metadata); conflicts → `409` problem, client retries with refetch.
- Core-owned unsafe REST routes (POST/PATCH/DELETE workspace, project, IAM, roles, groups, service accounts, tokens, sessions, clusters, approvals, sandboxes, releases, webhooks, log tickets, publishes) are wrapped with `Idempotency-Key` replay: a retry within 24 h replays the recorded result without repeating the mutation or re-invoking Registry/Gate; replay bodies blank plaintext credentials (§7.1). Claims are scoped by query string, released on non-JSON responses, completion errors, and handler panics (detached 5 s context, panic re-propagated), and settled with a detached context. Core-proxied Registry publish-session routes forward `Idempotency-Key` but are not wrapped and add no replay layer (§6.3).

### 5.6 Events and webhook delivery semantics

Envelope: CloudEvents 1.0 structured mode (`application/cloudevents+json`), types `io.weftplane.*`. Core-owned catalog (initial): `workspace.created`, `workspace.updated`, `workspace.deleted`, `project.created`, `artifact.published`, `release.created`, `release.reconciled`, `release.failed`, `policy.decided` (mirrored from Gate), `approval.requested`, `approval.decided`, `agent.connected`, `agent.disconnected`, `cluster.registered`, `audit.anchored`, `audit.verification_failed` *(audit-chain verifier failure — §7.7)*, `gateway.decision` *(from the Gateway's runtime-policy decision stream)*, `fleet.rollout_aborted` *(reserved for spoke/fan-in relay; no Core emitter constant)*. Core emits `workspace.created`, `workspace.updated`, `workspace.deleted`, `project.created`, `artifact.published`, `release.created`, `cluster.registered`, `approval.decided`, `audit.anchored`, and `audit.verification_failed` directly; Gate event ingest inserts the `events.gate_events` ingress row and mirrored `io.weftplane.*` event in one transaction (an oversized mirror payload rolls both back so retries are atomic and deduplicated), and the remaining catalog names are reserved for spoke/fan-in relay. Events are stored in `events.events`, fanned out transactionally to matching active subscriptions in `events.webhook_deliveries` (type prefixes match literally via `starts_with`, not SQL `LIKE` wildcards), and exposed at `/v1/workspaces/{workspace}/events` and `/v1/events` with cursor pagination and `type`/`prefix`/`since`/`fields` filters.

**Payload schema versioning.** Mechanism: CloudEvents **extension attribute `wefteventversion`** (integer, major-only) as the authoritative discriminator, mirrored in the standard `dataschema` attribute = `https://weftplane.io/schemas/events/{type}/{version}.json` (published JSON Schema per type/version).

Justification: (a) the `type` taxonomy stays stable, so subscription filters never break on a payload change — embedding versions in `type` was rejected for that reason; (b) an integer extension attribute is greppable, filterable, and survives naive JSON consumers; (c) `dataschema` gives machine-readable validation without inventing a second header contract. Rules: data evolves additively within a major; a breaking change bumps the major. Subscriptions declare accepted majors (`schemaVersions`, default latest at creation). During the platform's two-minor-version deprecation window, Core transcodes deliveries down to a subscriber's pinned major via a per-type versioned marshaller registry; after the window, undeliverable versions dead-letter with an explicit error. v0.x ships only version 1.

Delivery worker (§6.7): at-least-once, per-subscription serial ordering (event-time), retries with exponential backoff, HMAC request signing with two-key rotation overlap, `410 Gone` → `auto_paused`, dead-letter after 24 h.

**SSRF controls:** subscription endpoints must be `https://`; URL hosts are validated at create/update **and re-resolved at every delivery** — private, link-local, loopback, unique-local, link-local metadata, IPv4-mapped, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001::/32`) ranges (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16` incl. `169.254.169.254`, `::1`, `fc00::/7`, `fe80::/10`, `0.0.0.0/8`) and non-`https` schemes are rejected, with DNS rebinding defeated by pinning the validated IP for the connection while preserving the original `Host` header, disabling redirects, and pinning TLS SNI to the endpoint host. Configured egress proxy URLs must be valid HTTP/HTTPS URLs (invalid proxy configuration fails closed at delivery/handshake time). T0/T1 default: direct egress with the validation above. Enterprise option: per-workspace egress proxy with a destination allowlist (config, §9). Payload caps: event `data` ≤ 256 KiB at ingest; delivery request body ≤ 1 MiB total; oversized events are rejected at publish, not truncated. Retries remain HMAC-signed (§6.7).

**Endpoint-ownership proof.** Create-time URL validation alone lets a tenant register a victim's URL as an amplification target (24 h retry window, 1 MiB bodies). Subscriptions therefore **activate only after a signed handshake**: Core POSTs a challenge (nonce + timestamp) to the endpoint and requires an HMAC response computed with the subscription secret; completion is conditional on `pending_handshake` status and the endpoint URL that was challenged and records a durable proof (`handshake_completed_at` + `handshake_endpoint_url`). Any URL change, pause, or `auto_paused` transition clears the proof; resuming to `active` returns to `pending_handshake` and requires a fresh proof, and legacy `active` rows without proof are re-challenged. Deliveries to subscriptions whose handshake never completed are **not attempted**; such subscriptions sit in `pending_handshake` status.

### 5.7 Logs streaming transport

One resource, content-negotiated:

- **Console: WebSocket** (`GET …/logs` with `Upgrade: websocket`). Auth via one-time ticket: `POST /v1/workspaces/{ws}/releases/{ns}/{name}/logs/ticket` (authenticated, 30 s TTL, single-use, bound to session id + release UID) → `?ticket=` query param, since browsers cannot set `Authorization` on WS. The ticket must not leak via ingress/proxy request logs: log configs must **scrub the `ticket` query parameter**, or the ticket is carried in `Sec-WebSocket-Protocol` instead of the URL.
- **CLI: SSE over HTTP/2** (`Accept: text/event-stream`). Chosen over WebSocket for the CLI because: standard HTTP survives proxies/LBs that mangle WS upgrades; reconnect is trivial (`Last-Event-ID` header); unidirectional server→client fits log tailing; HTTP/2 avoids HTTP/1.1 buffering pitfalls. Event IDs are monotonic log offsets.

Shared framing: `event: log` chunks with `id: <offset>` and `data: {"offset":…,"ts":…,"line":…}`; `event: status` for reconciliation notices (`resync` when a resume cursor predates the ring buffer, or when a live consumer falls behind and is dropped after a final resync notice; `ended`); `event: error` (problem+json in `data`). Both modes are backed by the same LogSource abstraction: **direct mode** (T1: Core tails pod logs via apiserver — Core is the sole Kubernetes touchpoint) and **proxy mode** (T2+: control stream to the Weft Agent; proxy mode without a hub-backed source answers `503 log-proxy-unavailable`). Per-stream concurrency is limited (10 per token, 2 per IP for unauthenticated ticket streams) with `429` + `Retry-After`/`RateLimit-*` headers. SSE writes carry a 15 s write deadline plus 15 s keepalive comments; WebSocket uses strict RFC 6455 frames with a 256 KiB payload cap and 30 s ping, JSON `{event,id?,data}` frames, and a single-use ticket bound to workspace/namespace/release name/release UID/session/principal (the ticket is accepted via `?ticket=` or `Sec-WebSocket-Protocol: weftplane.logs` and only its SHA-256 hash is stored). Client frames must be masked; fragmented text/binary messages are reassembled across continuation frames (initial opcode 0x1/0x2, continuation 0x0 until FIN), interleaved control frames (0x8/0x9/0xA, FIN=1, ≤125 bytes) are answered immediately, total reassembled payload is capped at 256 KiB, and non-minimal length encodings (126 <126; 127 ≤0xFFFF), reserved bits, fragmented control frames, continuation without a start, and a new data frame during fragmentation are rejected. Server frames remain unfragmented and strictly parsed; malformed client frames close with protocol error 1002 and transport EOF closes without a frame. A bounded subscriber channel that fills triggers hub drop with a final resync status and channel close; stream-map/refcount entries are removed when the last subscriber unsubscribes or the pump ends. The release log hub keeps the last 256 KiB per release key `(namespace, name, UID)`; `Last-Event-ID` within the window replays at offset, an older cursor gets `event: status` resync, and lines over 256 KiB are truncated. Reconnect from a time uses `since`.

## 6. Key flows

### 6.1 F1 — Device-flow login (`wftctl login`) → session

```
wftctl                Dex/IdP                     Core
  │ POST device_authz   │                            │
  ├────────────────────▶│ verification_uri + code    │
  │◀─ device_code ──────┤ user approves in browser   │
  │ poll token endpoint (interval)                   │
  ├────────────────────▶│                            │
  │◀─ id_token (JWT) ───┤                            │
  │ POST /v1/auth/sessions {id_token} ───────────────▶ 1 verify JWT (issuer, aud, sig via cached JWKS)
  │                                                  │ 2 JIT-provision user (issuer,sub) + group sync
  │                                                  │ 3 mint session (30 d) + access JWT (15 min)
  │◀─ access_token + wfp_srt_… refresh ───────────────┤ 4 store refresh hash + family id
  │ cache in ~/.weftplane/ (OS keychain where avail) │
```

Console (Authorization Code + PKCE) converges at step 1. Refresh (§7.1) rotates the token; presenting an already-used refresh token revokes the entire `token_family_id` (theft signal). Dex endpoints are IdP-side; Core is a pure relying party. Group-derived access is evaluated at session creation only: IdP-group removal takes effect at next login, not mid-session (documented in the CLI as well).

### 6.2 F2 — RBAC evaluation algorithm

Inputs: principal (user | service_account | bootstrap), its OIDC groups, action (`resource.verb`), target resource (kind + workspace/project/ns/name, resolved via project→namespace map). Steps:

1. Collect `iam.role_bindings` where `subject_id` ∈ {principal.id} ∪ {principal's groups} (SA: only its own id).
2. Filter to bindings whose scope *contains* the target: `platform` ⊃ any; `workspace` w = target's workspace; `project` p ⊂ w; `resource` r (exact kind/ns/name) ⊂ project. Platform-scope resources (workspaces, users, clusters) match only `platform` bindings.
3. Expand each binding to rules: built-in role → fixed allow set (§5.4); custom role → explicit allow/deny rules at the binding's pinned version.
4. Decision, in order: **any explicit deny → deny**; **any allow → allow**; **default → deny**. Specificity does not create override semantics (no implicit inheritance): broader scopes simply contribute bindings to the union. This is predictable and matches the AWS-IAM-shaped mental model enterprises know.

Example: workspace `acme` viewer + project `web` deployer ⇒ `release.write` allowed only for releases in `web`'s namespace; everything else denied. A custom-role `deny` wins over an `admin` allow (break-glass freeze by platform admin).

Authorization snapshot cache: bindings for a principal cached 20 s per replica; every binding/role write invalidates affected entries via an in-process version stamp (`iam` schema `schema_version` bump checked per request — one cheap indexed read, still O(1)).

**Identity mapping.** OIDC claims map to platform principals at session creation: `iss`+`sub` → `iam.users` (JIT row), `groups` claim → `iam.groups`/`group_members` (synced, audited). The platform-RBAC ↔ K8s-RBAC bridge is deny-by-default: Gate admission resolves `userInfo` through a **Core-owned mapping resource** — `(cluster, k8s principal) → platform principal or deny` (`iam.k8s_identity_mappings`); designated GitOps sync identities get explicit mapping rows, and everything else **denies**. Standalone platform installs pre-provision a default mapping row for their local principal. There is no bypass path: CRs created by *any* identity still pass Gate's admission webhook, and platform roles never grant Kubernetes RBAC nor vice versa. Mapping changes are audited.

### 6.3 F3 — Publish orchestration

```
Publisher/CI         Core                               Registry                Gate
  │ POST /publishes    │                                   │                    │
  ├───────────────────▶│ 1 authn+authz (P), audit WA       │                    │
  │ (client pushes     │ 2 ── resolve session (stagingRef)▶│ read-only lookup   │
  │  bundle to OCI via │      or local validate (inline)   │                    │
  │  Registry-staged   │ 3 ── policy pre-check ──────────────────────────────▶ │
  │  creds)            │◀─ allow / unavailable(decision_id) ─────────────────┤
  │                    │ 4 ── stage (inline only) ────────▶│ validates, no commit
  │                    │ 5 ── commit ─────────────────────▶│ immutable version  │
  │◀─ 201 digest sha256:… + policyState ──────────────────┤                    │
  │                    │ 6 audit outcome + event io.weftplane.artifact.published
```

Numbered: 1) RBAC `artifact.publish` in the workspace; audit row committed first (write-ahead). 2) `stagingRef` resolves/validates the Registry session read-only; inline artifacts validate request fields and `expectedVersion` locally. 3) Gate publish-policy pre-check runs before anything is staged; local mismatch (`409 conflict`) or Gate deny returns without staging or committing. 4) Inline only: Registry `publish/stage` preserves descriptor bytes verbatim and the staged version is verified. 5) Registry commit (immutability applies from here) — **if the pre-check was unavailable, `policyPending` is forwarded to the commit** (see below). 6) Outcome recorded on the audit row; event emitted. **Gate deny at 3 → `422 policy-denied` problem with `ruleIds`, audit `outcome=failure`, no stage or commit.**

**Pre-check status.** The Gate API pre-check is **advisory**, but its unavailability is not silent. A commit performed while `precheck=unavailable` marks the artifact **`policy-pending`**: readable and pullable, but **blocked from deploy and from curation promotion** until a Gate publish decision exists (cleared by retrospective pre-check or the next successful publish-policy evaluation) — publish-only rules (license checks and the like) are never re-evaluated by deploy admission, so the pending marker is what closes the fail-open window. Workspaces may set **`publish.fail-closed=true`** (workspace settings, §4.1) to reject publishes with a retryable `503` problem (`policy-precheck-unavailable`) while Gate is unreachable. An explicit pre-check deny still makes Core *skip* the commit and return `422` as fast-feedback UX — an application-level choice, never an authoritative policy decision.

**Registry→Gate layering:** the platform diagram routes `Registry → Gate` for publish-policy eval. The hub-and-spoke rule (§1) forbids Registry→Gate calls, and Core is the orchestration sequencer; therefore the arrow is `Core → Gate` (pre-check) with Registry→Gate removed in the Core-orchestrated path.

**Inline artifacts and two-phase sessions.** In addition to `stagingRef`, `POST /v1/workspaces/{workspace}/publishes` accepts an inline `artifact` (`name`, `version`, raw JSON-object `descriptor`, up to 8 `layers` with non-empty `mediaType`/`contentBase64`, optional `labels`/`channels`/`expectedVersion`). Core validates request-local fields and `expectedVersion` first, then runs the Gate publish-policy pre-check with the artifact identity (`kind=Artifact`, name, descriptor digest as both `digest`/`specDigest`, object type/name/version/descriptorDigest/labels/channels) **before** calling Registry: a deny returns `422 policy-denied` and a local version mismatch returns `409 conflict` without staging any Registry session. Only an allowed or unavailable (non-fail-closed) pre-check builds the Registry stage request, preserving the caller's descriptor bytes verbatim (so Registry's `specDigest` matches), calls Registry `POST /v1/workspaces/{ws}/publish/stage` with the resolved workspace UUID as path and forwarded context, verifies the staged version, and commits. A `stagingRef` publish resolves the session via Registry, derives the Gate identity from the session (`Artifact`, artifact key/name, `specDigest` falling back to manifest digest, `digest` falling back to spec/manifest digest, object with `artifactKey`/`sessionId`/`descriptorDigest`/`manifestDigest`/`stagingRef`), runs the same pre-check, and commits without re-uploading. The Gate artifact name is derived from the part of `artifactKey` after the first `/` (falling back to the session id). The response carries `digest`/`releaseDigest`, `policyState`, and `policyPending`; an unavailable pre-check propagates `policyPending=true` to the Registry commit, response, audit detail, and `io.weftplane.artifact.published` event. Audit records the descriptor, spec, manifest, and release digests (never raw descriptor/layer bytes), and the release digest is retained on the published event. Console/CLI two-phase pushes use the Core-proxied Registry session routes (`POST .../publish/sessions`, `GET/DELETE /v1/publish/sessions/{id}`, `PUT .../manifest`): request bodies (including descriptor whitespace) are forwarded byte-for-byte via the raw spoke path, `Idempotency-Key` is forwarded when present (never on GET), and Registry status/headers/bodies pass through unchanged; Registry applies replay only to inline stage and commit, not session create, manifest reconciliation, or cancel, and Core adds no replay layer on these proxy routes (create included) while Core's `/publishes` orchestration route itself is idempotency-wrapped. Labels ride the Gate object/audit context and descriptor; they are not a top-level Registry stage field.

**Studio publish handoff (OQ-studio-03 disposition):** Studio's draft-revision publish (design-studio §3.4) is served by **this** flow — Studio is a C1 client like `wftctl`/CI, calling `POST /v1/workspaces/{workspace}/publishes` under its `author`-bound service principal. No Studio-specific publish proxy exists or is needed; adding one would duplicate the orchestration Core already owns.

### 6.4 F4 — Deploy orchestration (Gate's two roles: pre-check and admission)

```
wftctl            Core                    Gate                 apiserver(+webhook)   Operator
  │ POST /releases   │                       │                     │
  ├─────────────────▶│ 1 authn+authz (D), audit WA (decision recorded BEFORE action)
  │                  │ 2 Gate PRE-CHECK ────▶│ evaluate (fast feedback)
  │                  │◀─ deny: 422 + ruleIds │ (no CR write, audit outcome=failure)
  │                  │◀─ allow + decision_id │                     │
  │                  │ 3 CREATE AgentRelease CR ───────────────────▶ │
  │                  │                       │ validating webhook = AUTHORITATIVE enforcement
  │                  │                       │◀─ allowed ──────────┤ (denies even GitOps writers)
  │◀─ 201 release ───┤ 4 audit outcome=success; event io.weftplane.release.created
  │                  │ 5 Operator reconciles → kagent → workloads; conditions flow back
```

Rollback = `POST /releases` referencing the previous release's digest — a new revision, never in-place mutation. Scale = PATCH replicas. Core never interprets policy: it relays decisions and records them.

**Pre-check vs enforcement.** The step-2 Gate API pre-check is **advisory**: it exists for fast feedback and to avoid doomed writes. If Gate's API is unavailable, Core proceeds to the CR write — with the artifact's `policy-pending` state per §6.3 unchanged by deploy; Gate's validating webhook — `failurePolicy: Fail` — is the sole authoritative enforcement and will deny with the unevaluated rule names. A pre-check deny causes Core to skip the write and return `422 policy-denied` + `ruleIds` (recorded as `precheck=deny` in audit); if the policy set changed between pre-check and write, admission — not the pre-check — decides. No text in this document may be read as making the pre-check authoritative. Additionally, deploys of a `policy-pending` artifact are refused at this step with `422 policy-pending` until its publish decision exists: deploy admission never evaluates publish-only rules, so the pending state is the only guard.

**GitOps pre-flight layering.** In GitOps mode the Fleet pre-flight is **Core-orchestrated**; Fleet never calls Gate directly — §1's "spokes never call each other or Core" holds. Gate admission resolves `userInfo` through Core's mapping resource (§6.2).

### 6.5 F5 — Logs streaming

```
wftctl               Core                              Weft Agent (T2) / apiserver (T1)
  │ GET …/logs        │                                     │
  │  (Accept: SSE/HTTP2)                                    │
  ├──────────────────▶│ 1 authz release→logs.read; route LogSource:
  │                   │    T1 direct mode: informer→pod → apiserver log stream
  │                   │    T2 proxy mode:   ring-owner replica → control stream
  │                   │                                     │ 2 agent tails pod logs (kubelet API)
  │◀◀═ SSE chunks ═══╪◀════════════════════════════════════┤
  │ Last-Event-ID on reconnect → replay from 256 KiB buffer (§5.7)
```

1) Authz per §6.2 (`logs.read`). 2) T1: Core reads pod logs directly on the management cluster (sole K8s touchpoint); T2: the request is routed to the shard-ring owner for the target cluster, which issues a log-request on the agent's control stream. 3) Chunks are framed, offset-stamped, and streamed back; status events carry agent connection state. Console uses the same path over WebSocket with a ticket (§5.7).

### 6.6 F6 — Cluster registration + hub dispatch/fan-in

```
Platform eng.        Core                     Weft Agent (workload cluster)
  │ POST /v1/clusters  │                         │
  ├───────────────────▶│ register + one-time bootstrap token (hashed)
  │◀─ token (once) ────┤                         │
  │  (install agent w/ token)                    │
  │                    │◀─ connect: bootstrap token (TLS) ─┤
  │                    │ 3 validate+burn token → issue short-lived client cert
  │                    │ 4 connection registry + ring membership; clusters.status=connected
  │ … CR write (Fleet/CLI/GitOps) → CR informer event ─▶ writer replica appends agent_desired_state
  │                    │ 5 ring owner pushes unacked revisions (at-least-once)
  │                    │◀─ ack(revision) + status/conditions ─────┤
  │                    │ 6 fan-in: Core writes CR .status (sole writer via stream); events emitted
```

Protocol message schemas, cert details, and ack semantics are [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md)'s; Core defines the endpoint, credential store, ring, and fan-in behavior. Reconnect/replay semantics per §3.3.

**Per-cluster authorization:** an agent authenticated as cluster X may receive desired state addressed only to X and publish status only for X; any other request is denied and audited (enforced at the hub regardless of what the protocol tolerates). Desired-state messages carry the monotonically increasing per-cluster revision from §3.3; the agent rejects revisions ≤ last applied.

**Revocation:** cluster DELETE/retire sets `iam.clusters.revoked_at` and marks all its bootstrap tokens + cert revoked atomically; a revocation entry is pushed to connected agents (GOAWAY) and the revocation list is checked at connect **and** per message on the control stream. Token rotation is replacement of the one-time bootstrap token via `:rotate-token` (§7.1) — the 30-day renewal cadence is the client cert's, renewed over the control stream. Revocation is audited; the control-stream envelope carries `io.weftplane.cluster.revoked`.

### 6.7 F7 — Webhook delivery worker

```
event row committed (tx) ─▶ LISTEN/NOTIFY wakes any replica's worker pool
  1 match subscriptions (types/prefix + workspace + schemaVersions; active — handshake-completed — only, §5.6)
  2 insert webhook_deliveries (pending) — one per (subscription, event)
  3 claim next delivery per subscription (ORDER BY event time, FOR UPDATE SKIP LOCKED) → serial per sub
  4 POST endpoint (15 s timeout, pinned validated IP, redirects disabled), body = CloudEvent JSON, headers:
      X-Weft-Signature: t=<unix>, v1=hex(hmac_sha256(key, "<t>.<body>"))
      X-Weft-Delivery: <delivery id> · X-Weft-Event-Id: <event id>
  5 2xx → delivered. 429 → honor Retry-After (cap 5 min). 410 → auto_paused.
    else → attempt_count++, next_attempt_at = now + min(1s·2.5^n · jitter(20%), 5 min)
  6 attempts exhausted (24 h) → status=dead + audit event + subscription-level failure metric
```

Key rotation: `:rotate` mints a new primary; the old key becomes secondary and is accepted as an additional `v1` signature for 24 h (`secondaryExpiresAt`), then expired secondary material is purged by the worker. Sign timestamp enables 5-minute replay rejection server-side. The worker starts in `StartBackground` and polls every 2 s (`CORE_WEBHOOK_POLL_INTERVAL`): it purges expired secrets/tickets, dead-letters deliveries older than 24 h, processes up to 20 pending-handshake subscriptions in a bounded parallel pool (concurrency 5, 15 s per attempt, so one stalled endpoint cannot head-of-line block the queue; POST signed challenge `{type:"io.weftplane.webhook.handshake",...}`, verify HMAC response, then conditionally activate with durable proof), claims and delivers due deliveries through a bounded worker pool (concurrency 5, up to 25 deliveries per sweep, 15 s per attempt, each worker claiming atomically via `ClaimDueDelivery`) so one slow endpoint cannot block others or claims, remains serialized per subscription (no later pending row for the same subscription may have an earlier event), and updates `core_webhook_delivery_backlog`. `ClaimDueDelivery` leases by bumping `next_attempt_at` 30 s; `429` honors `Retry-After` capped at 5 min; `410` marks the subscription `auto_paused`; resuming a paused/auto_paused subscription or legacy active row without proof re-enters `pending_handshake` and requires a fresh handshake; non-2xx retries use exponential backoff with jitter capped at 5 min. Endpoints are `https`-only, validated at create/update and pinned per delivery connection; private/loopback/link-local/metadata/IPv6-transition IPs are always refused, with an optional egress proxy and destination allowlist (§9); invalid proxy config fails closed.

### 6.8 F8 — Audit write-ahead path

1. Every unsafe Core request: within the mutation transaction, insert the audit row (decision payload, `outcome='pending'`) — for Postgres-native mutations this *is* the write-ahead record (atomic commit of decision + action). Authz-**denied** mutations are also audited — sampled and rate-limited — so probe attempts leave a trace in the chain.
2. For actions with external side effects (CR write, Registry/Gate calls, webhook sends): commit the audit row **first**, then perform the action; a single guarded `UPDATE … SET outcome, completed_at WHERE outcome IS NULL` records completion (columns excluded from the chain hash, §4.2). The audit DB role holds UPDATE **only on the columns `(outcome, completed_at, outcome_detail)`** — never full-row UPDATE or DELETE; INSERT/SELECT-only semantics otherwise hold.
3. Crash between commit and action ⇒ an audit row with `outcome='pending'` past its deadline is surfaced by the verifier job as an *interrupted action* — provable intent.
4. Chain: each row's `entry_hash` = SHA-256(`prev_hash` ‖ canonical decision payload). Inserts serialize on the chain-head row (`SELECT … FOR UPDATE`) — audit volume is per-mutation (low), correctness absolute.
5. Verifier job: `StartBackground` launches an hourly tail check (last 10 k rows, verifies predecessor linkage) and a weekly full scan that writes an `events.audit_anchors` row and system audit record; the **weekly head hash is also appended as one NDJSON line to an operator-configured append-only sink** (`{anchoredAt,headId,headHash,verifiedRows,component:"weftplane-core"}`, optional Bearer token). Pending audit rows older than 15 minutes are marked `outcome=interrupted` by the verifier. Results are persisted in `events.audit_verifications`; `GET /v1/audit/verify` returns the latest persisted verification (or a live full scan if none) with `valid/headId/headHash/verifiedRows/lastAnchoredAt/mode/brokenAt/error/interruptedPending/anchored/startedAt/finishedAt`. Failure writes a system audit `audit.verification_failed`, emits `io.weftplane.audit.verification_failed`, and marks the verification failed; anchor-sink failure is surfaced with `reason=anchor_sink_failed`. The verifier intervals are configurable (`CORE_AUDIT_VERIFY_TAIL_INTERVAL`, `CORE_AUDIT_VERIFY_FULL_INTERVAL`).

## 7. Security considerations

Least-privilege defaults are baked in throughout (§5.4, §7.4, §7.5).

### 7.1 Token lifetimes, refresh, revocation

| Token | Issuer | Lifetime | Notes |
|---|---|---|---|
| OIDC ID token | IdP (Dex/BYO) | IdP-defined | Accepted **only** at session creation (§6.1) |
| Core access JWT | Core (ES256) | 15 min | `aud=weftplane-core`, claims: sub, typ, sid, iat/exp; no authz claims baked in (bindings resolve server-side — deny-by-default cannot be bypassed by stale tokens) |
| Refresh token (`wfp_srt_`) | Core | 30 d sliding | Rotating on every refresh; **reuse detection** kills the token family; stored SHA-256 |
| Api token (`wfp_`) | Core | optional expiry | SA-bound; SHA-256 at rest; prefix-only display/logging |
| Bootstrap token (admin) | Core | 24 h, single-use | §7.5 |
| Agent bootstrap token | Core | one-time, ≤ 30 d validity | `:rotate-token` issues a replacement one-time token (invalidating the previous) — for initial and emergency re-bootstrap only; the 30-day renewal cadence is the client cert's, renewed over the control stream |

Session revocation: `DELETE /v1/auth/sessions/{id}` (or user disable) sets `revoked_at`; access-JWT rejection uses a sid-denylist cache (10 s staleness bound) checked at authn; refresh is always DB-checked.

Idempotent replay bodies (§5.1, 24 h) are persisted with `accessToken`, `refreshToken`, `bootstrapToken`, and `token` blanked: plaintext credentials are SHA-256 at rest and never sit in `iam.idempotency_keys`.

Concurrent refreshes on one family must not present as theft: a **one-time reuse-grace window of ≤ 30 s per family** (plus per-family refresh serialization) applies before the family-kill fires, so the loser of two racing refreshes (CLI retry, shared device) is not treated as reuse.

### 7.2 JWKS and signing keys

- Two key sets: (a) IdP JWKS for verifying ID tokens at session creation — cached with `Cache-Control`-aware TTL plus refresh-on-unknown-`kid`; (b) Core's own ES256 keypair (access-token signing) — dual-key overlap: new key becomes primary 24 h before old key retires; JWKS serves both during overlap; rotation every 90 days; keys in a K8s Secret (documented as externalizable to Vault/KMS via ESO).
- **IdP JWKS refresh gating:** the JWKS cache runs at most **one refresh cycle per TTL (5 min)** — an unknown `kid` or a past-TTL cache triggers the next cycle, and everything inside a fresh cycle is served from the cache alone. A garbage-`kid` spray therefore buys no Core→IdP egress and **cannot delay a rotation past the next TTL boundary** (the previous design, an attempt timestamp that any request could advance, was attacker-pinnable and was replaced). A failed refresh consumes the cycle too: stale keys keep verifying ("degraded-fresh"), so a failing IdP cannot be probed at line rate either. In addition, `OIDCVerifier.StartBackground` runs a ticker at the TTL cadence so key rotation is picked up even without session traffic; the cycle skips while the cache is fresh and consumes the boundary on error. **Rotation runbook consequence:** a key published mid-cycle is picked up at the next boundary — at most one TTL (5 min) of added rotation latency, with the old key remaining valid verification material until then; a restart forces an immediate cycle if a rotation must land now.

### 7.3 Transport and headers

- Public REST: TLS terminated at ingress; HSTS set there; Core adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'`, `Cache-Control: no-store` on `/v1/auth/*`, `/v1/audit*`, `/v1/whoami`.
- Internal transport: all internal calls (Core↔Registry/Gate/Lens ConnectRPC, Core hub) use **mutual TLS with per-component SPIFFE-style identities** (e.g., `spiffe://weftplane/ns/weftplane/sa/core`) issued by the platform CA — cert-manager is the issuance mechanism; no service mesh required in v0.x. Identity classes: `sa/core`, `sa/registry`, `sa/gate`, `sa/fleet`, `sa/gateway`, `sa/lens` (full internal API), `sa/operator` *(operator → Gateway lease refresh; allowlisted by [design-gateway.md §5.8](https://github.com/weftplane/weftplane-gateway/blob/main/docs/design-gateway.md) lease.v1)*, `sa/studio` *(studio spoke → Core C1 REST for sandbox provisioning per D-13 — an `iam.service_accounts` principal with a `wfp_` API token, bound `author`; allowlisted by the Studio design record, §2.3)*, and `agent/{cluster-id}` (hub methods only). **NetworkPolicy in `weftplane-system` is default-deny** with explicit per-service allowlists (Core may egress to Registry/Gate/Lens on 9443; nothing may dial Core's 9443 except in-namespace services and agent ingress). Database layer: each component uses a distinct least-privilege DB role; **Core's role writes only the `iam` and `events` schemas** and no other component's credentials can write them (§3.2). **Resolved principal context forwarding:** end-user authorization is resolved by Core server-side — on every internal call to a spoke (Registry/Gate/Fleet/Lens), Core forwards the resolved context (`actor_type`, `actor_id`, `workspace_id`, the caller's resolved role for the target scope, `request_id`) as explicit request metadata (wire format: HTTP headers `X-Weftplane-Actor-Type`, `X-Weftplane-Actor-Id`, `X-Weftplane-Workspace-Id`, `X-Weftplane-Role`, `X-Weftplane-Service: core`, plus `X-Request-Id`; ConnectRPC metadata maps 1:1 to HTTP headers). Spokes (including Registry) deny any request lacking this context/service identity and never decode end-user access tokens.
- CORS: explicit allow-list (`CORE_CORS_ALLOW_ORIGINS` / `config.corsAllowOrigins`; Console origin); no credentials mode (Bearer header auth). Preflight returns `204` with `Vary: Origin`, allows `Authorization`, `Content-Type`, `Idempotency-Key`, `Last-Event-ID`, `X-Request-Id`, `traceparent`, and `Sec-WebSocket-Protocol`; an unlisted origin gets `403` on preflight and no CORS headers; non-OPTIONS requests pass through with `Vary: Origin`. Empty list disables CORS headers.
- CA hierarchy: the platform **root is offline** (kept out of the cluster); cert-manager issues all identities from a **platform intermediate**; agent client certs (`agent/{cluster-id}`) are signed by the platform intermediate. Root/intermediate rotation cadence and expiry policy are an open item (§11).

### 7.4 Rate limiting

In-process sliding-window counters, per pod; documented global limits = per-pod limit × expected replicas (conservative defaults). Response headers: `RateLimit-Limit/Remaining/Reset`; `429` problem+json with `Retry-After`.

**Ownership:** Core owns rate limiting for all REST/CLI traffic — per-IP, per-token, and per-workspace quotas enforced at the API edge. Registry publish and Gateway/Lens data-path limits are owned by those components in their own docs; Core does not absorb them. When Core proxies to a spoke that returns RFC 9457 `429`, the problem is passed through with Core's `X-Request-Id` attached.

| Class | Scope | Default |
|---|---|---|
| auth | `/v1/auth/*`, `/v1/whoami` unauth attempts | 10/min per **(IP, issuer)** bucket (burst 20) — never per bare IP, so offices behind shared NAT are not locked out; authenticated session creation carries a higher per-token allowance |
| default | any authenticated API | 600/min per token (burst 1200) |
| streams | concurrent log/event streams | 10 per token; 2 per IP unauth |
| webhooks | `:test` deliveries | 5/min per subscription |
| workspace writes | POST/PATCH/DELETE per workspace | 120/min per token (abuse cap) |

Durable enforcement (beyond per-pod counters) is quota- and revocation-based (§5.5, §7.1) — no shared limiter store in v0.x; documented scaling caveat in §9.

### 7.5 First-run bootstrap admin

1. On startup with empty `iam.users` and no active bootstrap token: Core generates a 256-bit token, stores its hash in `iam.bootstrap_tokens` (24 h expiry), and writes the plaintext **only** to a K8s Secret `weftplane-core-bootstrap` — never to logs or events.
2. Platform engineer retrieves it (`kubectl get secret … -o jsonpath=…`) and runs `wftctl login --bootstrap-token …` (or `POST /v1/auth/bootstrap/session`).
3. The resulting session holds a **platform-admin binding**. By default (`provision: true`, the default on `POST /v1/auth/bootstrap/session`) the same transaction that burns the token also upserts the bootstrap admin, creates-or-adopts workspace `default` and project `default` (reviving a soft-deleted or suspended `default` to active), and grants the bootstrap user workspace-scope `admin` on `default` — the install is usable immediately without a second manual bootstrap. Each created resource gets a write-ahead audit row (`workspace.create`, `project.create`, `binding.create`), including the platform-admin grant. `provision: false` keeps the minimal path (platform-admin binding only). The bootstrap token burns on first session creation; any provisioning failure — including a disabled bootstrap account — rolls the burn back, so the token remains usable.
4. Alternative for GitOps-style installs: `WEFT_BOOTSTRAP_TOKEN` env, chart-managed **as a Secret reference** (`secretKeyRef`) — never a plaintext value in values.yaml or a plain env entry; same single-use burn semantics.
5. Least-privilege defaults thereafter: new users get **no** bindings until an admin binds them; SAs get none; workspace creation is platform-admin-only.

### 7.6 Secrets, PII, and logs

- Log deny-list: `Authorization`, `Cookie`, `X-Weft-Signature` headers; request bodies not logged by default (config opt-in for debugging with automatic secret-field scrubbing via CEL-shaped secret detection).
- Api/refresh/bootstrap tokens never logged — token *prefix* only. Audit `payload` may contain actor email (access-controlled audit table); application logs never contain PII — user display names/emails redacted from debug logs.
- No secrets in any Core-managed payload: `DeployRequest.values` rejects secret-shaped fields (CEL validation), requiring `secretKeyRef`.
- Webhook payloads: events contain resource references, never secret values; redaction rules per event type documented in the event schema set.
- Error/problem payloads relayed to browser surfaces (Console BFF, design-console §4.1) are passed through the shared redaction ruleset (design-lens §7.2) before relay — `detail` and extension members carry markers only.

### 7.7 Threat model pointers (STRIDE)

| Threat | Vector | Mitigation |
|---|---|---|
| Spoofing | Stolen CLI refresh token | Rotation + family kill (§7.1); device-bound session metadata |
| Spoofing | Rogue workload-cluster agent | One-time hashed bootstrap token → cert; `OU=agent` may call hub methods only (§7.3) |
| Tampering | Audit log rewrite | Hash chain + verifier + anchors (§6.8); chain-head serialization |
| Tampering | CR mutated out-of-band | Gate webhook is authoritative at apiserver; Core pre-check is advisory |
| Tampering / DoS | Gate webhook silently absent (partial upgrade, misconfig) | §7.9 enforcement-presence self-check: `PolicyEnforced` condition + metric, new AgentRelease writes 503 unless explicitly opted out |
| Repudiation | "I never deployed that" | Write-ahead audit w/ actor, decision_id, request_id (§6.8) |
| Info disclosure | Logs leak tokens | §7.6 deny-lists; no bodies by default |
| Info disclosure | Webhook eavesdropping | HTTPS-only endpoints enforced; HMAC covers body + timestamp |
| DoS | API flood | §7.4 classes; per-workspace write caps; quotas |
| DoS / exfil | Webhook SSRF to internal network | §5.6 controls: scheme+IP validation, re-resolution pinning, optional allowlist proxy |
| Elevation | SA escalates via IAM API | SAs excluded from group-subject matching (§6.2); IAM management requires explicit `admin` binding; bootstrap token burns on use |
| Elevation | Console/CLI with kubeconfig | Prohibited: kubeconfigs never leave the operator's control; Core's SA is the only workload identity touching K8s |

Policy-specific threats (rule bypass, CEL injection) are Gate's threat model ([design-gate.md](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md)); supply-chain is Registry's and Gate's.

### 7.8 Deny-by-default trust model

Explicit statement of who can call what, and what happens when no rule matches. Authorization is deny-by-default at **every** Core enforcement point; an action with no matching allow rule is denied (`403` problem+json on REST, connection refused on mTLS, `denied+audited` on the hub).

| Caller | Can call | No matching rule → |
|---|---|---|
| Principal with valid access JWT / api token on public REST | Only actions covered by an explicit allow from a RoleBinding whose scope contains the target (§6.2) | `403` deny-by-default |
| Unauthenticated REST client | `/.well-known/jwks.json`, `/healthz`, `/readyz`; token-minting endpoints (rate-limited, §7.4) | `401` |
| Spoke service (`sa/registry`, `sa/gate`, …) on 9443 | The full internal ConnectRPC API | Refused (cert identity not in allowlist) |
| Weft Agent (`agent/{cluster-id}`) on 9443 | Hub methods for its cluster only: desired state addressed to X, status for X | Refused + audited |
| Kubernetes-authenticated principal writing CRs | Whatever Kubernetes RBAC allows; Gate admission still applies, mapping unmapped identities to platform principals or denying | Denied at admission |
| Deleted/retired cluster's agent | Nothing — revocation list checked at connect and per message | Disconnected/audited |

No implicit trust from adjacency: being inside `weftplane-system` (NetworkPolicy) grants network reachability only, never authorization.

### 7.9 Enforcement-presence self-check

The enforcement argument for deploys rests on Gate's `failurePolicy: Fail` validating webhook being installed; a partial upgrade, misconfiguration, or standalone-style install could silently remove it. Core therefore verifies **at startup and every 5 minutes** that a `ValidatingWebhookConfiguration` for `agents.weftplane.io` with `failurePolicy: Fail` is registered **and** that Gate's endpoint answers. Results surface as a `PolicyEnforced` condition and the `core_policy_admission_present` metric. While enforcement is absent, Core **refuses new AgentRelease writes** with `503 policy-enforcement-absent` unless the operator sets `policy.enforced=false` explicitly (the standalone-mode escape hatch).

**Webhook identity:** the probe identifies Gate's webhook **specifically** — it requires both the exact name `weftplane-gate-policy.weftplane.io` and the owner annotation `weftplane.io/webhook-owner: gate` (the Operator design §3.4 stamps `weftplane.io/webhook-owner: operator` on its own webhook) — never "any VWC on the group": the Operator's `weftplane-operator-validation.weftplane.io` also matches a group-level predicate and would mask Gate's absence in exactly the partial-upgrade scenario this check exists for.

## 8. Testing strategy

| Layer | Approach |
|---|---|
| Unit | pgx store repos against testcontainers-postgres (real SQL, real constraints); RBAC engine table-driven tests incl. deny/allow/default matrix; pagination/fields/sort helper tests; webhook crypto/SSRF/HMAC/backoff unit tests; shard-ring property tests (membership changes preserve ownership coverage, no dual-owner after lease expiry); chain hash property tests |
| Contract (REST API) | `make test-contract` / CI: schemathesis property tests against `api/openapi.yaml` using `schemathesis.toml` (documented 503 dependency-unavailable and semantic 400/422 rejections expected; server up over a test store), route-table contract golden tests, cross-repo publish/session/fleet/deep-link contract tests, and `openapi-diff` against `main` refusing breaking changes |
| Contract (client side) | Registry and Gate client tests against recorded stubs + a nightly cross-repo contract matrix |
| Hub conformance | Stub Weft Agent generated from the control-stream proto: bootstrap→cert, desired-state replay, ack, status fan-in, disconnect chaos |
| Integration | envtest (controller-runtime) with the 9-CRD fixture set for CR write/read paths incl. Gate webhook wire-up and the SandboxRun drill; kind-based end-to-end scenarios exercising publish → deploy → logs |
| Streams | SSE/WS harness: ticket expiry/single use, Last-Event-ID resume/resync, concurrency caps, mid-stream replica kill → reconnect, strict RFC 6455 frame conformance (mask/fragment/RSV/opcode/length rules, malformed frame close 1002), slow-subscriber resync and hub map cleanup; webhook worker/store retry, dead-letter, rotation, bounded handshake/delivery concurrency, parallel delivery isolation, activation-proof transitions, and per-sub serial tests |
| Load | k6 profiles (`test/k6/` read-heavy 80/20, write bursts, stream soak) asserting SLOs on a T1-sized environment in CI and per release |
| Security | gosec, govulncheck, semgrep in CI; audit tamper test (modified payload must fail verification); SSRF validation suite (CIDR denylist + allowlist); revocation drill (delete cluster mid-stream → agent cut within one heartbeat) |
| Chart/ops | `helm lint chart`, `helm template` assertions via `make test-chart` (ConfigMap keys, HPA/PDB/NetworkPolicy, preStop drain, secret refs, replicas/autoscaling), executed in CI |

## 9. Deployment and operations

- **Packaging:** `weftplane-core` Helm chart (installable standalone; umbrella chart default). Image `ghcr.io/weftplane/weftplane-core`, multi-arch. The chart is also published to `oci://ghcr.io/weftplane`.
- **Runtime:** single Deployment; chart defaults `replicaCount: 2` and HPA 2–5 (CPU + optional hub connection gauge); resources baseline requests 100 m/128 Mi, limits 500 m/256 Mi (`chart/values.yaml`); PDB `minAvailable: 1`; rolling update with preStop exec drain (`/weftplane-core drain` POSTs the shared token to `/internal/drain`; single-flight, delay clamped to 1–30 s), then GOAWAY hub conns and 30 s grace — agents reconnect per §3.3.
- **Ports:** the public listener on `PORT` (default 8081) serves the REST surface together with `/healthz`, `/readyz`, `/metrics`; 9443 is the internal ConnectRPC+hub listener (mTLS, ingress TLS-passthrough for agent client certs).
- **Config:** ConfigMap (spoke URLs, `CORE_FLEET_NAMESPACE` for AgentFleet REST/abort default `weftplane-system`, `CORE_CONSOLE_URL` for optional deep-link URLs, `CORE_LINK_ISSUER` default `https://core.weftplane.internal`, IdP issuer/audience, DB DSN ref, feature-flag overrides, CORS allow-list, rate-limit overrides, LogSource mode, publish/webhook/drain timing bounds, webhook egress-proxy URL + destination allowlist per §5.6, policy override per §7.9, append-only anchor sink URL + verifier intervals per §6.8, workspace finalize interval) + Secrets (signing keys; stable chart-generated webhook secret-encryption key via lookup/randAlphaNum shared by all replicas, with fail-fast unless `webhook.secret.existingSecret` is set or `webhook.secret.generate=true`, and Core itself fails startup when `CORE_WEBHOOK_SECRET_KEY` is empty; likewise stable generated drain token Secret with fail-fast unless `drain.existingSecret` is set or `drain.generate=true` when preStop drain is enabled; anchor sink token; DB credentials via ESO where present; `WEFT_BOOTSTRAP_TOKEN` as Secret-ref only). The chart ships a ConfigMap, HPA (CPU + optional hub connection gauge), PDB (`minAvailable: 1`), and a default-deny NetworkPolicy in `weftplane-system` whose public port allowlist defaults to the Istio ingress namespace (`istio-system`) plus explicit publicCIDRs/overrides, and whose egress is fail-closed: DNS (`kube-system`, port 53) is the only default egress rule, and the TCP port allowlist (443 HTTPS, 6443 Kubernetes API post-DNAT on Calico/Canal, 5432 Postgres, 8080 Registry HTTP, 9443 internal spokes mTLS) renders only for explicit destinations via `networkPolicy.egress.allowedCIDRs`/`allowedPeers` or an explicit `networkPolicy.egress.allowAny: true` opt-in (empty lists / `allowAny: false` render no rule for those ports; CIDRs in `ingress.publicCIDRs`, `ingress.agentCIDRs`, and `egress.allowedCIDRs` are strictly validated as `<ip>/<prefix>` with no whitespace/zone—IPv4 four decimal octets 0–255 with prefix 0–32, IPv6 1–4 hex-digit groups with at most one `::` and prefix 0–128—and catch-all entries (prefix length 0, any `<addr>/0`) are refused unless `egress.allowAny: true` for `allowedCIDRs` and refused outright for ingress CIDRs; networkPolicy booleans must be YAML booleans; `allowedPeers` is a trusted raw `NetworkPolicyPeer` list passed through verbatim and not CIDR-validated). The chart also supports pinning the image by digest (`image.digest: sha256:<64 hex>` → `repository@digest`, overriding `image.tag`; malformed values fail rendering).
- **Postgres:** T0/T1 in-cluster (umbrella chart), T2/T3 managed/HA; T0/T1 storage classes use **encryption at rest**; expand-only migrations (golang-migrate); PITR with RPO 15 min / RTO 1 h.
- **Dex:** bundled in T0/T1 profiles (umbrella chart, enabled by default); disabled by default in T2/T3 — BYO OIDC issuer URL is the only required config there.
- **Metrics/alarms:** RED on all endpoints + `core_hub_connected_agents`, `core_hub_dispatch_lag_seconds`, `core_webhook_delivery_backlog`, `core_audit_chain_head_age`, `core_authz_cache_hit_ratio`, `core_policy_admission_present` (§7.9), plus default Go/process collectors; `GET /metrics` on the public listener. Readiness (`/readyz`) fails while draining or DB ping fails; `POST /internal/drain` (drain-token authenticated, single-flight, bounded concurrency, delay clamped to 1–30 s) flips readiness and blocks for `CORE_DRAIN_DELAY` (default 5 s) so the preStop exec hook drains endpoints before SIGTERM; GET is 405 and missing/invalid token is 401/503. Dashboards + runbooks (hub stuck / delivery backlog / chain verify fail+anchoring / JWKS rotation / policy-enforcement-absent / workspace finalize / log streams / ops endpoints) live in [docs/runbooks.md](runbooks.md).
- **Air-gap:** Core requires zero egress in T0/T1 (Dex in-cluster, Postgres in-cluster, OCI mirror); only LLM providers (via Gateway) egress.
- **Upgrade/downgrade:** Core tolerates operator CRDs n±1 minor; hub agents may lag one Core minor (C7 compatibility matrix published per release).

## 10. Risks

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| RC-1 | Shard-ring bugs cause lost/misrouted desired state | Silent deploy stalls on T2 | Correctness independent of ring (CR resync on connect, §3.3); conformance chaos tests; ring property tests |
| RC-2 | Control-stream protocol churn across Fleet/Core upgrades | Hub rework | Protocol is frozen and Fleet's controllers are live; Core tolerates one-minor agent lag with a published compatibility matrix, hub conformance/contract tests gate changes, and envelope versioning carries additive evolution |
| RC-3 | Core becomes a proxy hotspot (artifact search/logs fan-in) | p99 read SLO breach | Informer/IAM caches; Registry/Lens own their hot paths; proxy endpoints carry explicit budgets (§3.5); revisit peer-calls post-GA (the platform design allows this) |
| RC-4 | Audit chain serialization limits write throughput | Write SLO breach under burst | Chain only on mutations (low volume); measured in load tests; sharded chains post-GA if needed |
| RC-5 | Bundled Dex maintenance burden / enterprise distrust of bundling | Ops drag | Dex is T0/T1-only default; disable-by-values; BYO-OIDC is the T2+ path |
| RC-6 | Per-pod rate limiting under-counts global load | DoS margin thinner than documented | Conservative per-pod defaults; documented ×replicas math; quotas as durable backstop |
| RC-7 | Informer cache memory with many CRs | OOM at fleet scale | Resource-scoped list watches (workspace-namespace selectors), metrics on cache size (§11) |

## 11. Open questions

| Question | Status |
|---|---|
| Informer cache ceiling: at what CR count (per replica) do scoped watches or sharding become necessary? | Open — revisit at fleet-scale review; resource-scoped list/watch selectors and cache-size metrics are in place |
| Multi-issuer OIDC (different IdPs per workspace) | Open — planned post-GA; Core currently trusts one configured issuer |
| Revisit the aggregated-apiserver option: does Core v1 become an aggregation layer for Registry data? | Open — post-GA consideration; current path is the Registry REST proxy |
| Egress-proxy details for enterprise webhooks (proxy auth, per-subscription mTLS client certs) — the destination-allowlist proxy and `CORE_WEBHOOK_EGRESS_PROXY_URL` are implemented (§5.6) | Open — per-subscription client certs remain; proxy URL/basic auth and allowlist are supported |
| Cost/telemetry read proxying: Console→Lens direct vs Core-proxy (the platform routes Console traffic through Core) | Open — post-GA consideration |
| Platform CA rotation cadence and expiry policy — the hierarchy is pinned (§7.3: offline root, cert-manager intermediate signs all identities incl. agent client certs) | Open — cadence remains to be finalized; the JWKS background refresher and rotation-overlap keys are implemented |

## 12. Decision record

Decisions are recorded with their rationale and the alternatives considered.

| Decision | Rationale | Alternatives |
|---|---|---|
| **Bundle Dex by default in T0/T1; BYO-OIDC only for T2+** | Zero-config `wftctl login` for dev/demo/CI drives adoption; enterprises already run an IdP and won't adopt a second one — Dex default-off in T2/T3 removes the attack surface and upgrade burden | BYO-only (hostile first run); Core-local user/password store (rejected: reinvents IdP security) |
| Core issues sessions: OIDC only at session creation; Core access JWT (15 min) + rotating refresh (30 d, reuse detection) | Central revocation (disable user ⇒ CLI dies), device visibility, no dependence on IdP refresh semantics; uniform for CLI+Console | Pure pass-through of IdP tokens (rejected: no revocation, lifetime tied to IdP config) |
| RBAC: deny > allow > default-deny; scope containment matching; a **`platform` scope** on top of workspace/project/resource (something must own workspace creation) | Predictable, testable; workspace creation/bootstrap needs an owning scope — a gap in the platform's base RBAC | Specificity-override model (rejected: surprising interactions between custom deny and broad allow) |
| Webhook payload versioning via CloudEvents extension `wefteventversion` + `dataschema` URI | §5.6 | Version-in-type (breaks subscriptions); headers-only (non-standard) |
| Hub scale-out: consistent-hash ring over cluster ID + Postgres desired-state log; CRs remain truth; no broker | The no-extra-infra constraint; at-least-once + replay; §3.3 | Redis pub/sub, leader-elected hub, LB stickiness |
| Publish orchestration = validate request/session + Gate pre-check → Registry stage (inline only) → Registry commit. Gate deny or local expectedVersion mismatch returns before staging, so no orphan session exists in Registry. Pre-check is **advisory**; a commit under `precheck=unavailable` marks the artifact **`policy-pending`** — propagated to Registry commit, response (`policyState`/`policyPending`), audit detail, and published event — readable/pullable, blocked from deploy and curation promotion until a Gate publish decision exists; workspaces may set `publish.fail-closed=true` (retryable 503 while Gate unreachable). Gate's `failurePolicy: Fail` admission webhook is the sole authoritative enforcement | The hub-and-spoke rule (§1) makes Core the sequencer; pre-check-before-stage prevents orphan Registry sessions on deny; policy-pending closes the publish-only-rule window a bare fail-open would leave — deploy admission never re-evaluates publish-only rules | Gate after stage (orphan sessions on deny); Registry→Gate direct (violates layering); unconditional fail-closed pre-check (would make Core a policy evaluator — per-workspace opt-in instead) |
| Logs: WebSocket (Console, ticket auth) + SSE over HTTP/2 (CLI) | §5.7 | WS for both (proxy-hostile for CLI); SSE for Console (WS already Console-native) |
| Audit: write-ahead with pending→outcome completion; chain hash covers decision payload only; single guarded completion UPDATE | §6.8; chain integrity vs append-only purism | Paired completion rows (query complexity, no added integrity) |
| Hub state folds into `iam` (clusters, agent credentials) + `events` (leases, desired-state log) so Core's DB role writes exactly two schemas | Each component runs a distinct least-privilege DB role; a two-schema Core is the compliant shape | Separate `hub` schema (dropped: would need a third writable schema or violate the least-privilege DB-role rule) |
| Desired-state dispatch is CR-driven (informer → projection); Fleet never calls Core — **scoped to desired-state dispatch**; Fleet's pre-flight requests ride Core's hub path as the documented exception (per the Fleet design) | The CRs-as-truth principle; hub-and-spoke; GitOps parity for free | Fleet→Core push API (violates layering) |
| Api tokens: opaque `wfp_` prefix, SHA-256 at rest, prefix-only display | No JWT for machines ⇒ instant revocation, no key material in the client | JWT service tokens (revocation pain) |
| Rate limiting: per-pod in-process, conservative defaults. **Ownership:** Core owns auth/API limits (per-IP, per-token, per-workspace); Registry/Gateway/Lens own their data-path limits — referenced, not absorbed; auth class buckets per **(IP, issuer)** so shared-NAT offices are not locked out | The no-extra-infra constraint; a global store was rejected; the platform assigns the REST/CLI edge to Core | Postgres-backed counters (hot-path latency), Redis |
| Bootstrap admin via one-time token in a K8s Secret, 24 h, burns on use | No default credentials, no secrets in logs; works with the GitOps env override | Auto-created admin/password (anti-pattern) |
| Audit ownership split: Core owns platform audit (`events.audit_log`); Gate owns policy/approval decision audit (the `gate` schema) | Core cannot route every IAM/orchestration mutation through Gate (the hub-and-spoke direction is Core→Gate for policy only); both chains export as CloudEvents | Single Gate-owned table (forces Core→Gate on every write) |
| Internal mTLS via per-component **SPIFFE-style identities from the platform CA**, cert-manager-issued; identity-class-based API partitioning (service vs agent); **NetworkPolicy default-deny in `weftplane-system`**; a **distinct least-privilege DB role per component** | No mesh dependency in v0.x; agents and services share one port safely; least-privilege compliance | Linkerd/Istio (extra infra); separate ports (more surface) |
| Deny-by-default trust model made explicit per surface (§7.8) | No implicit trust from network adjacency; uniform no-match behavior | Per-component ad-hoc rules (unauditable) |
| Identity mapping: OIDC claims → platform principals at session creation; K8s-authenticated principals resolved at admission via a **Core-owned mapping resource** — `(cluster, k8s principal) → platform principal or deny` — with explicit rows for designated GitOps sync identities and everything else denying; in GitOps mode the Fleet pre-flight is Core-orchestrated (Fleet never calls Gate directly) | A single audited mapping point (Core), no bypass path around Gate | Per-component mappings (drift); trusting K8s identity without mapping (bridge bypass) |
| Webhook SSRF controls: https-only, IPv4/IPv6 special, private, loopback, link-local, metadata, IPv4-mapped, NAT64, 6to4, and Teredo range denial at create + per-delivery re-resolution with IP pinning, Host preserved, redirects disabled, TLS SNI pinned, optional allowlist egress proxy (invalid proxy URL fails closed), payload caps; subscriptions **activate only after a signed handshake challenge** (nonce + timestamp, HMAC with the subscription secret) recorded as durable proof (`handshake_completed_at` + `handshake_endpoint_url`), conditional completion only for pending subscriptions at the challenged URL, proof cleared on URL change or pause/auto_pause, legacy active rows re-challenged — no deliveries without a completed handshake | Subscriptions are an exfil vector; validation must survive DNS rebinding; create-time validation alone enables victim-URL amplification; proof stops activation bypass and stale-endpoint approval | Trust-on-create validation only (rebinding bypass, ownership spoof); boolean activated flag without endpoint/freshness binding |
| Core owns agent credential revocation: cluster delete/retire atomically revokes tokens+cert; revocation list enforced at connect and per control-stream message; `:rotate-token` issues a replacement one-time bootstrap token (initial/emergency re-bootstrap only); the 30-day renewal cadence is the client cert's, renewed over the control stream | Core issues the tokens, so Core owns revocation; immediate effect required on cluster offboarding | Expiry-only revocation (up to 30-day exposure) |
| Resolved principal context forwarding: Core resolves end-user authz server-side and forwards the resolved context (`actor_type`, `actor_id`, `workspace_id`, resolved role for the target scope, `request_id`) as explicit request metadata on every internal spoke call; spokes deny context-less requests and never decode end-user tokens | The no-authz-claims JWT design (deny-by-default) requires the resolved context to travel out-of-band; Core stays the single resolution point | Spokes decode user tokens (stale-role bypass); implicit identity via mTLS alone (no tenant scoping at spokes) |

