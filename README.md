# weftplane-core

[![CI](https://github.com/weftplane/weftplane-core/actions/workflows/ci.yml/badge.svg)](https://github.com/weftplane/weftplane-core/actions/workflows/ci.yml)
[![Release](https://github.com/weftplane/weftplane-core/actions/workflows/release.yml/badge.svg)](https://github.com/weftplane/weftplane-core/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)

**Weftplane Core is the central control-plane API server for Weftplane: one
mTLS-backed hub for workspaces, RBAC, publish/deploy orchestration, events,
webhooks, audit, sandbox and fleet routes, and log streaming.**

Core sequences Registry and Gate calls; it never stores artifacts, decides
policy, or executes workloads. Part of the
[Weftplane](https://github.com/weftplane/weftplane) platform.

## Documentation

- [docs/design-core.md](docs/design-core.md) — component design (architecture,
  data model, API inventory, security model, testing, design decisions)
- [docs/runbooks.md](docs/runbooks.md) — operations runbooks (hub stuck, webhook
  backlog, audit verification/anchoring, JWKS rotation, policy enforcement,
  workspace finalize, log streams, drain/metrics)
- [api/openapi.yaml](api/openapi.yaml) — OpenAPI 3.1 REST contract
- [chart/README.md](chart/README.md) — Helm chart values, required secrets,
  operations resources
- [CHANGELOG.md](CHANGELOG.md) — release history

## Quickstart

```sh
go build ./... && go vet ./... && go test ./...
make test-envtest   # real kube-apiserver integration tests (downloads envtest binaries)
make test-chart     # Helm chart render assertions
make test-contract  # OpenAPI contract tests (schemathesis + openapi-diff + route golden tests)
```

The server listens on `PORT` (default `8081`) for the REST surface and ops
endpoints, and on `:9443` (`CORE_INTERNAL_PORT`) for the internal ConnectRPC +
agent-hub listener. Shutdown is graceful on SIGTERM/SIGINT; a `preStop` exec
hook (`/weftplane-core drain`) calls authenticated `POST /internal/drain` to
fail readiness ahead of termination.

Install from the published OCI chart or from a chart checkout — see
[chart/README.md](chart/README.md#install) for the install commands, pinned
release version, and required Secret references (database, signing, TLS,
stable chart-generated webhook-encryption and drain tokens, optional anchor
sink token). Running the binary outside the chart requires a non-empty
`CORE_WEBHOOK_SECRET_KEY`; startup fails closed without it.

## Architecture

```
 Console / wftctl / CI ──REST (Bearer)──▶ weftplane-core :8081  (/v1/*, /healthz, /readyz, /metrics)
                                                 │
                                                 ├── Registry / Gate / Fleet spokes (internal mTLS :9443)
                                                 ├── Kubernetes API (CR gateway + policy watch + pod logs)
                                                 ├── Weft Agents ──control stream (mTLS :9443)
                                                 ├── Events + webhooks (Postgres outbox, HMAC delivery)
                                                 └── Postgres (`iam` + `events` schemas)
```

## What it does

- **Platform REST API** (OpenAPI 3.1, [`api/openapi.yaml`](api/openapi.yaml)):
  workspaces, projects, users and groups, service accounts with API tokens,
  custom roles, role bindings, sessions, and `whoami`. Errors are RFC 9457
  `application/problem+json`. List endpoints use opaque cursor pagination
  (`nextCursor`/`totalEstimate`), numeric-aware `?sort`, and `?fields`
  projection (unknown or empty-map projections return `400`); scans are capped
  at 50k rows/100 pages and return `422 list-too-large` instead of unbounded
  work; artifact read paths relay the Registry response shapes, and Gate
  approval list/decision proxy preserves Gate's offset-pagination contract.
  Core-owned unsafe routes honor `Idempotency-Key` (24 h replay scoped to
  principal, method, path, and query string; replay bodies blank plaintext
  credentials; completion uses a detached context and non-JSON/errors/panics
  release the claim); proxied Registry publish-session create/manifest/cancel
  routes forward the header but do not add a replay layer. Every response
  carries `X-Request-Id` and W3C `traceparent` propagates to spokes (internal
  spoke calls include `X-Weftplane-Service: core`).
- **Deny-by-default RBAC**: scope containment across platform, workspace,
  project, and resource scopes; custom roles with explicit allow/deny rules;
  admin and approver are human-only.
- **Publish orchestration**: `POST /v1/workspaces/{workspace}/publishes`
  accepts either a staged Registry session (`stagingRef`) or an inline
  `artifact` (`name`, `version`, raw `descriptor`, `layers`, optional
  `labels`/`channels`/`expectedVersion`). Core validates request/session
  identity and digests, runs Gate's publish-policy pre-check, then for inline
  artifacts stages to Registry preserving descriptor bytes verbatim, verifies
  the staged version, and commits; `stagingRef` resolves/validates the session
  before Gate pre-check and commit. Deny or `expectedVersion` mismatch returns
  before staging. Responses return `digest`/`releaseDigest`, `policyState`,
  and `policyPending`, forwarded to the Registry commit, audit detail, and
  `io.weftplane.artifact.published`. Core also proxies Registry's two-phase
  publish-session flow for Console/CLI (`POST .../publish/sessions`,
  `GET/DELETE /v1/publish/sessions/{id}`, `PUT .../manifest`). Core wraps
  `/publishes` with `Idempotency-Key` replay; on the proxied session routes
  Core forwards `Idempotency-Key` when present but adds no replay layer, and
  Registry replays only inline stage and commit — not session create, manifest
  reconciliation, or cancel. A Gate deny
  returns `422 policy-denied` with `ruleIds` and performs no stage or commit;
  an unavailable Gate pre-check commits `policyPending` (`policyState:
  pending`) unless the workspace opts into fail-closed (`publish.fail-closed`
  → `503 policy-precheck-unavailable`).
- **Deploy orchestration**: writes `AgentRelease` CRs in the project namespace
  (`wp-*`), plus `AgentDefinition` and `MCPArtifact` CRs, through the
  management cluster's API with optimistic concurrency and an advisory Gate
  pre-check. Core does not create AgentFleets or patch them for
  placement/routing; its only AgentFleet patch is the key-scoped abort
  annotation `agents.weftplane.io/fleet-abort` applied by `POST
  /v1/workspaces/{workspace}/fleets/{name}:abort`, preserving existing
  annotations. A non-empty
  `target.cluster` is rejected with `422 validation-failed` before project
  lookup, authz, audit, Registry/Gate calls, or CR writes (create the AgentFleet
  separately); absent/empty follows the project-namespace release path. New
  AgentRelease writes refuse
  with `503 policy-enforcement-absent` while Gate's validating webhook is
  absent; the probe pins Gate's webhook by name/owner annotation so the
  operator webhook cannot mask it. Deploying a `policy-pending` artifact is
  refused. Artifact references resolve through Registry; re-deploying a moved
  pin replaces the superseding release CR under the same logical name while
  retaining the superseded pin in the Core-owned history annotation. Core
  stamps the authoritative `weftplane.io/workspace=<workspace UUID>` annotation
  on create, upsert, and replace; caller PATCH only writes labels.
- **Events and webhooks**: CloudEvents 1.0 structured events stored in
  `events.events` via a transactional outbox, with workspace/platform feeds
  (`/v1/workspaces/{workspace}/events`, `/v1/events`; filters `type`, literal
  SQL `prefix`, `since`, cursor/limit/fields). Gate approval-event ingest
  (`POST /v1/events`) writes `gate_events` and the mirrored event in one
  transaction, rolling back both on invalid/oversize input. Webhook
  subscriptions (workspace and platform) are created `pending_handshake` and
  activate only after a signed challenge with durable proof bound to the
  challenged URL; PATCH-active is `409`, and URL change/pause/`auto_paused`
  requires a fresh handshake. Deliveries are at-least-once with
  per-subscription serial ordering, HMAC-SHA256 `t=…, v1=…` signatures with
  two-key rotation overlap, exponential backoff/jitter, `410` auto-pause,
  24 h dead-lettering, `:rotate`, and rate-limited `:test`; handshakes and
  deliveries run in bounded parallel pools (concurrency ≤5, 15 s each;
  deliveries up to 25 per sweep claimed atomically) so one slow endpoint does
  not block others. Endpoints must be
  `https`; SSRF controls validate/resolve and pin public IPs, reject
  private/loopback/link-local/metadata as well as IPv4-mapped, NAT64, 6to4,
  and Teredo ranges, disable redirects, pin TLS SNI, and fail closed on invalid
  egress proxy config with optional destination allowlist.
- **Audit**: write-ahead, hash-chained decision log with completion updates,
  workspace/platform audit reads, and `GET /v1/audit/verify` (latest persisted
  hourly-tail/weekly-full verification, or a live full scan; includes
  `lastAnchoredAt` for the latest anchor). The background verifier interrupts
  stale pending rows, writes `events.audit_anchors`, appends the weekly head to
  an optional NDJSON anchor sink, and emits `io.weftplane.audit.verification_failed`
  on failure. Hub audit-forward verification is fail-closed on the Gate decision
  envelope shape (nonempty cluster ID, `sha256:<64 hex>` bundle hash, JSON
  object with no trailing data, nonblank string `decisionId`, `allow`/`deny`);
  signature verification remains an upstream Gate contract item.
- **Logs streaming** (`logs.read`): SSE (`Accept: text/event-stream`) and
  WebSocket with one-time single-use tickets (30 s TTL, hash-only, bound to
  release/session/principal; `?ticket=` or `Sec-WebSocket-Protocol`). Per-release
  256 KiB resume ring with `Last-Event-ID` replay/resync, 15 s write deadlines
  and keepalive, strict RFC 6455 WS framing (masking, fragmented text/binary
  reassembly, interleaved control frames answered immediately, minimal length
  encoding, valid opcodes/RSV, control frames ≤125 bytes, 256 KiB reassembled
  payload cap, 30 s ping, malformed frames closed with `1002`, normal end
  `1000`), slow
  subscribers get a final resync/drop and channel close with hub map/refcount
  cleanup, direct pod-tail or proxy mode (`503 log-proxy-unavailable` when
  proxy has no source), and stream concurrency limits (10/token, 2/IP unauth).
- **Sandbox and fleet routes**: sandbox provisioning/get/teardown (strict
  SandboxRun allowlist — `weftplane.io/sandbox` plus optional
  `weftplane.release.digest` matching `^sha256:[a-f0-9]{64}$` — and lease
  Secret through Core's service account, envtest-covered); workspace Fleet
  REST (`GET .../fleets`, `GET .../fleets/{name}`, `POST
  .../fleets/{name}:abort` stamping `agents.weftplane.io/fleet-abort`
  `<generation>[:rollback]` via a key-scoped JSON merge patch that preserves
  existing annotations, including Fleet's workspace marker and opaque
  `weftplane.io/release-namespace`). AgentReleases live in `wp-*` project
  namespaces while Fleet runs in `weftplane-system`; AgentFleets referencing an
  outside release carry Fleet's opaque `weftplane.io/release-namespace=<project
  namespace>` annotation (absent → AgentFleet namespace; invalid DNS-1123 label
  → Fleet fails closed and removes the marker), and Fleet mirrors
  that marker onto the AgentFleet metadata annotation `weftplane.io/workspace`
  in the AgentFleet/Core fleet namespace. Core
  reads/aborts fleets only in `CORE_FLEET_NAMESPACE`, preserves
  `weftplane.io/release-namespace` opaquely without resolving it, and does not
  create AgentFleets or patch them for placement/routing (only the key-scoped
  abort annotation via `POST .../fleets/{name}:abort` described above,
  preserving existing annotations). Fleet reads/aborts
  are workspace-isolated: foreign or unowned fleets are omitted/`404` before
  body read, mutation, or audit. Ownership is the AgentFleet metadata
  annotation `weftplane.io/workspace=<workspace UUID>`, mirrored by Fleet from
  the Core-stamped AgentRelease marker on each Fleet reconcile (watch/resync);
  only fleets whose annotation equals the path workspace UUID are owned.
  Missing or mismatched markers are unowned/foreign (fail closed) until Fleet's
  next reconcile — Core does not backfill AgentFleet markers — with no
  inference from AgentRelease names, namespaces, `weftplane.io/release-namespace`,
  or `releaseRef`. Also cluster registry CRUD,
  one-time bootstrap token mint/rotate, and per-cluster identity mappings;
  cluster registration is workspace-scoped (`?workspace=<name>` required when
  multiple live workspaces exist; missing `400`, unknown `404`; `wftctl`
  passes it) and quota
  checks cover projects, releases, API tokens, webhook subscriptions, and
  per-workspace clusters (`403 quota-exceeded`). Workspace `quota`/`settings`
  are validated before storage: settings must be a JSON object (explicit null
  rejected), invalid quota shapes return `400`, and `quota: null` clears to
  `{}`.
- **Dashboard deep links**: `POST /v1/workspaces/{workspace}/dashboard/links`
  (`workspace.read`) mints a 5-minute ES256 compact JWS (`kid` from Core's
  active signer) for the five allowlisted Lens views with `iss`
  (`CORE_LINK_ISSUER`), `aud=weftplane-console`, `wfp_ws`, and `wfp_view`.
  Responses are `Cache-Control: no-store`; `url` (`<CORE_CONSOLE_URL>/link?slt=…`)
  is included only when `CORE_CONSOLE_URL` is configured; audit omits the token.
- **Workspace lifecycle**: soft-delete with a 7-day grace followed by an hourly
  finalize job that revokes bindings/service accounts/tokens, removes custom
  roles, soft-deletes projects/webhooks, records reserved namespace cleanup intents
  (`pending` rows only — cleanup is not automated: there is no Core
  consumer, no C7 cleanup command frame, Cluster Agents have no Namespace
  delete path/RBAC, and the Fleet controller has no workload-cluster
  credentials; a hub→agent cleanup frame plus acknowledgement contract
  amendment is required before agents can execute cleanup, so reconcile rows
  externally/manually meanwhile), tombstones
  published artifacts via Registry through a durable retry queue
  (`events.workspace_artifact_tombstones` with pending/done status, attempts,
  and last error; failed tombstones are retried on maintenance passes and
  backfilled from retained artifact events), and emits
  `io.weftplane.workspace.deleted`.
- **Control-stream hub**: mTLS listener (default `:9443`) where Weft Agents
  register with a one-time bootstrap token and receive a client certificate;
  at-least-once desired-state replay from a Postgres-backed log, status fan-in
  relayed to Fleet when configured, and per-cluster log resume buffers. Wire
  protocol in [`proto/weftplane/controlstream/v1`](proto/weftplane/controlstream/v1).
  The same internal listener serves the `weftplane.core.v1` ConnectRPC service
  (Gate identity/quota) and `POST /v1/events` approval-event ingest.
- **Operations**: `GET /healthz`, `GET /readyz` (DB ping, draining state, and
  policy-enforcement readiness checks), `GET /metrics` (RED HTTP metrics,
  hub/webhook/audit/policy/authz gauges, Go/process collectors),
  `POST /internal/drain` (header `X-Weftplane-Drain-Token`; `GET` → `405
  Allow: POST`, unconfigured token → `503`, missing/wrong token → `401`,
  single-flight CAS, delay clamped to 1–30 s, readiness fails while draining),
  `/.well-known/jwks.json` with background refresh pacing, explicit CORS
  allowlist with preflight handling, per-class rate limiting with `RateLimit-*`
  headers, request-id, idempotency, and security-header middleware. The chart
  ships ConfigMap, HPA, PDB, default-deny NetworkPolicy (public port `8081`
  defaults to `istio-system` ingress peers; egress is fail-closed with DNS as
  the only default rule — allowlisted ports render only with explicit
  `allowedCIDRs`/`allowedPeers` or `allowAny: true`; CIDRs are strictly
  validated, catch-all `/0` is refused for ingress CIDRs and refused for
  `allowedCIDRs` unless `allowAny: true`, networkPolicy switches must be YAML
  booleans, and `allowedPeers` is passed through verbatim as a trusted raw
  list without CIDR validation), stable generated
  webhook/drain Secrets with render-time fail-fast guards, optional
  `image.digest` pinning, and `/weftplane-core drain`
  preStop — see [chart/README.md](chart/README.md).

## Install

Container image `ghcr.io/weftplane/weftplane-core` (multi-arch, keyless
cosign-signed with SPDX JSON SBOM and SLSA-lite provenance attestations, verified
in-workflow), pushed on version tags together with the keyless cosign-signed OCI
Helm chart in [`chart/`](chart); each release creates a GitHub release with the
chart package attached via the shared `component-release.yml` workflow, which
requires a successful `ci.yml` push run on `main` for the tagged commit before
publishing. See
[chart/README.md](chart/README.md) for values and required secrets.

## Development

```sh
go build ./... && go vet ./...
go test ./...
make test-envtest   # real kube-apiserver via envtest (downloads binaries into .envtest)
make test-chart     # Helm chart render assertions
make test-contract  # OpenAPI schema/contract checks (schemathesis, openapi-diff, golden routes)
make test-security  # gosec, govulncheck, semgrep (when installed)
```

Integration tests run against a real API server via envtest and a
testcontainers-postgres store (or `WEFTPLANE_TEST_PG_DSN` for an external
Postgres). `make test-envtest` downloads kube-apiserver binaries into
`.envtest`; tests skip with a visible message when `KUBEBUILDER_ASSETS` is
unset. CI also runs schemathesis, openapi-diff, k6 smoke/load profiles,
gosec, govulncheck, semgrep, and chart template tests.

## License

[Apache-2.0](LICENSE).
