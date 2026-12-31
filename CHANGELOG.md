# weftplane-core — Changelog

The Weftplane control plane: C1 REST API, identity and RBAC, deploy
orchestration, and the C7 control-stream hub.

## v1.0.11 (2026-12-31)

Hardening and supply-chain train: chart `image.digest` immutable pin support, fail-closed NetworkPolicy egress (`allowedCIDRs`/`allowedPeers`/`allowAny`, strict CIDR validation, catch-all rejection unless opted in; public ingress requires explicit peers), boolean type-checks on NetworkPolicy flags, and the release workflow converted to a thin caller of the shared `component-release.yml`.

### Added

- Chart `image.digest` (default `""`): optional immutable pin in
  `sha256:<64 lowercase hex>` form. When set, the Deployment renders
  `repository@digest` and ignores `image.tag`; malformed or non-`sha256`
  values fail chart rendering. Without it, the existing
  `repository:tag` behavior (tag defaulting to `v<appVersion>`) is unchanged.

### Changed

- Chart NetworkPolicy is now fail-closed for egress destinations.
  `networkPolicy.egress.allowedPorts` no longer renders an any-destination
  rule by default; it renders only when destinations are configured via the
  new `networkPolicy.egress.allowedCIDRs` (`[]`, CIDR strings) and/or
  `networkPolicy.egress.allowedPeers` (`[]`, `NetworkPolicyPeer` YAML), or
  when the new explicit opt-in `networkPolicy.egress.allowAny` (default
  `false`) is set to `true`. `allowAny: true` takes precedence over explicit
  destinations and renders the unrestricted ports-only rule.
  `allowedCIDRs` is strictly validated as `<ip>/<prefix>` with no whitespace
  or zone (IPv4 four decimal octets 0–255 and prefix 0–32; IPv6 1–4 hex-digit
  groups, at most one `::`—exactly 8 groups without it, fewer than 8 with
  it—and prefix 0–128); malformed entries fail rendering, and any catch-all
  entry (prefix length 0 for either family, any `<addr>/0`, not only
  `0.0.0.0/0`/`::/0`) fails rendering unless `allowAny: true`.
  `allowedPeers` is a trusted raw list passed through verbatim and is not
  CIDR-validated. With `allowedCIDRs` and `allowedPeers` empty and
  `allowAny: false`, no rule is rendered for `allowedPorts` and only DNS
  egress (`kube-system`, port 53, when `networkPolicy.egress.dns: true`)
  remains.
- Chart NetworkPolicy public ingress (port `8081`) renders its rule only when
  at least one peer is configured (`publicAllowFrom`, `publicCIDRs`, or
  `inClusterAllowFrom`). Clearing all three now renders no public ingress
  rule instead of an unrestricted one; empty ingress/egress rule lists render
  as `[]` so manifests stay valid. `ingress.publicCIDRs` and
  `ingress.agentCIDRs` are strictly validated with the same CIDR rules and
  refuse catch-all (prefix length 0) entries outright, with no opt-in.
  Default in-cluster selectors (Istio namespace, Console/Studio pods,
  same-namespace internal port `9443`) are unchanged.
- Chart NetworkPolicy booleans (`networkPolicy.enabled`,
  `networkPolicy.ingress.internalSameNamespace`, `networkPolicy.egress.dns`,
  `networkPolicy.egress.allowAny`) are type-checked and must be YAML
  booleans; strings such as `"true"` fail rendering.
- **Upgrade note:** existing installs that relied on the implicit unrestricted
  egress on `allowedPorts` must set `networkPolicy.egress.allowedCIDRs`
  and/or `allowedPeers` to their cluster pod/Service CIDRs and external
  destinations, or explicitly set `networkPolicy.egress.allowAny: true` to
  preserve the previous behavior.
- **Release workflow:** `.github/workflows/release.yml` is now a thin caller of
  the shared `component-release.yml` reusable workflow in `weftplane/weftplane`
  (pinned to `release-actions-v1`). Each release first waits for a successful
  `ci.yml` push run on `main` for the tagged commit, then guards the tag
  against the chart version, keyless cosign-sign the image with SPDX JSON
  SBOM and SLSA-lite provenance attestations (verified in-workflow), keyless
  cosign-sign the OCI chart, and create a GitHub release with the chart package
  attached. Previously
  published artifacts are not retroactively signed.

## v1.0.10 (2026-12-30)

Gap-closure train: publish orchestration, events/webhooks and log streaming, workspace lifecycle, IAM/audit/fleet hardening, and chart RBAC/network-policy operations.

Gap-closure, cross-repo alignment, and core-review fix pass. Database
migrations 0010 and 0011 are additive (new columns/tables/indexes only), but
several API and deployment behaviors change and require coordination with
Registry, Gate, Fleet, Console, and CLI; see **Changed / compatibility**
below before upgrading from v1.0.9.

### Added

- Publish orchestration `POST /v1/workspaces/{workspace}/publishes`: accepts
  exactly one of `stagingRef` (Registry publish session) or an inline
  `artifact` (`name`, `version`, raw JSON-object `descriptor`, `layers`;
  optional `labels`, `channels`, `expectedVersion`). Inline artifacts are
  bounded to 8 layers with non-empty `mediaType` and `contentBase64`. Inline
  publishes call Registry `publish/stage` with the descriptor bytes preserved
  verbatim, run the Gate publish-policy pre-check, then commit; responses
  include `digest`, `releaseDigest`, `policyState`, and `policyPending`, and
  audit/events record the descriptor, spec, manifest, and release digests.
  Gate deny remains `422 policy-denied`; unavailable Gate commits
  `policyPending` unless workspace `publish.fail-closed` is set.
- Core-proxied Registry publish-session routes for Console/CLI:
  `POST /v1/workspaces/{workspace}/publish/sessions` (raw descriptor bytes
  forwarded, returns `{session, report, pushPlan}`),
  `GET /v1/publish/sessions/{id}` and
  `PUT /v1/publish/sessions/{id}/manifest` (envelope or session-shaped
  passthrough, optional `?workspace=`), and optional `DELETE` cancellation.
  `Idempotency-Key` is forwarded when present (never on GET) and Registry
  responses preserve status/headers. Core adds no replay layer on these proxy
  routes; Registry replays only inline stage and commit, not session create,
  manifest reconciliation, or cancel.
- Eventing and webhooks: CloudEvents 1.0 outbox, workspace/platform event
  feeds, webhook subscription CRUD with signed handshake activation, HMAC-SHA256
  delivery with key rotation overlap, retry/backoff/dead-letter/auto-pause,
  `:rotate`/`:test`, and SSRF-safe https endpoint validation with optional
  egress proxy/allowlist.
- Log streaming SSE/WebSocket routes with 30 s single-use tickets, 256 KiB
  resume ring and `Last-Event-ID` replay/resync, direct pod-tail or proxy
  sources, per-token/per-IP concurrency caps, and 15 s write deadlines.
- Cursor pagination, `?fields` projection, and `?sort` across collection
  routes (workspaces, sessions, roles, groups, service accounts/tokens,
  releases, definitions, events, audit, webhook subscriptions, fleets);
  unknown `?fields` names now return `400 validation-failed` instead of
  silently emitting empty objects.
- Idempotency coverage on all Core-owned unsafe routes (workspace delete,
  session delete, approval decisions, fleet abort, etc.) with 24 h replay, credential
  scrubbing at rest, `Content-Type` preservation on replay, and a 32 MiB body
  cap for inline publishes while other routes retain the 1 MiB cap.
- Workspace-delete finalizer job (7-day grace, IAM/project/webhook cleanup,
  reserved pending namespace-cleanup intent rows, Registry artifact
  tombstoning, `io.weftplane.workspace.deleted`) and background audit verifier with
  hourly-tail/weekly-full runs, stale-row interruption, anchor persistence,
  optional NDJSON anchor sink, and `GET /v1/audit/verify`.
- Workspace quotas for projects, releases, API tokens, webhook subscriptions,
  and clusters (`403 quota-exceeded`).
- Sandbox C9 identity: `SandboxRun` annotation allowlist accepts
  `weftplane.io/sandbox: "true"` plus optional `weftplane.release.digest`
  validated by `^sha256:[a-f0-9]{64}$`; unknown annotations are refused.
- Workspace Fleet REST: `GET /v1/workspaces/{workspace}/fleets`,
  `GET .../fleets/{name}` (`release.read`), and
  `POST .../fleets/{name}:abort` (`release.write`; applies a key-scoped JSON
  merge patch setting `agents.weftplane.io/fleet-abort` to `<generation>` or
  `<generation>:rollback` while preserving existing annotations such as
  Fleet's workspace marker and opaque `weftplane.io/release-namespace`, audits
  `fleet.abort`, 404/409/503 mapping). Core creates AgentReleases in `wp-*`
  project namespaces while Fleet runs in `weftplane-system`; AgentFleets
  referencing an outside release carry `weftplane.io/release-namespace=<project
  namespace>` (absent → AgentFleet namespace; invalid DNS-1123 label → Fleet
  fails closed and removes the marker), and Fleet mirrors that marker onto
  the AgentFleet metadata annotation `weftplane.io/workspace` in the
  AgentFleet/Core fleet namespace. Core
  reads/aborts AgentFleets only in `CORE_FLEET_NAMESPACE`
  (default `weftplane-system`), preserves `weftplane.io/release-namespace`
  opaquely, and does not create AgentFleets or patch them for placement/routing
  (only the key-scoped abort annotation `agents.weftplane.io/fleet-abort` via
  `POST .../fleets/{name}:abort`, preserving existing annotations). Chart
  ClusterRole now grants get/list/watch/patch only on `agentfleets`.
- Console deep-link mint `POST /v1/workspaces/{workspace}/dashboard/links`:
  allowlisted Lens views only (`/lens/traces`, `/lens/usage`, `/lens/cost`,
  `/lens/reconciliation`, `/lens/deploy-events`), ES256 compact JWS with active
  `kid`, `aud=weftplane-console`, issuer `CORE_LINK_ISSUER`
  (default `https://core.weftplane.internal`), 300 s expiry, `wfp_ws`/`wfp_view`,
  `Cache-Control: no-store`, optional `<CORE_CONSOLE_URL>/link?slt=…` URL, and
  audit `dashboard.link` without the token.
- Ops/chart resources: ConfigMap, HPA, PDB, default-deny NetworkPolicy,
  preStop drain, CORS allowlist, expanded metrics, `POST /internal/drain`,
  and `docs/runbooks.md`.
- CI/release hardening: envtest, chart render tests, contract suite
  (schemathesis with `schemathesis.toml`, OpenAPI route conformance,
  `openapi-diff`), k6 smoke/load profiles, gosec/govulncheck/semgrep, and
  cosign image/chart signing plus CycloneDX SBOM attestation.
- Cross-repo contract tests covering inline publish, publish-session proxy
  shapes, Fleet REST/abort, deep-link JWT validation, and large idempotent
  inline publishes.
- Durable webhook endpoint proof (`events.webhook_subscriptions.handshake_completed_at`,
  `handshake_endpoint_url`; migration 0011) with conditional completion bound
  to pending status and the challenged URL. Legacy active rows are backfilled;
  URL changes, pauses, and `auto_paused` clear proof and require a fresh
  handshake. The handshake worker is bounded-parallel (`concurrency=5`, 15 s
  each, 20 s sweep budget) instead of serial.
- Workspace-scoped cluster quota accounting (`iam.clusters.workspace_id`;
  migration 0011) and durable Registry tombstone retry queue
  (`events.workspace_artifact_tombstones`) with maintenance-pass retries,
  backfill from retained artifact events, attempt/error tracking, and
  idempotent completion. Namespace cleanup rows are reserved pending intent
  only — cleanup is not automated: Core has no consumer/routing, C7 has no
  cleanup command frame, Cluster Agents have no Namespace delete path/RBAC,
  and the Fleet controller has no workload-cluster credentials. A hub→agent
  cleanup frame plus acknowledgement contract amendment is required; do not
  claim agents process these rows (reconcile manually/externally meanwhile).
  AgentRelease create/upsert/replace stamps the Core-owned
  `weftplane.io/workspace=<workspace UUID>` annotation; Fleet mirrors that
  marker onto AgentFleet metadata, and Core enforces the AgentFleet
  annotation as the sole Fleet ownership authority.
- Gate event ingest (`gate_events` + mirrored `events`) is transactional:
  oversize/invalid mirrors roll back both rows so retries are safe.
- Audit forwarding verifier (`GateDecisionFrameVerifier`) is wired into the
  hub: fail-closed nonempty `clusterID`, `sha256:<64 hex>` bundle hash, JSON
  object with no trailing data, nonblank string `decisionId`, and
  `allow`/`deny` decision.
- Chart-managed stable webhook/drain Secrets (`<fullname>-webhook`,
  `<fullname>-drain`) using Helm `lookup` + `randAlphaNum 48` +
  `helm.sh/resource-policy: keep`; rendering fails fast when
  `existingSecret` is empty and `generate=false` (and for drain when preStop
  drain is enabled). The Core binary also fails startup when
  `CORE_WEBHOOK_SECRET_KEY` is empty, and webhook create/rotate fail closed
  with `503 webhooks-unavailable` if encryption is unavailable; no lazy
  per-process ephemeral key is generated.
- Webhook delivery sweep claims and delivers up to 25 due deliveries per sweep
  through a bounded worker pool (concurrency 5, 15 s per attempt, atomic
  `ClaimDueDelivery` per worker) while remaining serialized per subscription,
  so one slow endpoint cannot block other deliveries or claims.
- Review regression suites: unit and Postgres integration tests for handshake
  proof/transitions, tombstone retries/backfill, transactional Gate mirror,
  literal prefix filters, publish ordering/identity/policyPending, quota and
  workspace validation/cluster scoping, drain protection/readiness, malformed
  WS frames, idempotency release/scope/detached completion, bounded-parallel
  webhook delivery and concurrent `ClaimDueDelivery` race safety, fail-closed
  webhook creation without a cipher, handler-panic claim release, RFC 6455
  fragmentation/interleaved-control reassembly with non-minimal length
  rejection, and `stagingRef` artifact-name derivation.

### Changed / compatibility

- **Webhook activation:** subscriptions are created `pending_handshake` and
  cannot be forced `active` via PATCH (`409`); activation requires a durable
  proof bound to the challenged endpoint. `auto_paused`, paused, or URL-changed
  subscriptions need a fresh handshake before deliveries resume. Legacy active
  rows are backfilled once by migration 0011. SSRF validation also denies IPv4-
  mapped, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and
  Teredo (`2001::/32`) ranges, disables redirects, preserves Host, pins TLS SNI
  to the validated address, and fails closed on invalid egress proxy URLs.
- **Internal Registry calls** now always send `X-Weftplane-Service: core`
  (alongside resolved actor/workspace/role/request context). Registry must
  accept and validate the service header and accept `policyPending` on commit;
  its responses use `policyState` `pending`/`clear`.
- **`/internal/drain`** is `POST` only with header `X-Weftplane-Drain-Token`
  (`GET` → `405 Allow: POST`; unconfigured token → `503`; missing/wrong token
  → `401`). Calls are single-flight via CAS; delay is normalized to 1–30 s
  (≤0 → 5 s default); readiness returns `503` while draining. The chart
  preStop hook now runs `/weftplane-core drain` instead of an HTTP hook.
- **Chart NetworkPolicy** default `publicAllowFrom` admits only the
  `istio-system` namespaceSelector (not all cluster pods); override for other
  ingress controllers or direct CIDR traffic.
- **Inline publish ordering:** request/session validation and Gate pre-check
  run before Registry stage; Gate deny or `expectedVersion` mismatch returns
  before anything is staged. `policyPending` is propagated to Registry commit,
  response (`policyState`/`policyPending`), audit detail, and
  `artifact.published` event. `stagingRef` derives Gate identity/digests from
  the session manifest/spec (fallback to manifest when spec digest absent).
  Registry replays only inline stage and commit, not session create, manifest
  reconciliation, or cancel; Core forwards `Idempotency-Key` on the proxied
  session routes without adding a replay layer (Core's `/publishes`
  orchestration route itself is idempotency-wrapped). `stagingRef` derives
  artifact name from the part of `artifactKey` after the first `/` (falling
  back to session id).
- **Fleet REST isolation:** ownership is the AgentFleet metadata annotation
  `weftplane.io/workspace=<workspace UUID>`, mirrored by Fleet from the
  Core-stamped AgentRelease marker on each reconcile (watch/resync). Only
  fleets whose annotation equals the path workspace UUID are owned; missing or
  mismatched markers are unowned/foreign (fail closed) — omitted from lists
  and `404` on get/abort before body read, mutation, or audit — until Fleet's
  next reconcile (Core does not backfill AgentFleet markers). Core performs no
  inference from AgentRelease names, namespaces, `weftplane.io/release-namespace`,
  or `releaseRef`. Core reads/aborts fleets only in `CORE_FLEET_NAMESPACE`;
  `weftplane.io/release-namespace` is Fleet's opaque annotation preserved by
  Core (not resolved or validated by Core), and Core does not create AgentFleets
  or patch them for placement/routing (its only AgentFleet patch is the
  key-scoped abort annotation `agents.weftplane.io/fleet-abort` applied by
  `POST /v1/workspaces/{workspace}/fleets/{name}:abort`, preserving existing
  annotations).
- **Workspace quotas and settings:** `quota` and `settings` are validated
  before storage (non-object settings including explicit `null`, invalid
  quota shapes/keys, NUL, unpaired surrogates, non-finite numbers → `400`);
  `quota: null` clears to `{}`. `settings` must be a JSON object. Cluster
  registration is workspace-scoped: with multiple live workspaces the caller
  must pass `?workspace=<name>` (`400 validation-failed` missing, `404`
  unknown; `wftctl` passes it), and `maxClusters` counts clusters per
  workspace via `workspace_id`.
- **Events/webhooks:** event-type prefix filters use literal SQL prefix
  matching (`starts_with`) so `%`, `_`, and `\` are not LIKE wildcards.
  `fleet.rollout_aborted` remains reserved in the event catalog with no Core
  emitter constant (only the control-stream rollout-abort envelope exists).
  Audit forwarding verifies only the Gate decision envelope shape; signature
  verification stays an upstream Gate contract item.
- **Idempotency:** key scope is `sha256(key, principal, method, RequestURI)`
  (query string included); completion runs on a detached context
  (`context.WithoutCancel` + 5 s timeout) so client cancellation still stores
  the response; completion errors and non-JSON responses release the claim
  instead of wedging; handler panics release the claim with a detached 5 s
  timeout and re-propagate; empty bodies settle to `null`.
- **Logs/WebSocket:** SSE writes clear/set 15 s per-write deadlines; the hub
  replays a 256 KiB ring, closes slow subscribers with a final resync/drop and
  channel close, and cleans up stream maps/refcounts. WebSocket parsing enforces
  strict RFC 6455 framing (masking, valid opcodes/RSV, minimal length encoding,
  control frames ≤125 bytes, fragmented text/binary reassembly with
  interleaved control frames answered immediately and a 256 KiB reassembled
  cap), closes malformed frames with `1002` (`0x03 0xEA`), sends 30 s server
  pings, and ends normally with `1000`. Server frames remain unfragmented.
- **Pagination/sorting/fields/metadata:** numeric-aware sort keys; a 50k-row or
  100-page scan limit returns `422` `list-too-large` instead of unbounded
  scans; unknown or empty-map `?fields` projections return `400`.
- **OpenAPI** now documents publish/session ordering, `policyPending`/
  `policyState`, quota/settings validation and null handling, idempotency
  query scope, that session create/manifest/cancel are not replay/deduped, and
  the `?workspace=<name>` cluster-registration requirement (`wftctl` passes
  it). README, chart README, and design/runbook docs are aligned with the
  above.
- **Policy pin:** Gate policy webhook recognition requires the exact name
  `weftplane-gate-policy.weftplane.io` and annotation
  `weftplane.io/webhook-owner: gate`.
- **Tests/CI:** `stream-soak.js` is invoked by the k6 job (self-skips unless
  `CORE_TOKEN`/`STREAM_NAMESPACE`/`STREAM_RELEASE` are supplied by a live T2
  release run); `hack/test-chart.sh` exercises `CORE_FLEET_NAMESPACE`,
  `CORE_CONSOLE_URL`, and `CORE_LINK_ISSUER`; spoke tests assert the
  `X-Weftplane-Service: core` header.

### Changed

- `POST /v1/workspaces/{workspace}/publishes` OpenAPI request schema now
  requires exactly one of `stagingRef` or `artifact`; publish/session
  operations document `artifact.publish`.
- Publish flows return `releaseDigest` alongside `digest`; inline labels are
  forwarded in Gate pre-check context and audit (not as a top-level Registry
  stage field).
- OpenAPI expanded for publish sessions, Fleet REST/abort, dashboard links,
  sandbox annotation allowlist, and `503` problem responses; `GET /readyz`
  reads policy readiness.

### Fixed

- Strict JSON decoding now rejects trailing tokens on strict request bodies.
- Core no longer claims or implies Fleet placement on deploy: a non-empty
  `target.cluster` on `POST /v1/workspaces/{workspace}/releases` is rejected
  with `422 validation-failed` before project lookup, authz, audit,
  Registry/Gate calls, or CR writes (create the AgentFleet separately);
  absent/empty continues writing the AgentRelease in the project namespace.
  Docs/OpenAPI/README/runbooks now state Core writes AgentReleases in `wp-*`
  project namespaces, does not create AgentFleets or patch them for
  placement/routing (its only AgentFleet patch is the key-scoped abort
  annotation `agents.weftplane.io/fleet-abort` via
  `POST /v1/workspaces/{workspace}/fleets/{name}:abort`, preserving existing
  annotations), reads/aborts fleets only in
  `CORE_FLEET_NAMESPACE`, preserves Fleet's opaque
  `weftplane.io/release-namespace` annotation, and relies on Fleet to resolve
  it there (absent → AgentFleet namespace; invalid DNS-1123 label → Fleet
  fails closed and removes the marker).
- Revoked-session lookups return `401` instead of 500; invalid UUID/path
  identifiers are rejected with 400/404 before dependency calls; unknown
  methods return 405 before auth where applicable; missing kube/Gate/Registry
  dependencies map to documented 503 problems.
- `?fields` projection rejects unknown fields with 400 instead of returning
  `{}` and violating item schemas.
- Workspace create/patch validate `quota` and `settings` JSON before storage:
  non-objects, NUL escapes, and unpaired Unicode surrogates return `400`
  instead of a Postgres jsonb `500`.
- Idempotency replay preserves response `Content-Type`, including non-JSON
  problem responses; inline publishes with `Idempotency-Key` no longer hit the
  1 MiB idempotency cap.
- Handler panics inside the idempotency wrapper release the claim using a
  detached 5 s context before re-panicking, so a failed handler does not wedge
  retries.
- Webhook encryption is mandatory: empty `CORE_WEBHOOK_SECRET_KEY` fails
  startup via `core.New`, handlers return `503 webhooks-unavailable`, and the
  delivery worker marks jobs dead/logs instead of panicking on a missing
  cipher.
- `stagingRef` artifact names derive from the part of `artifactKey` after the
  first `/` (falling back to session id); malformed test fixtures were fixed to
  valid Gate names.
- Whoami role binding references and subject spellings match OpenAPI; policy
  enforcement probe and readiness behavior align with §7.9.
- Chart NetworkPolicy default egress allowlist now includes `6443`
  (Kubernetes API post-DNAT on Calico/Canal) and `8080` (Registry HTTP), so
  Core can reach the API server and Registry on post-DNAT clusters.

## v1.0.9 (2026-12-27)

Role bindings carry the workspace UUID, and Core's ClusterRole covers MCPArtifacts.

- `GET /v1/whoami` workspace-, project-, and resource-scoped role bindings
  now include `workspaceId` (the workspace UUID) alongside `workspace` (the
  display name), so callers no longer need a separate workspace lookup to
  address the binding's tenant. Platform bindings omit it because they have
  no workspace.
- Workspace-, project-, and resource-scoped role bindings returned by the
  role-binding list/create APIs now emit the same `workspaceId` field
  (`RoleBinding.workspaceId` in the OpenAPI schema); platform bindings omit
  it because they have no workspace.
- The chart's ClusterRole now grants CRUD on `mcpartifacts` alongside
  `agentreleases` and `agentdefinitions` under `agents.weftplane.io`, so the
  C4 gateway's MCPArtifact writes are authorized.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.9`

## v1.0.8 (2026-12-16)

Re-deploying a moved artifact pin replaces the release object.

- Re-deploying an existing release name with a different digest or
  repository previously mutated `spec.artifact` in place. The operator CRD
  declares that field immutable (§6.3: changing the pin is a new release,
  never an in-place mutation), so the write failed admission with a 500 and
  the release could not be rolled forward or back under the same name.
- Core now honors the same rule: when the pin moves, it builds the
  superseding `AgentRelease`, runs the advisory pre-check as a CREATE (the
  admission operation the webhook will actually see — a fresh generation,
  so an approval bound to the old bytes cannot cover it), then deletes and
  recreates the CR under the same logical name. The superseded pin still
  rides the Core-owned history annotation, so `Release.history` is the
  timeline source across replacements. The delete is conditioned on the
  fetched resourceVersion (a concurrent writer yields a conflict and a
  bounded rebuild, never silently lost metadata), and the create waits for
  the operator's cleanup finalizer to release the name (a create against a
  terminating object is AlreadyExists). Caller labels and non-pin
  annotations survive the swap; a failed create restores the prior object
  on a best-effort basis.
- A re-deploy that does not move the pin (runtime/values change) still
  updates the same CR in place, with the UPDATE pre-check.
- Regression test asserts one CR per name, the new pin, the retained
  history, and the CREATE eval.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.8`

## v1.0.7 (2026-12-12)

whoami is authn-only, as designed.

- `GET /v1/whoami` now requires only a resolved principal. The route
  previously evaluated `workspace.read` against the platform target, so a
  user holding only a workspace- or project-scope binding — or no binding
  at all — got 403, even though the §5.4 matrix documents whoami as
  authn-only and deliberately absent from the role matrix. This broke
  `wftctl whoami` and the Console BFF's Lens gate for ordinary users.
- The handler is unchanged: it still lists only the caller's own bindings.
- Regression tests drive the full `Handler()` chain: a workspace-scope
  viewer gets 200 with that binding, a binding-less user gets 200 with an
  empty list, and an unauthenticated request gets 401.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.7`

## v1.0.6 (2026-12-11)

First-run provisioning, cluster lifecycle, and identity mappings.

- First-run bootstrap login (`POST /v1/auth/bootstrap/session`) provisions the
  admin user, `default` workspace and project, and workspace-scope `admin`
  binding in the same transaction that burns the token; `provision: false`
  keeps the platform-admin-only path, and a disabled bootstrap account rolls
  the burn back on both paths.
- Platform-admin cluster lifecycle: `GET`, `DELETE`, and
  `POST /v1/clusters/{name}:rotate-token`; retire immediately revokes the
  cluster's bootstrap tokens and cert through the revocation list.
- Global Kubernetes identity mappings (`/v1/clusters/{name}/identity_mappings`)
  with advisory-lock serialization; a principal mapped to a different user or
  carrying an explicit deny row is refused with 409 until deleted.
- Idempotency hardening: empty-body settle/replay, credential scrubbing at
  rest, and bump-before-append lock ordering.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.6`
(image tag `v1.0.6`).

## v1.0.5 (2026-12-10)

§7.9 probe CA shape parity.

- The probe now resolves `CORE_GATE_CA` through the same two shapes the
  decide channel accepts — a PEM body (envFrom) or a mounted-Secret file
  path — after the same whitespace trim. A path-shaped value previously
  failed the PEM parse, silently left the system-root client, and
  reproduced the §7.9 false negative on mounted-Secret installs.
- The probe transport no longer asserts `http.DefaultTransport`'s type
  unconditionally (no panic edge if it is replaced); it falls back to a
  plain transport.
- Tests cover the path shape, whitespace-wrapped PEM bodies, and the
  unparsable-CA system-root fallback (fail-closed, no insecure skip).

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.5`

## v1.0.4 (2026-12-10)

§7.9 enforcement-presence probe TLS trust.

- The probe's `GET /healthz` against `CORE_GATE_URL` now verifies Gate's
  served chain with the `CORE_GATE_CA` trust anchor (the same PEM the
  decide channel uses) instead of system roots. Gate's serving cert is
  signed by the platform CA, so the previous default client failed TLS
  verification on every properly configured install: `core_policy_admission_present`
  stayed 0 and Core refused new AgentRelease writes with 503
  `policy-enforcement-absent` even though the webhook was enforced.
- Unchanged: an empty `CORE_GATE_URL` still leaves the probe to the VWC
  service TCP dial; a missing/unparsable CA keeps the system-root client
  (fail-closed, no insecure skip-verify).

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.4`

## v1.0.3 (2026-12-09)

Install hardening: zero-manual-workaround third-party installs.

- Bootstrap tokens are trimmed on both sides — the staged
  `WEFT_BOOTSTRAP_TOKEN` value at startup and submitted tokens at pickup —
  so a trailing newline in the staged Secret no longer silently mismatches
  the CLI's trimmed input.
- A prefix-less bootstrap submission now returns a descriptive 401 naming
  the required `wfp_boot_` prefix (previously an unexplained rejection).
- New `GET /v1/clusters` (platform-scope `iam.write`, the same guard family
  as cluster registration) returns `[{id, name, status, lastSeen}]` — agent
  connectivity is verifiable without psql into the datastore.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.3`
(image tag `v1.0.3`).

## v1.0.2 (2026-12-07)

Stable chart resource names regardless of release name.

- `chart/values.yaml` now defaults `fullnameOverride` to `weftplane-core`, so
  the Service, Deployment, and ServiceAccount render under that fixed name
  for any Helm release name; cross-chart references (Gate `core.url`,
  Console `core.url`, local bring-up scripts) hold without per-install
  overrides.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.2`
(image tag `v1.0.2`).

## v1.0.1 (2026-12-05)

Re-cut from the consolidated post-GA main; republishes the component's
image and chart from current source.

- Cluster registration: `POST /v1/clusters` creates the cluster row and
  issues its one-time bootstrap token in a single transaction.
- Internal-listener TLS is file-path driven via env (`CORE_TLS_CERT`,
  `CORE_TLS_KEY`, `CORE_CLIENT_CA`), with paired-set validation and
  refusals to serve plaintext when an identity is required.
- Dependencies: requires `weftplane-operator v1.0.0` (the re-cut tag,
  which supersedes the pre-squash pseudo-version pin).

Install: `helm pull oci://ghcr.io/weftplane/weftplane-core --version 1.0.1`
(image tag `v1.0.1`).

## v1.0.0

## Added

- C1 REST API: workspaces, releases, AgentDefinitions, artifact search/resolve
  and pull-credentials proxying, artifact proxy legs, and the §5.2
  management routes (28 operations).
- Identity: OIDC token exchange with rotating refresh tokens, bootstrap
  tokens, session revoke (`DELETE /v1/auth/sessions/{id}`), whoami, and the
  §6.2 RBAC evaluator (deny > allow > default-deny with scope containment).
- §7.5 bootstrap delivery (D-core-13): on a fresh install Core mints a
  single-use 24h admin token (`wfp_boot_`) and writes the plaintext only to
  the `weftplane-core-bootstrap` Secret — never to logs or events;
  GitOps installs stage `WEFT_BOOTSTRAP_TOKEN` via a chart Secret
  reference with the same burn semantics.
- Deploy orchestration (F4): Registry resolve + Gate pre-check sequenced
  server-side; park-on-require-approval; evaluated `policySetHash` recorded
  on release decision rows.
- C7 control-stream hub: proto v1, internal `:9443` listener with optional
  mTLS, chunked payload carriers, and the fleet desired-state projector with
  StatusIngest fan-in.
- Approval proxy over verified-peer mTLS; gate-event ingest on the internal
  listener.
- Audit: write-ahead hash chain, keyset-paged replay, and a self-serve
  workspace audit query surface.
- §7.4 rate limiting: per-pod token buckets with `RateLimit-*` /
  `Retry-After` headers.
- §7.9 enforcement self-check: `PolicyEnforced` condition +
  `core_policy_admission_present` metric; 503 when enforcement is absent.
- MCP deploy semantic (caller-supplied source) and MCP ref-pattern mirrors.

## Fixed

- JWKS refresh cycles are gated on cache staleness; known kids are served
  stale inside the refetch quiet window instead of erroring.
- Auth-class rate-limit evasion is closed: body-credential POSTs are
  always charged to the auth bucket (a bearer header no longer skips
  the charge), OIDC/JWKS discovery fetches are throttled per quiet
  window, and the auth bucket is spent before the api-token store
  probe. Release label keys under `weftplane.io` / `kubernetes.io` /
  `k8s.io` are rejected with 422 so callers cannot forge
  controller-trusted semantics.
- The release image build copies `go.sum` and fetches the private operator
  module via a secret-mounted token.
- Bootstrap Secret creation survives a create-race with concurrent
  replicas; expired env-staged bootstrap tokens warn at use.
- Audit-chain UUIDv7 ordering is now monotonic within the same millisecond.
- Desired-state watermark only advances on real rows and never moves
  backward; non-applied revisions are redelivered; ack outcomes are bounded
  at the write path.
- Transient desired-state sends are retried in-connection; release history
  is bounded by the CR's annotation budget.
- Store error details no longer leak onto the hub wire; wire errors carry
  safe summaries only.
- The server refuses to boot TLS without a client trust anchor and refuses
  sanitized applied-mint requests.
- Re-publishing an existing release name creates a new revision instead of
  failing; artifact version/repository is bounded at decode.
- JWKS emits fixed-width P-256 coordinates.
- `keep-days` env is clamped to [1, 3650].

## Security

- Bearer authentication (§7.1), ES256 access tokens with token hashing,
  strict `X-Forwarded-For` hop counting, and a dedicated mTLS internal
  listener for component traffic.
