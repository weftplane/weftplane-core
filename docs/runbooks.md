# Weftplane Core — Operations Runbooks

Companion to [design-core.md](design-core.md) §9. All commands assume the
`weftplane-core` release in `weftplane-system`; replace names/namespace as
deployed. Never paste credentials into tickets or logs — reference Secret
names/paths only.

## 1. Ops endpoints, drain, and metrics

- `GET /healthz` — process liveness (`ok`).
- `GET /readyz` — `200 {"status":"ready","checks":{"policyEnforced":…,"policyLastProbe":…}}`
  or `503` when the database ping fails or the pod is draining.
- `POST /internal/drain` — authenticated with `X-Weftplane-Drain-Token`
  (`CORE_DRAIN_TOKEN`; the chart wires a stable generated/existing Secret).
  A missing/wrong token is `401`, an unset server token is `503`, and `GET`
  is `405`. It marks the pod draining and blocks for `CORE_DRAIN_DELAY`
  (default `5s`, clamped to 1–30 s) before returning so endpoint removal
  propagates ahead of SIGTERM. Concurrent calls are single-flight: the first
  blocks, later calls return `200 draining` immediately. The chart wires this
  via an exec preStop hook (`/weftplane-core drain`) with a 30 s termination
  grace period; the client derives the target port from `PORT` and requires
  `CORE_DRAIN_TOKEN`.
- `GET /metrics` — Prometheus metrics (public listener): RED HTTP metrics,
  `core_hub_connected_agents`, `core_hub_dispatch_lag_seconds`,
  `core_webhook_delivery_backlog`, `core_audit_chain_head_age`,
  `core_authz_cache_hit_ratio`, `core_policy_admission_present`, plus Go/process
  collectors.

**Symptom → check:**

1. Pod repeatedly fails readiness: `kubectl -n weftplane-system logs deploy/weftplane-core`
   for DB connect/migration errors; `kubectl get pod -o jsonpath='{.status.containerStatuses[*].state}'`.
2. Rolling update stalls: verify the preStop exec hook renders
   (`make test-chart`), that `CORE_DRAIN_TOKEN` is populated from the Secret,
   that `/internal/drain` accepts `POST` on the HTTP port, and that
   `terminationGracePeriodSeconds` exceeds `CORE_DRAIN_DELAY`.
3. A pod stays unready after a drain: it exits on SIGTERM; check the
   termination grace window and that no long-lived log stream blocks HTTP
   shutdown.

Config lives in `<fullname>-config` (rendered from `config.*` values in the
chart) plus Secret references (`database.existingSecret`,
`signing.existingSecret`, `tls.existingSecret`, `webhook.secret.existingSecret`
or the generated `<fullname>-webhook` Secret, `drain.existingSecret` or the
generated `<fullname>-drain` Secret, `audit.sinkToken.existingSecret`). Editing
the ConfigMap does not restart pods; roll the Deployment after changes.

## 2. Hub stuck (agents not receiving desired state / status not flowing)

**Symptoms:** `core_hub_connected_agents` flat or zero; `core_hub_dispatch_lag_seconds`
rising; agents show disconnected; Fleet never sees status.

1. Confirm the internal listener (`:9443`) is reachable and mTLS is valid:
   `kubectl -n weftplane-system get svc weftplane-core`, check pod cert mounts,
   and verify `CORE_CLIENT_IDENTITY` matches the peer CN (default `sa/gate` for
   the Gate peer; agent connections use their issued client certs).
2. Check agent logs for bootstrap-token failure, revocation, or cert renewal
   failure. A burned bootstrap token is single-use; cluster `:rotate-token`
   issues a replacement. Deleted/revoked clusters are refused at connect and
   per message.
3. Inspect hub logs for `unreachable mark failed`, `replay page fetch failing`,
   or `status fan-in failed`. Replay is at-least-once from Postgres; reconnecting
   agents replay unacked revisions in order and acks advance the cursor.
4. Check Postgres health and `iam.clusters` / hub desired-state tables for the
   cluster; a failing DB blocks replay/ack advancement and status fan-in.
5. Confirm NetworkPolicy allows agent/LB traffic to `9443` and egress from Core
   to Fleet on the configured `config.fleetURL`. The chart's default-deny policy
   is fail-closed: set `networkPolicy.ingress.agentCIDRs`/`internalAllowFrom`
   for agent/LB ingress and `networkPolicy.egress.allowedCIDRs`/`allowedPeers`
   (or `networkPolicy.egress.allowAny: true` as an explicit opt-in) for the
   egress destinations on `allowedPorts`; with no egress destinations
   configured only DNS egress is rendered. CIDRs are strictly validated
   (`<ip>/<prefix>`, no whitespace/zone), catch-all (`/0`) entries are refused
   for ingress CIDRs and refused for `allowedCIDRs` unless the boolean
   `allowAny: true` is set, and `allowedPeers` is a trusted raw list passed
   through verbatim without CIDR validation.
6. If the cluster is being revoked intentionally, confirm the GOAWAY/revocation
   entry was pushed and the cluster's tokens/certs are revoked atomically.
7. `core_hub_dispatch_lag_seconds` should fall once the agent acks; if it stays
   high, capture the agent's last ack revision and compare with desired-state
   head rows before restarting either side.

## 3. Webhook delivery backlog

**Symptoms:** `core_webhook_delivery_backlog` grows; subscriptions show
`auto_paused`; audit shows delivery failures.

1. List subscriptions and status:
   `GET /v1/workspaces/{workspace}/webhook_subscriptions` (or platform route)
   as a workspace admin/platform admin. `pending_handshake` subscriptions are
   **never delivered to** until the endpoint answers the signed handshake.
2. Check Core logs for handshake failures, DNS/SSRF validation refusals, HTTP
   errors, `429` Retry-After, or `410 Gone`. A `410` marks the subscription
   `auto_paused` with a disabled reason; fix/re-register the endpoint and resume
   via PATCH. Resuming a paused/auto_paused subscription (or changing its URL)
   always moves it back to `pending_handshake` and requires a fresh signed
   handshake before delivery; PATCH cannot force `active` directly. A pending
   handshake response from the old URL cannot activate a subscription whose URL
   changed.
3. Backlog metric counts pending deliveries. The worker polls every
   `CORE_WEBHOOK_POLL_INTERVAL` (default 2 s), claims up to 25 due deliveries
   per sweep through a bounded worker pool (max 5 concurrent, 15 s each,
   atomic `ClaimDueDelivery` per worker), serialized per subscription, and
   dead-letters deliveries older than 24 h. One stalled endpoint does not block
   other deliveries or claims. Handshakes for pending subscriptions also run in
   bounded parallel batches (max 5 concurrent, 15 s each).
   Failures retry with exponential backoff (min 1 s, jitter 20%, cap 5 min);
   `429 Retry-After` is capped at 5 min.
4. Confirm egress: DNS, HTTPS 443, any `CORE_WEBHOOK_EGRESS_PROXY_URL`, and the
   `CORE_WEBHOOK_DESTINATION_ALLOWLIST` (if set) must allow the destination.
   An invalid proxy URL fails closed (delivery marked transport-rejected).
   Private/loopback/link-local/metadata, NAT64, 6to4, and Teredo addresses are
   refused by design even with an allowlist.
5. Verify `CORE_WEBHOOK_SECRET_KEY` is stable across restarts (Secret
   `webhook.secret.existingSecret` or the chart-generated
   `<fullname>-webhook` Secret). The chart fails render if both are absent,
   and Core fails startup when `CORE_WEBHOOK_SECRET_KEY` is empty (no implicit
   ephemeral key). An ephemeral/rotating key makes previously stored secrets
   undecryptable after a restart — subscriptions must be rotated.
6. For a stuck subscription, use `POST …/webhook_subscriptions/{id}:test` (rate
   limited) to enqueue a `io.weftplane.webhook.test` event; inspect delivery
   rows (`events.webhook_deliveries`) and the endpoint's receipt. Deliveries are
   deduplicated per `(subscription,event_source,event_id)`; repeated test calls
   create new event ids.
7. Rotate a suspected leaked signing secret with `POST …/{id}:rotate`; the old
   key remains accepted as a secondary `v1` signature for 24 h
   (`secondaryExpiresAt`), then the worker purges it. Verify the receiver
   accepts both signatures during overlap.

## 4. Audit chain verification failure / anchoring

**Symptoms:** `core_audit_chain_head_age` stale; audit verifier logs/events;
`GET /v1/audit/verify` reports `valid:false` with `brokenAt`.

1. Call `GET /v1/audit/verify` as platform admin or auditor. The response is the
   latest persisted verification (`valid`, `mode: tail|full`, `headId`,
   `headHash`, `verifiedRows`, `lastAnchoredAt`, `brokenAt`, `error`,
   `interruptedPending`, `anchored`, `startedAt`, `finishedAt`), or a live full
   scan when none exists.
2. `valid:false` with `brokenAt`: compare the broken row's payload/hash and
   predecessor linkage in `events.audit_log` (read-only query). Treat as a
   tamper/DB-integrity incident: preserve the row, snapshot the DB, and alert
   security. The verifier also writes a system audit `audit.verification_failed`
   and emits `io.weftplane.audit.verification_failed`.
3. `interruptedPending` counts pending audit rows older than 15 minutes that
   the verifier marked `outcome=interrupted` — expected for crashed
   request/action pairs; confirm the matching external action is reconciled.
4. Anchoring: the weekly full scan inserts `events.audit_anchors` and POSTs one
   NDJSON line (`{anchoredAt,headId,headHash,verifiedRows,component:"weftplane-core"}`)
   to `CORE_AUDIT_ANCHOR_SINK_URL` with optional Bearer
   `CORE_AUDIT_ANCHOR_SINK_TOKEN` from `audit.sinkToken.existingSecret`. If the
   sink fails, verification records `error` with `reason=anchor_sink_failed` and
   emits the failure event; fix sink reachability/credentials, then trigger a
   full verification run (restart or interval override) and confirm the anchor
   row and sink receipt.
5. Tune cadence with `CORE_AUDIT_VERIFY_TAIL_INTERVAL` (default hourly, tail
   last 10k rows) and `CORE_AUDIT_VERIFY_FULL_INTERVAL` (default weekly, writes
   anchor). `core_audit_chain_head_age` shows seconds since the latest chain
   entry, not anchor age; use `lastAnchoredAt` for anchor freshness.

## 5. JWKS rotation and background refresh

Core's own signing keys (ES256) live in `signing.existingSecret` (`pem`, `kid`)
plus optional `CORE_VERIFY_PEM_<kid>` keys via `extraEnvSecrets`. IdP JWKS is
cached for 5 min.

1. **Core key rotation (90-day cadence, dual-key overlap):** publish a new key
   as an overlap verification key (`CORE_VERIFY_PEM_<newkid>`), roll Core so all
   replicas serve both keys in `/.well-known/jwks.json`, wait the 24 h overlap
   window (or at least until access tokens minted with the old key have expired:
   15 min + clock skew), then promote the new key to `signing.existingSecret`
   and remove the old verification key. Verify `/.well-known/jwks.json` lists
   both `kid`s during overlap and only the new key after retirement.
2. **IdP rotation:** keys are cached at most one TTL (5 min) per refresh cycle;
   unknown `kid`/past-TTL requests trigger at most one refresh cycle per 5 min,
   failed refreshes consume the cycle and keep stale keys verifying. The
   `OIDCVerifier.StartBackground` ticker refreshes at the TTL cadence even with
   no session traffic. Rotation therefore lands within one TTL (5 min) without
   hammering the IdP.
3. **Stuck verification:** check `/.well-known/jwks.json` for the expected
   `kid`, check `/readyz` and Core logs for OIDC fetch errors, confirm DNS/egress
   to the IdP issuer from the pod, and verify the IdP's JWKS cache/proxy headers
   aren't pinning stale keys. Restarting Core forces an immediate refresh cycle
   if a rotation must land now — do not restart repeatedly (each restart is one
   fetch, not an unbounded probe).
4. Rejecting `alg`/`kid` mismatches or bad signatures is expected; a user with a
   freshly rotated IdP key who keeps failing after one TTL should re-authenticate
   so a new session is minted.

## 6. Policy enforcement absent (`503 policy-enforcement-absent`)

**Symptoms:** AgentRelease writes fail with `503 policy-enforcement-absent`;
`core_policy_admission_present` is `0`; `/readyz` shows `policyEnforced:false`
(and its last probe time).

1. Core only accepts a ValidatingWebhookConfiguration that is named
   `weftplane-gate-policy.weftplane.io` **and** carries annotation
   `weftplane.io/webhook-owner: gate`, with `failurePolicy: Fail`, covering
   CREATE/UPDATE on `agents.weftplane.io` agentreleases, and whose endpoint
   answers. The name alone, or the annotation alone, is not trusted. The
   operator's own webhook
   (`weftplane-operator-validation.weftplane.io`, owner `operator`) is
   deliberately ignored and cannot mask Gate's absence.
2. Inspect Gate's webhook registration and endpoint:
   `kubectl get validatingwebhookconfiguration weftplane-gate-policy.weftplane.io -o yaml`;
   confirm `failurePolicy: Fail`, the correct service/namespace/port, and that
   Gate pods are Ready and the admission port (9443) is reachable from the
   apiserver. Check NetworkPolicy egress/ingress on both sides.
3. If the Gate service cannot be dialed, Core marks enforcement absent even when
   the VWC exists; fix Gate availability or the probe path. The check runs at
   startup and every 5 minutes — allow one probe interval after remediation, or
   restart Core to probe immediately.
4. Standalone installs that intentionally run without Gate may set
   `policy.enforced=false` (`config.policyEnforced: "false"`) — the watcher
   still probes and reports, but new writes proceed. Do not set this override on
   Gate-protected clusters.
5. Gate pre-check unavailability is separate: deploys still proceed to admission
   per §6.4; publishes record `policyPending` (or `503 policy-precheck-unavailable`
   when the workspace sets `publish.fail-closed`).

## 7. Workspace finalize and namespace cleanup

**Symptoms:** workspace soft-deleted more than 7 days ago still has bindings,
tokens, or projects; cleanup rows pending; Registry still serving workspace
artifacts.

1. Workspace DELETE soft-deletes with a 7-day grace (`deleted_at`). The hourly
   maintenance loop (`CORE_WORKSPACE_FINALIZE_INTERVAL`, default `1h`) scans up
   to 100 eligible workspaces and calls `FinalizeWorkspace` in a transaction.
2. Finalization revokes/deletes role bindings, service accounts and their API
   tokens, custom roles, soft-deletes projects and webhook subscriptions,
   inserts `events.workspace_namespace_cleanups` rows for live project
   namespaces, sets workspace `status=deleted`/`finalized_at`, and audits
   `workspace.finalize` + emits `io.weftplane.workspace.deleted`. In the same
   transaction it enqueues every published artifact (`artifactId`/`versionId`
   from retained `artifact.published` events) in
   `events.workspace_artifact_tombstones`.
3. Each maintenance pass then processes the durable tombstone queue (the
   workspace's new rows plus pending retries across all finalized workspaces)
   against the Registry admin tombstone API (service actor `sa/core`, reason
   `workspace deleted (7-day grace elapsed)`) and logs a system audit
   `workspace.finalize.tombstones`. The pass also backfills missing queue rows
   from retained `artifact.published` events for workspaces finalized before
   the queue existed.
4. If a workspace is stuck unfinalized: verify `deleted_at <= now()-7d`,
   `finalized_at IS NULL`, and check maintenance logs for scan/finalize errors
   (DB connectivity, transaction failures). Re-running is idempotent.
5. Tombstone failures do **not** roll back finalization. A failed attempt
   leaves the `events.workspace_artifact_tombstones` row `status='pending'`,
   increments `attempts`, and records `last_error`; the next hourly pass
   retries it automatically. Inspect `attempts`, `last_error`, and `status`
   for stuck rows and check Registry admin reachability/credentials. Rows
   marked `done` are not retried.
6. Namespace cleanup rows are a **reserved queue / pending intent only**:
   cleanup is not automated. Core has no consumer or routing for
   `events.workspace_namespace_cleanups`; C7 controlstream has no cleanup
   command frame; Cluster Agents apply/prune CRs via SSA but have no Namespace
   delete path or RBAC; and the Fleet controller has no workload-cluster
   credentials. A hub→agent cleanup frame plus acknowledgement contract
   amendment is required for real cross-cluster cleanup (no such protocol
   change exists yet). Rows therefore remain `pending` until an operator or
   external reconciler deletes the namespaces out-of-band. Do not assume the
   Cluster Agent processes these rows; verify pending rows and complete
   namespace deletion manually/externally until that contract exists.
7. Webhook subscriptions for the workspace are soft-deleted; confirm pending
   deliveries drain/dead-letter and no further sends occur.

## 8. Log streaming issues

**Symptoms:** SSE/WS clients disconnect, 429/503, missing lines, resync loops,
tickets rejected.

1. **Auth/tickets:** SSE (`Accept: text/event-stream`) requires bearer auth
   and `logs.read` on the release; WS requires `POST …/logs/ticket` (30 s TTL,
   single-use, bound to workspace/namespace/release name/release UID plus
   session/principal). Present the ticket via `?ticket=` or
   `Sec-WebSocket-Protocol: weftplane.logs` (protocol echoed). Tickets are
   stored hash-only in `events.log_tickets`; replay/expired/tampered tickets are
   rejected. Ensure ingress/proxy logs scrub `ticket`. A WS request is
   authenticated by the ticket only for valid `Upgrade: websocket` requests.
2. **Concurrency limits:** 10 concurrent streams per token, 2 per IP for
   unauthenticated ticket streams; excess returns `429` with `Retry-After` and
   `RateLimit-*` headers. Look for stuck clients holding slots and confirm the
   limiter config (`CORE_RATE_LIMIT_*` / chart `config.rateLimit`) if limits are
   unexpectedly low.
3. **503 `log-proxy-unavailable`:** `CORE_LOG_SOURCE_MODE=proxy` without a
   hub-backed LogSource. Configure a proxy source or use `direct` mode in T1
   (Core tails pods via apiserver). In direct mode, verify the release's
   namespace/pod labels and Core's RBAC for pods/log.
4. **Resume/resync:** the per-release hub keeps 256 KiB per key
   `(namespace, name, UID)`. On reconnect, `Last-Event-ID` within the ring
   replays after that offset; a cursor older than the oldest retained offset
   emits `event: status` with `resync`; reconnect with `since` to restart from a
   time. Offsets increment per line; lines longer than 256 KiB are truncated.
   Receiving `event: status` `ended` means the source closed (release deleted or
   pod stream ended).
5. **Timeouts:** SSE writes use a 15 s write deadline and 15 s keepalive
   comments; WS pings every 30 s with RFC 6455 frames capped at 256 KiB.
   Client WS frames must be masked; fragmented text/binary messages are
   reassembled across continuation frames, interleaved control frames are
   answered immediately, non-minimal length encodings and oversize reassembly
   are rejected, and malformed frames close with 1002. The public HTTP server's `WriteTimeout` is 30 s and `IdleTimeout`
   is 120 s; SSE handlers clear the per-response write deadline with
   `http.ResponseController` and set a fresh 15 s deadline per write, WS
   hijacks the connection and enforces its own deadlines, and the streaming
   paths override the server write timeout through those per-exchange
   deadlines. Check ingress idle timeouts exceed 30 s and that proxies forward
   streaming bodies without buffering.
6. **SSE wire format:** `event: log`, `id: <offset>`,
   `data: {"offset","ts","line"}`; errors arrive as `event: error` with a
   problem+json payload; status notices as `event: status`. Verify clients
   parse multi-line SSE frames and reconnect with `Last-Event-ID`.
7. If logs stop after a replica is killed mid-stream, clients reconnect to any
   replica (buffers are per-replica); within the 256 KiB window replay is
   gapless for lines this replica published; otherwise expect a resync status
   and restart from `since`.

## 9. Fleet abort and Console deep links

**Deploy routing.** `POST /v1/workspaces/{workspace}/releases` writes the
`AgentRelease` in the project namespace (`wp-{workspace}-{project}-{hash8}`).
Core does not create AgentFleets or patch them for placement/routing; its
only AgentFleet patch is the key-scoped abort annotation
`agents.weftplane.io/fleet-abort` applied by `POST
/v1/workspaces/{workspace}/fleets/{name}:abort`, preserving existing
annotations. A non-empty
`target.cluster` is rejected before project lookup, authz, audit, Registry/
Gate calls, or CR writes with `422 validation-failed` (create the AgentFleet
separately); absent/empty `target.cluster` proceeds on the project-namespace
AgentRelease path.

**Fleet REST/abort.** Core creates AgentReleases in `wp-*` project namespaces
while Fleet runs in `weftplane-system`. AgentFleet CRs that reference
Core-created releases outside the Fleet/Core fleet namespace carry Fleet's
opaque metadata annotation `weftplane.io/release-namespace=<project
namespace>`; Fleet resolves `releaseRef.name` there (absent/empty falls back
to the AgentFleet namespace; an invalid DNS-1123 label fails closed and Fleet
removes the marker), renders CRs preserving that namespace, and mirrors that
marker onto the AgentFleet metadata annotation `weftplane.io/workspace` in the
AgentFleet/Core fleet namespace. Core reads/aborts AgentFleets only in `CORE_FLEET_NAMESPACE`
(chart `config.fleetNamespace`, default `weftplane-system`) and does not
create AgentFleets or patch them for placement/routing (only the key-scoped
abort annotation via `POST .../fleets/{name}:abort`, preserving existing
annotations).

`GET /v1/workspaces/{workspace}/fleets` and `GET .../fleets/{name}`
list/read AgentFleet CRs from `CORE_FLEET_NAMESPACE` under workspace
`release.read`, filtered to CRs owned by that workspace. Ownership is the
AgentFleet metadata annotation `weftplane.io/workspace=<workspace UUID>`,
mirrored by Fleet from the Core-stamped AgentRelease marker; Core includes
only fleets whose annotation equals the path workspace UUID. Missing or
mismatched markers are unowned/foreign (fail closed) with no inference from
AgentRelease names, namespaces, `weftplane.io/release-namespace`, or
`releaseRef`; Core preserves `weftplane.io/release-namespace` opaquely and does
not resolve or validate it (Fleet does). Caller PATCH only touches labels;
Fleet owns the marker on AgentFleet.
`POST .../fleets/{name}:abort` with `{"rollback": false|true}` requires
workspace `release.write` and the same ownership check; a foreign or unowned
CR returns 404 before reading the body, mutating, or auditing. Abort reads the
Fleet's current generation and applies a key-scoped JSON merge patch setting
`agents.weftplane.io/fleet-abort` to `<generation>` or `<generation>:rollback`,
preserving existing annotations (including Fleet's workspace marker and opaque
`weftplane.io/release-namespace`); Fleet remains the sole status writer. 404
also covers an absent name or a CR owned by another workspace; 409 means the
apiserver reported a conflict (refetch/retry); 503 `kube-unavailable` means
Core has no cluster client wired. Verify Core's ClusterRole grants
get/list/watch plus patch on `agentfleets.agents.weftplane.io` (no
create/update/delete) and inspect `fleet.abort` audit rows (payload records
name, namespace, rollback; detail records the stamped annotation/generation).

**Ownership marker enforcement.** Core stamps AgentRelease with
`weftplane.io/workspace=<workspace UUID>` at create/upsert/replace; Fleet
mirrors that marker onto the AgentFleet metadata annotation
`weftplane.io/workspace` in the AgentFleet/Core fleet namespace
(`weftplane-system`) on each reconcile (watch/resync). Core treats the
AgentFleet annotation as the sole ownership authority: fleets whose annotation
equals the path workspace UUID are owned; missing or mismatched markers are
unowned/foreign and are omitted from lists or return 404 before body read,
audit, or mutation. Unmarked fleets stay fail-closed until Fleet's next
reconcile; Core does not backfill AgentFleet markers or provide an async
backfill guarantee. Core does not infer ownership from AgentRelease names,
namespaces, `weftplane.io/release-namespace`, or `releaseRef`, so
release-name collisions cannot expose a fleet. Core's standalone fleet
namespace default and the umbrella install both use `weftplane-system`; the
Fleet chart remains release-namespace with `-fleet-namespace` passed
explicitly.

**Console deep links.** Mint with `POST
/v1/workspaces/{workspace}/dashboard/links {"view": "<allowlisted Lens
path>"}` under workspace `workspace.read`. Allowed views: `/lens/traces`,
`/lens/usage`, `/lens/cost`, `/lens/reconciliation`,
`/lens/deploy-events`. Responses are `Cache-Control: no-store` and carry a
five-minute ES256 compact JWS (`kid` from Core's active signing key); audit
`dashboard.link` records workspace/view/expiry/jti but never the token. Set
`CORE_LINK_ISSUER` (`config.linkIssuer`, default
`https://core.weftplane.internal`) to the exact issuer Console validates, and
set `CORE_CONSOLE_URL` (`config.consoleURL`) to include a ready `/link?slt=…`
URL in the response. Missing signer keys return `503 signing-unavailable`;
an unknown or non-allowlisted view is `400 validation-failed`. Rotate/resync
Core's signing keys per §5 if Console rejects the token signature or `kid`.
