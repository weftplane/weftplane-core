# weftplane-core — Changelog

The Weftplane control plane: C1 REST API, identity and RBAC, deploy
orchestration, and the C7 control-stream hub.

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
