# weftplane-core

The central API server of the [Weftplane](https://github.com/weftplane/weftplane)
platform: the platform REST surface, workspace/IAM, deploy orchestration,
control-stream host, and audit recorder.

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## What it does

- **Platform REST API** (OpenAPI 3.1, [`api/openapi.yaml`](api/openapi.yaml)):
  workspaces, projects, users and groups, service accounts with API tokens,
  custom roles, role bindings, sessions, and `whoami`. Errors are RFC 9457
  `application/problem+json`; lists are cursor-paginated (artifact read paths
  relay the Registry response shapes); mutations honor `Idempotency-Key`;
  every response carries `X-Request-Id`.
- **Deny-by-default RBAC**: scope containment across platform, workspace,
  project, and resource scopes; custom roles with explicit allow/deny rules;
  admin and approver are human-only.
- **Deploy orchestration**: writes `AgentRelease`, `AgentDefinition`, and
  `MCPArtifact` CRs through the management cluster's API with optimistic
  concurrency, an advisory Gate policy pre-check, and an enforcement-presence
  self-check for Gate's validating webhook (new writes refuse with 503 while
  enforcement is absent). Artifact references resolve through Registry;
  `policy-pending` artifacts are refused. Re-deploying a moved artifact pin
  replaces the superseding release CR under the same logical name and retains
  the superseded pin in the Core-owned history annotation; a non-pin update
  patches the CR in place.
- **Artifact and approval proxies**: artifact search, resolve, detail,
  versions, version verification, and pull credentials proxy to Registry;
  approval list and decision proxy to Gate's ApprovalService — forwarding the
  resolved principal/role context as request metadata on internal calls.
- **Audit**: write-ahead, hash-chained decision log with completion updates,
  workspace and platform audit reads, and `GET /v1/audit/verify` (chain
  verification plus the latest anchor timestamp).
- **Sandbox and fleet routes**: sandbox provisioning/get/teardown; cluster
  registry CRUD, one-time bootstrap token mint/rotate, and per-cluster
  identity mappings.
- **Control-stream hub**: mTLS listener (default `:9443`) where Weft Agents
  register with a one-time bootstrap token and receive a client certificate;
  at-least-once desired-state replay from a Postgres-backed log, status
  fan-in relayed to Fleet when configured, and per-cluster log resume
  buffers. Wire protocol defined in
  [`proto/weftplane/controlstream/v1`](proto/weftplane/controlstream/v1). The
  same internal mTLS listener serves the `weftplane.core.v1` ConnectRPC service
  (Gate identity/quota) and `POST /v1/events` approval-event ingest.
- **Operations**: `GET /healthz`, `GET /readyz` (including the
  policy-enforcement readiness self-check), Prometheus `/metrics`,
  `/.well-known/jwks.json`, per-class rate limiting with `RateLimit-*`
  headers, request-id and idempotency middleware, graceful shutdown.

## Documentation

- [docs/design-core.md](docs/design-core.md) — component design
  (architecture, data model, API inventory, security model)

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

Integration tests run against a real API server via envtest:

```sh
make test-envtest   # downloads kube-apiserver binaries into .envtest
make test-chart     # Helm chart render assertions
```

The server listens on `PORT` (default `8081`) for the REST surface together
with the ops endpoints, and on `:9443` (`CORE_INTERNAL_PORT`) for the
internal ConnectRPC + agent-hub listener. Shutdown is graceful on
SIGTERM/SIGINT.

## Install

Container image `ghcr.io/weftplane/weftplane-core` (multi-arch), pushed on
version tags together with the Helm chart in [`chart/`](chart). See
[chart/README.md](chart/README.md) for values and required secrets.

## License

[Apache-2.0](LICENSE).
