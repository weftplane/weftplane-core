# weftplane-core

The central API server of the [Weftplane](https://github.com/weftplane/weftplane)
platform: the platform REST surface, workspace/IAM, publish/deploy
orchestration hub, control-stream host, and audit recorder.

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## What it does

- **Platform REST API** (OpenAPI 3.1, [`api/openapi.yaml`](api/openapi.yaml)):
  workspaces, projects, users and groups, service accounts with API tokens,
  custom roles, role bindings, sessions, and `whoami`. Errors are RFC 9457
  `application/problem+json`; lists are cursor-paginated; unsafe methods honor
  `Idempotency-Key`; every response carries `X-Request-Id`.
- **Deny-by-default RBAC**: scope containment across platform, workspace,
  project, and resource scopes; custom roles with explicit allow/deny rules;
  admin and approver are human-only.
- **Deploy orchestration**: writes `AgentRelease`/`AgentDefinition` CRs
  through the management cluster's API with optimistic concurrency, a Gate
  policy pre-check (advisory), and an enforcement-presence self-check for
  Gate's validating webhook.
- **Publish orchestration**: Registry validation and Gate policy pre-check
  run in parallel before the Registry commit; commits under an unavailable
  pre-check mark the artifact `policy-pending` until a decision exists.
- **Proxies**: artifact search/detail to Registry, approvals to Gate — with
  the resolved principal context forwarded as request metadata on every
  internal call.
- **Audit**: write-ahead, hash-chained decision log with completion updates,
  periodic anchors, and `GET /v1/audit/verify`.
- **Control-stream hub**: mTLS listener (default `:9443`) where Weft Agents
  authenticate with a one-time bootstrap token and receive a client cert;
  consistent-hash shard ring, desired-state replay from a Postgres-backed
  log, and status fan-in. Wire protocol defined in
  [`proto/weftplane/controlstream/v1`](proto/weftplane/controlstream/v1).
- **Operations**: `GET /healthz`, `GET /readyz`, Prometheus `/metrics`,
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
