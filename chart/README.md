# weftplane-core chart

Helm chart for [Weftplane Core](https://github.com/weftplane/weftplane-core),
the central API server of the Weftplane platform. Published to
`oci://ghcr.io/weftplane/weftplane-core` on version tags.

## Install

From the OCI registry:

```sh
helm install weftplane-core oci://ghcr.io/weftplane/weftplane-core --version <version>
```

Or from a checkout of this repository:

```sh
helm install weftplane-core ./chart
```

A checkout install renders the image tag from the chart's `appVersion` at
the checked-out commit, so it does not pin a released version. For a
pinned release install, prefer the OCI path above (`--version <version>`).

## What it deploys

A `weftplane-core` Deployment, Service, and ServiceAccount with RBAC for the
`agents.weftplane.io` CRD gateway, the policy-enforcement watch, and the
read-only AgentFleet watch used by the fleet projector; a bootstrap-delivery Role
pinned to `weftplane-core-bootstrap` in the release namespace; and a
namespaced sandbox Role in the sandbox system namespace (default
`weftplane-system`) covering SandboxRun and run-lease Secret writes. The
public listener (default port `8081`) serves the REST surface plus
`/healthz`, `/readyz`, and `/metrics`; the internal listener (default
`9443`) serves the ConnectRPC + agent hub.

## Required secrets

Production installs stage credentials as Secret references (never plain
values):

| Secret | Values key | Purpose |
|---|---|---|
| `weftplane-core-db` (default name) | `database.existingSecret` / `database.secretKey` | Postgres DSN (`DATABASE_URL`), required |
| `weftplane-core-signing` (default name) | `signing.existingSecret` / `signing.pemKey`, `signing.kidKey` | ES256 access-token signing key + key id |
| `weftplane-core-tls` (any name) | `tls.existingSecret` | mTLS server cert/key plus the client CA for the internal listener |
| bootstrap secret (auto-minted) | `bootstrap.existingSecret` (optional BYO) | First-run admin token (§7.5 of the design) |

On a fresh install Core mints a single-use, 24-hour bootstrap admin token and
writes the plaintext only to the `weftplane-core-bootstrap` Secret in its own
namespace — never to logs or events. Retrieve it with:

```sh
kubectl get secret weftplane-core-bootstrap -o jsonpath='{.data.token}' | base64 -d
```

Alternatively stage your own token via `bootstrap.existingSecret`
(`secretKeyRef` semantics; same single-use burn behavior).

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `1` | Deployment replicas |
| `image.repository` | `ghcr.io/weftplane/weftplane-core` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | `[]` | Pull secrets for private registries |
| `containerPort` | `8081` | Public listener: REST + `/healthz`, `/readyz`, `/metrics` |
| `internalPort` | `9443` | Internal ConnectRPC + agent hub listener |
| `service.type` / `service.port` | `ClusterIP` / `8081` | Service for the public listener |
| `tls.existingSecret` | `""` | Secret with the internal listener's server cert/key and client CA. Unset = plaintext internal listener (dev only; fails fast in-cluster) |
| `tls.certKey` / `tls.keyKey` / `tls.clientCAKey` | `tls.crt` / `tls.key` / `ca.crt` | Key names within the TLS Secret for the server cert, server key, and client CA |
| `tls.clientIdentity` | `""` | Expected peer CommonName on the internal listener. Empty defaults to the `sa/gate` pin when mTLS is configured |
| `resources` | 100m/128Mi requests, 500m/256Mi limits | Pod resources |
| `probes.livenessPath` / `probes.readinessPath` | `/healthz` / `/readyz` | Probe paths |
| `rbac.create` | `true` | Create the ServiceAccount plus the ClusterRole (gateway CR CRUD; VWC and AgentFleet watches), bootstrap Role, and sandbox Role. Disable only for dev runs without a cluster: CR endpoints then degrade to explicit 503s, and an in-cluster fresh install rejects boot unless `bootstrap.existingSecret` stages `WEFT_BOOTSTRAP_TOKEN` (auto-mint has no Secret-write RBAC) |
| `config.registryURL` | `""` | Registry spoke endpoint. Required for in-cluster installs (startup fails without it); empty disables the artifact proxy |
| `config.gateURL` | `""` | Gate **admission** endpoint (`:9443`, not its ops port). Unset/unreachable = the advisory pre-check records unavailable and proceeds |
| `config.fleetURL` | `""` | Fleet internal endpoint; arms the desired-state projector + status fan-in relay. Unset = relay disabled |
| `config.idpIssuer` / `config.idpAudience` | `""` / `weftplane-core` | OIDC relying-party config; empty leaves ID-token exchange disabled (bootstrap/API-token auth still work) |
| `config.policyEnforced` | `""` | Set `"false"` to bypass the policy-enforcement gate (standalone mode; the watcher still probes) |
| `config.trustedProxyHops` | `0` | Number of trusted proxies for client-IP derivation (auth rate-limit buckets) |
| `database.existingSecret` / `database.secretKey` | `weftplane-core-db` / `url` | Postgres DSN source |
| `bootstrap.existingSecret` / `bootstrap.secretKey` | `""` / `token` | BYO first-run admin token (Secret reference only) |
| `signing.existingSecret` / `signing.pemKey` / `signing.kidKey` | `weftplane-core-signing` / `pem` / `kid` | Access-token signing key |
| `sandbox.systemNamespace` | `weftplane-system` | Namespace Core writes SandboxRuns and run-lease Secrets into; the chart renders the namespaced sandbox Role there |
| `extraEnvSecrets` | `[]` | Additional Secrets exploded as env vars (e.g. rotation-overlap verification keys `CORE_VERIFY_PEM_<kid>`, Fleet relay client certs) |

See [`docs/design-core.md`](../docs/design-core.md) for the full design:
token lifetimes, mTLS identity model, bootstrap flow, and the policy
pre-check/enforcement split.
