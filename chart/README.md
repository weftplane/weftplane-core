# weftplane-core chart

Helm chart for [Weftplane Core](https://github.com/weftplane/weftplane-core),
the central API server of the Weftplane platform. Published to
`oci://ghcr.io/weftplane/weftplane-core` on version tags.

## Install

From the OCI registry:

```sh
helm install weftplane-core oci://ghcr.io/weftplane/weftplane-core --version 1.0.11 -n weftplane-system --create-namespace
```

Or from a checkout of this repository:

```sh
helm install weftplane-core ./chart -n weftplane-system --create-namespace
```

A checkout install renders the image tag from the chart's `appVersion` at
the checked-out commit, so it does not pin a released version. For a
pinned release install, prefer the OCI path above (`--version <version>`).

## What it deploys

A `weftplane-core` Deployment (2 replicas by default), Service, ServiceAccount,
and RBAC for the `agents.weftplane.io` CRD gateway, the policy-enforcement
watch, and the read-only AgentFleet watch used by the fleet projector; a
bootstrap-delivery Role pinned to `weftplane-core-bootstrap` in the release
namespace; and a namespaced sandbox Role in the sandbox system namespace
covered by SandboxRun and run-lease Secret writes.

Operational resources: a `<fullname>-config` ConfigMap (spoke endpoints, IdP
issuer/audience, policy override, CORS allow-list, log source mode, webhook
egress settings, audit/anchor tuning, rate-limit overrides, feature flags), a
PodDisruptionBudget (`minAvailable: 1`), an HPA (CPU plus optional
`core_hub_connected_agents` target; 2–5 replicas), and a default-deny
NetworkPolicy with explicit public/internal ingress (public port `8081`
defaults to the `istio-system` namespace plus same-namespace Console/Studio
pods; internal port `9443` admits same-namespace pods) and fail-closed egress:
DNS (`kube-system`, port 53) is the only default egress rule. The TCP port
allowlist (443 HTTPS, 6443 Kubernetes API post-DNAT on Calico/Canal, 5432
Postgres, 8080 Registry HTTP, 9443 internal spokes) renders only when
destinations are explicitly configured through
`networkPolicy.egress.allowedCIDRs`/`allowedPeers`, or when the unrestricted
any-destination rule is explicitly opted into with
`networkPolicy.egress.allowAny: true`; with neither set, no rule is rendered
for those ports. CIDR lists and networkPolicy booleans are strictly validated
(see [NetworkPolicy](#networkpolicy)). Chart-managed
Secrets `<fullname>-webhook` and `<fullname>-drain`
use Helm `lookup` with `randAlphaNum` and `helm.sh/resource-policy: keep` so
the same key/token is shared by all replicas and survives restarts/upgrades;
the chart fails fast if a generated Secret is disabled without an
`existingSecret`. The Deployment sets a 30 s termination grace period and a
`preStop` exec hook (`/weftplane-core drain`, posting the shared drain token to
`/internal/drain` with `X-Weftplane-Drain-Token`) that fails readiness while
endpoints propagate.

### NetworkPolicy

CIDR knobs default to `[]` and ingress/egress rules are omitted (or rendered
as `[]`) when no peer/destination is configured; broad rules require an
explicit opt-in.

- **CIDR validation:** `networkPolicy.ingress.publicCIDRs`,
  `networkPolicy.ingress.agentCIDRs`, and `networkPolicy.egress.allowedCIDRs`
  are strictly validated as `<ip>/<prefix>` with no whitespace or zone.
  IPv4 requires exactly four decimal octets `0`–`255` and prefix `0`–`32`;
  IPv6 requires 1–4 hex-digit groups, at most one `::` (exactly 8 groups
  without it, fewer than 8 with it), and prefix `0`–`128`. Malformed entries
  fail chart rendering. A catch-all is prefix length `0` for either family
  (any `<addr>/0`, not only `0.0.0.0/0`/`::/0`): catch-all entries are
  refused outright in `publicCIDRs` and `agentCIDRs`, and in `allowedCIDRs`
  unless `networkPolicy.egress.allowAny: true`.
- **Boolean validation:** `networkPolicy.enabled`,
  `networkPolicy.ingress.internalSameNamespace`, `networkPolicy.egress.dns`,
  and `networkPolicy.egress.allowAny` must be YAML booleans; strings such as
  `"true"` fail chart rendering.
- **Ingress port `8081`** is rendered only when at least one of
  `networkPolicy.ingress.publicAllowFrom`, `.publicCIDRs`, or
  `.inClusterAllowFrom` is non-empty (defaults: the `istio-system` namespace
  selector plus same-namespace Console and Studio pods). Clearing all three
  renders no public ingress rule, so port `8081` denies all sources.
- **Ingress port `9443`** admits same-namespace pods when
  `networkPolicy.ingress.internalSameNamespace` is `true` (default), plus
  `internalAllowFrom` peers and `agentCIDRs`.
- **Egress on `allowedPorts`** is rendered only when
  `networkPolicy.egress.allowedCIDRs` or `.allowedPeers` is non-empty, or when
  `networkPolicy.egress.allowAny: true` opts into the unrestricted
  any-destination rule. `allowAny: true` takes precedence over explicit
  CIDRs/peers (CIDR entries are still validated, but catch-all is accepted
  and no CIDR rules are rendered). With `allowAny: false`, catch-all
  `allowedCIDRs` entries fail rendering.
- **`networkPolicy.egress.allowedPeers`** is a trusted raw
  `NetworkPolicyPeer` list (namespaceSelector/podSelector/ipBlock YAML)
  passed through verbatim into the egress rule's `to` list. It is **not**
  CIDR-validated — `ipBlock` CIDRs placed here bypass CIDR checking; use
  `allowedCIDRs` for validated CIDR entries.
- `networkPolicy.ingress.extra` and `networkPolicy.egress.extra` accept raw
  NetworkPolicy rule YAML and are rendered as-is (default `[]`).

Example pinned egress destinations:

```yaml
networkPolicy:
  egress:
    allowedCIDRs:
      - 10.0.0.0/8        # in-cluster Service/pod range
      - 203.0.113.10/32   # external IdP/webhook destination
    allowedPeers:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: weftplane-system
```

The public listener (default port `8081`) serves the REST surface plus
`/healthz`, `/readyz`, and `/metrics`; the internal listener (default
`9443`) serves the ConnectRPC + agent hub.

## Required secrets

Production installs stage credentials as Secret references (never plain
values):

| Secret | Values key | Purpose |
|---|---|---|
| `weftplane-core-db` (default name) | `database.existingSecret` / `database.secretKey` | Postgres DSN (`DATABASE_URL`), required |
| `weftplane-core-signing` (default name) | `signing.existingSecret` / `signing.pemKey`, `signing.kidKey` | ES256 access-token signing key + key id. Required for production; setting `signing.existingSecret=""` makes Core generate an ephemeral dev-only key |
| `weftplane-core-tls` (any name) | `tls.existingSecret` | mTLS server cert/key plus the client CA for the internal listener. Required for in-cluster installs; unset = plaintext internal listener (dev only; Core fails fast in-cluster) |
| `weftplane-core-webhook` (chart-generated by default) | `webhook.secret.existingSecret` / `webhook.secret.key` | AES-256-GCM key material encrypting stored webhook secrets. With `webhook.secret.generate=true` (default) the chart keeps a stable `<fullname>-webhook` Secret (`lookup`/`randAlphaNum`, `resource-policy: keep`) shared across replicas and restarts. Set `existingSecret` to BYO; disabling both fails chart rendering (no ephemeral per-process key). Core also fails startup when `CORE_WEBHOOK_SECRET_KEY` is empty |
| `weftplane-core-drain` (chart-generated by default) | `drain.existingSecret` / `drain.key` | Shared bearer token authenticating `POST /internal/drain` (`X-Weftplane-Drain-Token`). With `drain.generate=true` (default) the chart keeps a stable `<fullname>-drain` Secret; disabling both while `preStopDrain.enabled=true` fails chart rendering |
| anchor sink token (optional) | `audit.sinkToken.existingSecret` / `audit.sinkToken.key` | Bearer token for the §6.8 append-only audit anchor sink (`CORE_AUDIT_ANCHOR_SINK_TOKEN`) |
| bootstrap secret (auto-minted) | `bootstrap.existingSecret` (optional BYO) | First-run admin token (§7.5 of the design) |

On a fresh install Core mints a single-use, 24-hour bootstrap admin token and
writes the plaintext only to the `weftplane-core-bootstrap` Secret in its own
namespace — never to logs or events. Retrieve it with:

```sh
kubectl get secret weftplane-core-bootstrap -n <namespace> -o jsonpath='{.data.token}' | base64 -d
```

Alternatively stage your own token via `bootstrap.existingSecret`
(`secretKeyRef` semantics; same single-use burn behavior).

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `2` | Deployment replicas when `autoscaling.enabled=false` |
| `terminationGracePeriodSeconds` | `30` | Grace period for preStop drain and GOAWAY shutdown |
| `preStopDrain.enabled` | `true` | Render the `preStop` exec hook running `/weftplane-core drain` (readiness fails and first caller blocks for the clamped drain delay) |
| `drain.existingSecret` / `.key` / `.generate` | `""` / `token` / `true` | Drain token source; `generate=true` keeps a stable `<fullname>-drain` Secret. Disabling both while `preStopDrain.enabled=true` fails rendering |
| `autoscaling.enabled` | `true` | Create an HPA over the Deployment |
| `autoscaling.minReplicas` / `.maxReplicas` | `2` / `5` | HPA replica bounds |
| `autoscaling.targetCPUUtilizationPercentage` | `70` | CPU utilization target |
| `autoscaling.targetHubConnectedAgents` | `""` | Optional average `core_hub_connected_agents` custom-metric target |
| `podDisruptionBudget.enabled` / `.minAvailable` | `true` / `1` | PDB guarding voluntary disruptions |
| `networkPolicy.enabled` | `true` | Render default-deny NetworkPolicy with explicit allowlists (must be a real boolean; a null or non-boolean value fails the render); `false` omits it and skips CIDR/opt-in validation (cluster-wide policy escape hatch) |
| `networkPolicy.ingress.publicAllowFrom` / `.publicCIDRs` | `istio-system` namespaceSelector / `[]` | Peers/CIDRs allowed to reach port `8081`; default admits only the Istio ingress gateway namespace (override for other controllers or add CIDRs for direct node/load-balancer traffic). `publicCIDRs` are strictly validated (`<ip>/<prefix>`) and catch-all (`/0`) entries are refused. If this list, `publicCIDRs`, and `inClusterAllowFrom` are all empty, no public ingress rule renders |
| `networkPolicy.ingress.inClusterAllowFrom` | Console and Studio podSelectors | Extra in-cluster NetworkPolicyPeers admitted to port `8081` alongside `publicAllowFrom`/`publicCIDRs`; defaults to same-namespace pods labelled `app.kubernetes.io/name: console` and `app.kubernetes.io/name: studio` (use specific selectors, never an empty `podSelector: {}`) |
| `networkPolicy.ingress.internalSameNamespace` | `true` | Allow same-namespace pods to reach port `9443` (must be a YAML boolean) |
| `networkPolicy.ingress.internalAllowFrom` / `.agentCIDRs` / `.extra` | `[]` | Extra internal-port peers/CIDRs/rules (agent TLS passthrough, node CIDRs). `agentCIDRs` are strictly validated (`<ip>/<prefix>`) and catch-all (`/0`) entries are refused. `extra` accepts raw NetworkPolicyIngressRule YAML |
| `networkPolicy.egress.dns` | `true` | DNS egress to `kube-system` (port 53 UDP/TCP) (must be a YAML boolean) |
| `networkPolicy.egress.allowedPorts` | `[443,5432,6443,8080,9443]` | TCP ports eligible for egress: 443 HTTPS, 5432 Postgres, 6443 Kubernetes API post-DNAT, 8080 Registry HTTP, 9443 internal spokes. Rendered only with explicit destinations (`allowedCIDRs`/`allowedPeers`) or `allowAny: true` |
| `networkPolicy.egress.allowedCIDRs` | `[]` | Explicit destination CIDR strings for `allowedPorts` (e.g. `10.0.0.0/8`, `2001:db8::/32`), strictly validated (`<ip>/<prefix>`, no whitespace/zone; IPv4 octets 0–255 prefix 0–32; IPv6 hex groups with at most one `::`, prefix 0–128). Empty renders no destination rule; catch-all (prefix length 0, any `<addr>/0`) is refused unless `allowAny: true` |
| `networkPolicy.egress.allowedPeers` | `[]` | Trusted raw `NetworkPolicyPeer` entries (namespace/pod selectors or `ipBlock`) passed through verbatim for `allowedPorts`; **not** CIDR-validated (use `allowedCIDRs` for validated CIDR entries). Empty renders no destination rule |
| `networkPolicy.egress.allowAny` | `false` | Explicit boolean opt-in: render an unrestricted (any-destination) rule on `allowedPorts`. Takes precedence over `allowedCIDRs`/`allowedPeers` and permits catch-all `allowedCIDRs`; strings such as `"true"` fail rendering |
| `networkPolicy.egress.extra` | `[]` | Raw NetworkPolicyEgressRule YAML entries rendered as-is |
| `image.repository` | `ghcr.io/weftplane/weftplane-core` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag; ignored when `image.digest` is set |
| `image.digest` | `""` | Optional immutable digest pin (`sha256:<64 lowercase hex>`). When set the image renders as `repository@digest` and overrides `image.tag`; malformed values fail chart rendering |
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
| `rbac.create` | `true` | Create the ServiceAccount plus the ClusterRole (gateway CR CRUD; VWC watch; AgentFleet get/list/watch plus patch for Core-mediated abort), bootstrap Role, and sandbox Role. Disable only for dev runs without a cluster: CR endpoints then degrade to explicit 503s, and an in-cluster fresh install rejects boot unless `bootstrap.existingSecret` stages `WEFT_BOOTSTRAP_TOKEN` (auto-mint has no Secret-write RBAC) |
| `config.registryURL` | `""` | Registry spoke endpoint. Required for in-cluster installs (startup fails without it); empty disables the artifact proxy |
| `config.gateURL` | `""` | Gate **admission** endpoint (`:9443`, not its ops port). Unset/unreachable = the advisory pre-check records unavailable and proceeds |
| `config.fleetURL` | `""` | Fleet internal endpoint; arms the desired-state projector + status fan-in relay. Unset = relay disabled |
| `config.fleetNamespace` | `weftplane-system` | Namespace holding AgentFleet CRs read/aborted by the workspace fleet REST routes (`CORE_FLEET_NAMESPACE`). AgentReleases live in `wp-*` project namespaces; AgentFleets here reference an outside release via Fleet's opaque `weftplane.io/release-namespace=<project namespace>` annotation (absent → AgentFleet namespace; invalid DNS-1123 label → Fleet fails closed and removes the marker), and Fleet mirrors that marker onto the AgentFleet metadata annotation `weftplane.io/workspace` in this namespace. Core preserves `weftplane.io/release-namespace` opaquely and does not create AgentFleets or patch them for placement/routing (only the key-scoped abort annotation `agents.weftplane.io/fleet-abort` via `POST .../fleets/{name}:abort`, preserving existing annotations); deploy rejects non-empty `target.cluster` with `422 validation-failed` (create the AgentFleet separately) |
| `config.consoleURL` | `""` | Console origin used to build `/link?slt=…` deep-link URLs (`CORE_CONSOLE_URL`); unset omits `url` from the mint response |
| `config.linkIssuer` | `https://core.weftplane.internal` | `iss` claim on minted deep-link tokens (`CORE_LINK_ISSUER`); must match Console's `WFP_LINK_ISSUER` |
| `config.hubEndpoint` | `""` | Hub endpoint advertised to agents (`CORE_HUB_ENDPOINT`) |
| `config.idpIssuer` / `config.idpAudience` | `""` / `weftplane-core` | OIDC relying-party config; empty leaves ID-token exchange disabled (bootstrap/API-token auth still work) |
| `config.policyEnforced` | `""` | Set `"false"` to bypass the policy-enforcement gate (standalone mode; the watcher still probes) |
| `config.trustedProxyHops` | `0` | Number of trusted proxies for client-IP derivation (auth rate-limit buckets) |
| `config.corsAllowOrigins` | `[]` | Explicit CORS origin allow-list (`CORE_CORS_ALLOW_ORIGINS`) |
| `config.logSourceMode` | `direct` | Log streaming source mode (`direct` or `proxy`) |
| `config.publishTimeout` / `config.webhookPollInterval` / `config.drainDelay` | `""` | Go-duration timing overrides (empty = code defaults) |
| `config.webhookEgressProxyURL` / `config.webhookDestinationAllowlist` | `""` / `[]` | §5.6 enterprise webhook egress proxy and destination allowlist |
| `config.auditAnchorSinkURL` / `config.auditVerifyTailInterval` / `config.auditVerifyFullInterval` | `""` | §6.8 anchor sink and verifier intervals |
| `config.workspaceFinalizeInterval` | `""` | §5.5 workspace-delete finalizer interval (default `1h`) |
| `config.featureFlags` | `{}` | Optional `/v1/whoami` feature-flag overrides |
| `config.rateLimit.*PerMinute` / `*.Burst` | `""` | Optional §7.4 per-pod rate-limit overrides (both values required to take effect) |
| `webhook.secret.existingSecret` / `.key` / `.generate` | `""` / `secretKey` / `true` | Secret carrying the webhook secret-encryption key (`CORE_WEBHOOK_SECRET_KEY`); generate keeps a stable `<fullname>-webhook` Secret. Disabling both fails rendering; Core also fails startup if the env var is empty |
| `audit.sinkToken.existingSecret` / `.key` | `""` / `token` | Secret carrying the anchor sink bearer token |
| `database.existingSecret` / `database.secretKey` | `weftplane-core-db` / `url` | Postgres DSN source |
| `bootstrap.existingSecret` / `bootstrap.secretKey` | `""` / `token` | BYO first-run admin token (Secret reference only) |
| `signing.existingSecret` / `signing.pemKey` / `signing.kidKey` | `weftplane-core-signing` / `pem` / `kid` | Access-token signing key; empty forces ephemeral dev key |
| `sandbox.systemNamespace` | `weftplane-system` | Namespace for the sandbox Role/RoleBinding. Core hardcodes `weftplane-system` (`kube.SandboxSystemNamespace`) for SandboxRun and run-lease Secret writes, so keep this at `weftplane-system` |
| `extraEnvSecrets` | `[]` | Additional Secrets exploded as env vars (e.g. rotation-overlap verification keys `CORE_VERIFY_PEM_<kid>`, Fleet relay client certs, `CORE_AGENT_CA_CERT/KEY`) |

See [`docs/design-core.md`](../docs/design-core.md) for the full design:
token lifetimes, mTLS identity model, bootstrap flow, and the policy
pre-check/enforcement split, plus [`docs/runbooks.md`](../docs/runbooks.md)
for operational runbooks.
