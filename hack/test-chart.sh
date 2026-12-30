#!/usr/bin/env bash
# Chart render assertions (no cluster access; helm template + helm lint only).
set -euo pipefail
cd "$(dirname "$0")/.."

CHART="${CHART:-chart}"
TMP="$(mktemp "${TMPDIR:-/tmp}/weftplane-core-chart.XXXXXX")"
trap 'rm -f "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
render() { helm template t "$CHART" "$@"; }
assert_contains() {
  local out="$1" pattern="$2" label="$3"
  grep -Eq -- "$pattern" <<<"$out" || fail "$label (missing /$pattern/)"
}
assert_not_contains() {
  local out="$1" pattern="$2" label="$3"
  if grep -Eq -- "$pattern" <<<"$out"; then fail "$label (unexpected /$pattern/)"; fi
}
assert_block() {
  local out="$1" block="$2" pattern="$3" label="$4"
  grep -E -A40 -- "$block" <<<"$out" | grep -Eq -- "$pattern" ||
    fail "$label (/$pattern/ not within 40 lines of $block)"
}
assert_render_fails() {
  local label="$1" pattern="$2"; shift 2
  local err
  if err="$(render "$@" 2>&1 >/dev/null)"; then fail "$label (expected render failure)"; fi
  grep -Eq -- "$pattern" <<<"$err" || fail "$label (missing /$pattern/ in error: $err)"
}

echo "==> helm lint $CHART"
helm lint "$CHART" >/dev/null

echo "==> default render: operational resources"
out="$(render)"
assert_contains "$out" '^kind: ConfigMap$' "ConfigMap must render"
assert_block "$out" '^kind: ConfigMap$' 'name: weftplane-core-config' "ConfigMap name"
for key in CORE_REGISTRY_URL CORE_GATE_URL CORE_FLEET_URL CORE_FLEET_NAMESPACE CORE_CONSOLE_URL \
  CORE_LINK_ISSUER CORE_IDP_ISSUER CORE_IDP_AUDIENCE \
  POLICY_ENFORCED WEFT_TRUSTED_PROXY_HOPS CORE_CORS_ALLOW_ORIGINS CORE_LOG_SOURCE_MODE \
  CORE_PUBLISH_TIMEOUT CORE_WEBHOOK_POLL_INTERVAL CORE_WEBHOOK_EGRESS_PROXY_URL \
  CORE_WEBHOOK_DESTINATION_ALLOWLIST CORE_AUDIT_ANCHOR_SINK_URL \
  CORE_AUDIT_VERIFY_TAIL_INTERVAL CORE_AUDIT_VERIFY_FULL_INTERVAL \
  CORE_WORKSPACE_FINALIZE_INTERVAL CORE_HUB_ENDPOINT CORE_DRAIN_DELAY \
  CORE_RATE_LIMIT_AUTH_PER_MINUTE CORE_RATE_LIMIT_AUTH_BURST \
  CORE_RATE_LIMIT_DEFAULT_PER_MINUTE CORE_RATE_LIMIT_DEFAULT_BURST \
  CORE_RATE_LIMIT_WORKSPACE_WRITES_PER_MINUTE CORE_RATE_LIMIT_WORKSPACE_WRITES_BURST \
  CORE_RATE_LIMIT_WEBHOOKS_PER_MINUTE CORE_RATE_LIMIT_WEBHOOKS_BURST CORE_FEATURE_FLAGS; do
  assert_contains "$out" "^  ${key}: " "ConfigMap key $key"
done
assert_contains "$out" '^  CORE_IDP_AUDIENCE: "weftplane-core"$' "ConfigMap default audience"
assert_contains "$out" '^  CORE_FLEET_NAMESPACE: "weftplane-system"$' "ConfigMap default fleet namespace"
assert_contains "$out" '^  CORE_LINK_ISSUER: "https://core.weftplane.internal"$' "ConfigMap default link issuer"
assert_contains "$out" '^  CORE_CONSOLE_URL: ""$' "ConfigMap default console URL"
assert_contains "$out" '^  WEFT_TRUSTED_PROXY_HOPS: "0"$' "ConfigMap default proxy hops"
assert_contains "$out" '^  CORE_LOG_SOURCE_MODE: "direct"$' "ConfigMap default log source mode"
assert_contains "$out" 'configMapRef:' "Deployment must consume the ConfigMap"
assert_contains "$out" 'name: weftplane-core-config' "Deployment envFrom ConfigMap name"

assert_contains "$out" '^kind: HorizontalPodAutoscaler$' "HPA must render by default"
assert_contains "$out" 'apiVersion: autoscaling/v2$' "HPA apiVersion"
assert_block "$out" '^kind: HorizontalPodAutoscaler$' 'minReplicas: 2' "HPA minReplicas"
assert_block "$out" '^kind: HorizontalPodAutoscaler$' 'maxReplicas: 5' "HPA maxReplicas"
assert_block "$out" '^kind: HorizontalPodAutoscaler$' 'averageUtilization: 70' "HPA CPU target"
assert_not_contains "$out" 'name: core_hub_connected_agents' "HPA hub metric must be opt-in"
assert_not_contains "$out" '^  replicas:' "Deployment replicas must be omitted when HPA is enabled"

assert_contains "$out" '^kind: PodDisruptionBudget$' "PDB must render by default"
assert_block "$out" '^kind: PodDisruptionBudget$' 'minAvailable: 1' "PDB minAvailable"

assert_contains "$out" '^kind: NetworkPolicy$' "NetworkPolicy must render by default"
assert_block "$out" '^kind: NetworkPolicy$' 'policyTypes:' "NetworkPolicy policyTypes"
assert_contains "$out" '^    - Ingress$' "NetworkPolicy ingress type"
assert_contains "$out" '^    - Egress$' "NetworkPolicy egress type"
assert_contains "$out" 'port: 8081' "NetworkPolicy public port"
assert_block "$out" 'port: 8081' 'kubernetes\.io/metadata\.name: istio-system' "NetworkPolicy public allow defaults to ingress gateway peers"
assert_block "$out" 'port: 8081' 'app\.kubernetes\.io/name: console' "NetworkPolicy public port admits Console pods"
assert_block "$out" 'port: 8081' 'app\.kubernetes\.io/name: studio' "NetworkPolicy public port admits Studio pods"
assert_not_contains "$out" '^    - podSelector: \{\}$' "NetworkPolicy public port must not allow all pods by default"
assert_contains "$out" 'port: 9443' "NetworkPolicy internal port"
assert_contains "$out" 'port: 53' "NetworkPolicy DNS egress"
assert_contains "$out" 'port: 443' "NetworkPolicy HTTPS egress"
assert_contains "$out" 'port: 5432' "NetworkPolicy Postgres egress"
assert_block "$out" '^  egress:$' 'port: 6443' "NetworkPolicy Kubernetes API post-DNAT egress"
assert_block "$out" '^  egress:$' 'port: 8080' "NetworkPolicy Registry HTTP egress"

assert_contains "$out" 'terminationGracePeriodSeconds: 30' "termination grace period"
assert_block "$out" 'preStop:' 'exec:' "preStop drain must be exec-based"
assert_block "$out" 'preStop:' '/weftplane-core' "preStop drain command binary"
assert_block "$out" 'preStop:' '- drain' "preStop drain subcommand"
assert_not_contains "$out" 'path: /internal/drain' "preStop must not use unauthenticated HTTP GET drain"
assert_contains "$out" 'terminationGracePeriodSeconds: 30' "deployment grace period"
assert_contains "$out" '^kind: Deployment$' "Deployment must render"

echo "==> stable generated secrets and secret references"
assert_contains "$out" '^kind: Secret$' "generated secrets must render by default"
assert_block "$out" 'name: weftplane-core-webhook' 'secretKey: ' "generated stable webhook Secret key"
assert_block "$out" 'name: weftplane-core-webhook' 'helm\.sh/resource-policy: keep' "generated webhook Secret kept across upgrades"
assert_block "$out" 'name: weftplane-core-drain' 'token: ' "generated stable drain Secret key"
assert_block "$out" 'name: weftplane-core-drain' 'helm\.sh/resource-policy: keep' "generated drain Secret kept across upgrades"
assert_block "$out" 'name: CORE_WEBHOOK_SECRET_KEY' 'name: weftplane-core-webhook' "Deployment consumes generated webhook Secret"
assert_block "$out" 'name: CORE_WEBHOOK_SECRET_KEY' 'key: secretKey' "Deployment webhook generated key"
assert_block "$out" 'name: CORE_DRAIN_TOKEN' 'name: weftplane-core-drain' "Deployment consumes generated drain Secret"
assert_block "$out" 'name: CORE_DRAIN_TOKEN' 'key: token' "Deployment drain generated key"
assert_contains "$out" 'name: weftplane-core-db' "database secret ref"
assert_block "$out" 'name: CORE_SIGNING_PEM' 'name: weftplane-core-signing' "signing secret ref"
assert_block "$out" 'name: CORE_SIGNING_KID' 'key: kid' "signing kid ref"
assert_block "$out" 'name: DATABASE_URL' 'key: url' "database url ref"
assert_contains "$out" 'name: weftplane-core-bootstrap' "bootstrap Role pinned to delivery Secret"
assert_contains "$out" 'namespace: weftplane-system' "sandbox Role namespace"
assert_contains "$out" 'resources: \[sandboxruns\]' "sandbox Role SandboxRun resource"
assert_block "$out" 'resources: \[agentfleets\]' 'verbs: \[get, list, watch, patch\]$' "Core ClusterRole agentfleets verbs (get/list/watch/patch only)"

assert_render_fails "webhook.secret.generate=false without existingSecret must fail fast" \
  'webhook\.secret\.existingSecret is required' --set webhook.secret.generate=false
assert_render_fails "drain.generate=false without existingSecret must fail fast when preStop is enabled" \
  'drain\.existingSecret is required' --set drain.generate=false

out_secrets="$(render \
  --set tls.existingSecret=core-tls \
  --set webhook.secret.existingSecret=webhook-key \
  --set drain.existingSecret=drain-tok \
  --set audit.sinkToken.existingSecret=anchor-sink \
  --set bootstrap.existingSecret=bootstrap-byo \
  --set 'extraEnvSecrets[0]=extra-secret')"
assert_block "$out_secrets" 'name: CORE_TLS_CERT' 'value: /etc/weftplane/tls/tls.crt' "TLS cert path"
assert_block "$out_secrets" 'name: CORE_TLS_KEY' 'value: /etc/weftplane/tls/tls.key' "TLS key path"
assert_block "$out_secrets" 'name: CORE_CLIENT_CA' 'value: /etc/weftplane/tls/ca.crt' "TLS client CA path"
assert_block "$out_secrets" 'name: CORE_WEBHOOK_SECRET_KEY' 'name: webhook-key' "webhook secret ref"
assert_block "$out_secrets" 'name: CORE_WEBHOOK_SECRET_KEY' 'key: secretKey' "webhook existing secret key"
assert_block "$out_secrets" 'name: CORE_DRAIN_TOKEN' 'name: drain-tok' "drain secret ref"
assert_block "$out_secrets" 'name: CORE_DRAIN_TOKEN' 'key: token' "drain existing secret key"
assert_not_contains "$out_secrets" 'name: weftplane-core-webhook' "existingSecret must suppress generated webhook Secret"
assert_not_contains "$out_secrets" 'name: weftplane-core-drain' "existingSecret must suppress generated drain Secret"
assert_block "$out_secrets" 'name: CORE_AUDIT_ANCHOR_SINK_TOKEN' 'name: anchor-sink' "audit sink token ref"
assert_block "$out_secrets" 'name: WEFT_BOOTSTRAP_TOKEN' 'name: bootstrap-byo' "bootstrap secret ref"
assert_block "$out_secrets" 'secretRef:' 'name: extra-secret' "extra env secret ref"

echo "==> config overrides"
out_cfg="$(render \
  --set config.corsAllowOrigins='{https://console.example.com}' \
  --set config.logSourceMode=proxy \
  --set config.trustedProxyHops=1 \
  --set config.featureFlags.alpha=true \
  --set 'config.featureFlags.beta=false' \
  --set config.rateLimit.authPerMinute=120 \
  --set config.rateLimit.authBurst=40 \
  --set 'config.webhookDestinationAllowlist={hooks.example.com}' \
  --set 'config.rateLimit.defaultPerMinute=600' \
  --set 'config.rateLimit.defaultBurst=100')"
assert_contains "$out_cfg" '^  CORE_CORS_ALLOW_ORIGINS: "https://console.example.com"$' "CORS allow-list"
assert_contains "$out_cfg" '^  CORE_LOG_SOURCE_MODE: "proxy"$' "log source mode override"
assert_contains "$out_cfg" '^  WEFT_TRUSTED_PROXY_HOPS: "1"$' "trusted proxy override"
assert_contains "$out_cfg" '^  CORE_FEATURE_FLAGS: "alpha=true,beta=false"$' "feature flags rendering"
assert_contains "$out_cfg" '^  CORE_RATE_LIMIT_AUTH_PER_MINUTE: "120"$' "auth rate override"
assert_contains "$out_cfg" '^  CORE_RATE_LIMIT_AUTH_BURST: "40"$' "auth burst override"
assert_contains "$out_cfg" '^  CORE_RATE_LIMIT_DEFAULT_PER_MINUTE: "600"$' "default rate override"
assert_contains "$out_cfg" '^  CORE_RATE_LIMIT_DEFAULT_BURST: "100"$' "default burst override"
assert_contains "$out_cfg" '^  CORE_WEBHOOK_DESTINATION_ALLOWLIST: "hooks.example.com"$' "webhook allowlist"

echo "==> feature toggles and autoscaling/metric overrides"
out_off="$(render \
  --set autoscaling.enabled=false \
  --set replicaCount=3 \
  --set podDisruptionBudget.enabled=false \
  --set networkPolicy.enabled=false \
  --set preStopDrain.enabled=false \
  --set 'imagePullSecrets[0].name=ghcr-pull')"
assert_contains "$out_off" '^  replicas: 3$' "Deployment replicas when autoscaling disabled"
assert_not_contains "$out_off" '^kind: HorizontalPodAutoscaler$' "HPA disabled"
assert_not_contains "$out_off" '^kind: PodDisruptionBudget$' "PDB disabled"
assert_not_contains "$out_off" '^kind: NetworkPolicy$' "NetworkPolicy disabled"
assert_not_contains "$out_off" 'preStop:' "preStop disabled"
assert_contains "$out_off" '^      imagePullSecrets:$' "imagePullSecrets must be a pod-spec field"
assert_contains "$out_off" '^        - name: ghcr-pull$' "imagePullSecrets entry"

out_custom="$(render --set autoscaling.targetHubConnectedAgents=20 --set autoscaling.maxReplicas=8)"
assert_contains "$out_custom" 'name: core_hub_connected_agents' "HPA hub custom metric"
assert_contains "$out_custom" 'averageValue: "20"' "HPA hub metric target"
assert_block "$out_custom" '^kind: HorizontalPodAutoscaler$' 'maxReplicas: 8' "HPA maxReplicas override"

echo "==> mTLS client identity pin"
out_mtls="$(render --set tls.existingSecret=core-tls)"
assert_block "$out_mtls" 'name: CORE_CLIENT_IDENTITY' 'value: "sa/gate"' "mTLS install must default pin to sa/gate"
out_override="$(render --set tls.existingSecret=core-tls --set tls.clientIdentity=custom-cn)"
assert_block "$out_override" 'name: CORE_CLIENT_IDENTITY' 'value: "custom-cn"' "explicit clientIdentity override"
out_plain="$(render)"
assert_not_contains "$out_plain" 'name: CORE_CLIENT_IDENTITY' "plaintext dev must not render a pin"
out_plain_pin="$(render --set tls.clientIdentity=custom-cn)"
assert_contains "$out_plain_pin" 'name: CORE_CLIENT_IDENTITY' "explicit clientIdentity without mTLS must render"

echo "chart template assertions OK"
