// Package metrics holds Core's operational metrics (design-core §5.2 ops
// surface, §9 metrics/alarms). Keep the set explicit: a metric lands here
// when the design names it.
package metrics

import "github.com/prometheus/client_golang/prometheus"

var (
	// PolicyAdmissionPresent is §7.9's core_policy_admission_present: 1 while
	// Gate's validating webhook is registered and answering, 0 otherwise.
	PolicyAdmissionPresent = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "core_policy_admission_present",
		Help: "Gate validating webhook (failurePolicy=Fail) is registered and answering (§7.9)",
	})
	// HubConnectedAgents is the number of currently connected agents (§9).
	HubConnectedAgents = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "core_hub_connected_agents",
		Help: "Connected Weft Agents in the hub connection registry",
	})
	// HubDispatchLagSeconds is the age in seconds of the oldest unacknowledged
	// desired-state revision across connected clusters.
	HubDispatchLagSeconds = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "core_hub_dispatch_lag_seconds",
		Help: "Age in seconds of the oldest unacknowledged desired-state revision",
	})
	// WebhookDeliveryBacklog is the pending webhook delivery count (§9).
	WebhookDeliveryBacklog = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "core_webhook_delivery_backlog",
		Help: "Pending webhook deliveries within the 24h retry window",
	})
	// AuditChainHeadAgeSeconds is the age of the newest audit chain entry.
	AuditChainHeadAgeSeconds = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "core_audit_chain_head_age",
		Help: "Age in seconds of the current audit chain head",
	})
	// AuthzCacheHitRatio is the RBAC snapshot cache hit ratio (0..1).
	AuthzCacheHitRatio = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "core_authz_cache_hit_ratio",
		Help: "RBAC authorization snapshot cache hit ratio",
	})
	// HTTPRequestsTotal and HTTPRequestDurationSeconds are the RED metrics
	// over the public REST surface (§9).
	HTTPRequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "core_http_requests_total",
		Help: "HTTP requests handled by the public listener, by method, route, and status",
	}, []string{"method", "route", "status"})
	HTTPRequestDurationSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "core_http_request_duration_seconds",
		Help:    "HTTP request latency by method, route, and status",
		Buckets: prometheus.DefBuckets,
	}, []string{"method", "route", "status"})
)

func init() {
	prometheus.MustRegister(
		PolicyAdmissionPresent,
		HubConnectedAgents,
		HubDispatchLagSeconds,
		WebhookDeliveryBacklog,
		AuditChainHeadAgeSeconds,
		AuthzCacheHitRatio,
		HTTPRequestsTotal,
		HTTPRequestDurationSeconds,
	)
}
