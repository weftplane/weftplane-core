// Package metrics holds Core's operational metrics (design-core §5.2 ops
// surface). Keep the set explicit: a metric lands here when the design
// names it.
package metrics

import "github.com/prometheus/client_golang/prometheus"

// PolicyAdmissionPresent is §7.9's core_policy_admission_present: 1 while
// Gate's validating webhook is registered and answering, 0 otherwise.
var PolicyAdmissionPresent = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "core_policy_admission_present",
	Help: "Gate validating webhook (failurePolicy=Fail) is registered and answering (§7.9)",
})

func init() {
	prometheus.MustRegister(PolicyAdmissionPresent)
}
