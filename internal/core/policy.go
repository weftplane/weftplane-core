package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/metrics"
)

// §7.9 enforcement-presence self-check: the deploys argument
// rests on Gate's validating webhook (failurePolicy: Fail) being installed.
// Core verifies at startup and every 5 minutes that a VWC covering
// agents.weftplane.io agentreleases with FailurePolicy=Fail is registered
// AND that its endpoint answers. While enforcement is absent, new
// AgentRelease writes refuse with 503 policy-enforcement-absent unless the
// operator set policy.enforced=false explicitly.

// ProbeInterval is the §7.9 re-check period.
const ProbeInterval = 5 * time.Minute

// ErrPolicyAbsent: the policy gate is closed (not an error — a state).
var ErrPolicyAbsent = errors.New("policy enforcement absent")

// PolicyWatch holds the §7.9 state.
type PolicyWatch struct {
	cl         client.Client
	gateProbe  func() error // extra endpoint probe; nil = VWC service dial
	overridden bool         // policy.enforced=false

	enforced atomic.Bool
	lastRun  atomic.Int64 // unix seconds of the last probe
}

// NewPolicyWatch runs the first probe synchronously (the startup check) and
// returns the watcher; the caller launches Run in a goroutine.
func NewPolicyWatch(cl client.Client, gateProbe func() error, enforcedOverride bool) *PolicyWatch {
	pw := &PolicyWatch{cl: cl, gateProbe: gateProbe, overridden: enforcedOverride}
	pw.probe(context.Background())
	return pw
}

// Run re-probes every ProbeInterval until ctx is done.
func (pw *PolicyWatch) Run(ctx context.Context) {
	t := time.NewTicker(ProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pw.probe(ctx)
		}
	}
}

// Enforced reports whether new AgentRelease writes may proceed. An explicit
// policy.enforced=false override always permits (operator's standalone
// choice); otherwise the live probe result decides, failing closed until
// the first successful probe.
func (pw *PolicyWatch) Enforced() bool {
	if pw.overridden {
		return true
	}
	return pw.enforced.Load()
}

// LastProbe is the unix time of the last check (0 = never).
func (pw *PolicyWatch) LastProbe() int64 { return pw.lastRun.Load() }

func (pw *PolicyWatch) probe(ctx context.Context) {
	ok := pw.check(ctx)
	pw.enforced.Store(ok)
	pw.lastRun.Store(time.Now().Unix())
	metrics.PolicyAdmissionPresent.Set(map[bool]float64{true: 1, false: 0}[ok])
}

// check: the VWC rule must cover agentreleases with failurePolicy Fail, and
// (when resolvable) its service must answer a TCP dial; an explicitly
// configured probe stands in for the dial.
func (pw *PolicyWatch) check(ctx context.Context) bool {
	if pw.cl == nil {
		return false
	}
	var list admissionv1.ValidatingWebhookConfigurationList
	if err := pw.cl.List(ctx, &list); err != nil {
		return false
	}
	for i := range list.Items {
		vwc := &list.Items[i]
		if !isGatePolicyWebhook(vwc) {
			continue
		}
		for _, wh := range vwc.Webhooks {
			if wh.FailurePolicy == nil || *wh.FailurePolicy != admissionv1.Fail {
				continue
			}
			if !coversAgentReleases(wh.Rules) {
				continue
			}
			if pw.gateProbe != nil {
				if err := pw.gateProbe(); err != nil {
					continue
				}
				return true
			}
			if svc := wh.ClientConfig.Service; svc != nil {
				if !dialGate(ctx, svc.Namespace, svc.Name, svc.Port) {
					continue
				}
			}
			return true
		}
	}
	return false
}

// isGatePolicyWebhook pins the probe to Gate's VWC (§7.9): the Operator's
// own VWC also covers agents.weftplane.io and must never mask Gate's
// absence in a partial upgrade.
func isGatePolicyWebhook(vwc *admissionv1.ValidatingWebhookConfiguration) bool {
	return vwc.Name == "weftplane-gate-policy.weftplane.io" &&
		vwc.Annotations["weftplane.io/webhook-owner"] == "gate"
}

// coversAgentReleases matches a CREATE/UPDATE rule on
// agents.weftplane.io agentreleases (the deploy admission surface).
func coversAgentReleases(rules []admissionv1.RuleWithOperations) bool {
	for _, r := range rules {
		groups, versions, resources := false, false, false
		for _, g := range r.APIGroups {
			if g == "agents.weftplane.io" {
				groups = true
			}
		}
		for _, v := range r.APIVersions {
			if v == "*" || v == "v1alpha1" {
				versions = true
			}
		}
		for _, res := range r.Resources {
			if res == "*" || res == "agentreleases" {
				resources = true
			}
		}
		for _, op := range r.Operations {
			if op == admissionv1.Create || op == admissionv1.Update || op == admissionv1.OperationAll {
				if groups && versions && resources {
					return true
				}
			}
		}
	}
	return false
}

func dialGate(ctx context.Context, namespace, name string, port *int32) bool {
	p := int32(443)
	if port != nil {
		p = *port
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(
		fmt.Sprintf("%s.%s.svc", name, namespace), fmt.Sprint(p)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// policyGateProblem writes the policy-gate refusal.
func policyGateProblem(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type:   "policy-enforcement-absent",
		Title:  "Gate validating webhook is not enforced; new AgentRelease writes refused (§7.9)",
		Status: http.StatusServiceUnavailable,
	})
}
