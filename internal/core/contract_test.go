package core

// C1 contract conformance (plan-platform §7 spirit): every route the
// Server registers must exist in api/openapi.yaml with a matching method —
// the implementation may not exceed the contract (forward tripwire) — and
// every path the spec documents must be registered or explicitly deferred
// (reverse tripwire): a documented-but-unroutable path fails at the
// registry exactly like an undocumented route.

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// specRouteAliases bridges the documented ops Go's ServeMux cannot
// express verbatim: a wildcard may not share a segment with a literal
// suffix, so `POST /v1/clusters/{name}:rotate-token` and
// `POST /v1/workspaces/{workspace}/fleets/{name}:abort` are registered as
// single-segment patterns and the handlers split the action suffix. Both
// tripwires consult this map so the aliases are the only permitted
// spelling differences.
var specRouteAliases = map[string]string{
	"POST /v1/clusters/{name}:rotate-token":               "POST /v1/clusters/{clusterAction}",
	"POST /v1/workspaces/{workspace}/fleets/{name}:abort": "POST /v1/workspaces/{workspace}/fleets/{fleetAction}",
}

func TestRoutesConformToOpenAPI(t *testing.T) {
	doc, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatalf("openapi.yaml unreadable: %v", err)
	}
	var spec struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := yaml.Unmarshal(doc, &spec); err != nil {
		t.Fatalf("openapi.yaml parse: %v", err)
	}
	specRoutes := map[string]bool{}
	for p, item := range spec.Paths {
		for m := range item {
			if _, ok := map[string]bool{"get": true, "post": true, "patch": true, "put": true, "delete": true}[m]; ok {
				specRoutes[strings.ToUpper(m)+" "+p] = true
			}
		}
	}

	rec := &recordingMux{}
	(&Server{}).routes(rec)
	if len(rec.patterns) == 0 {
		t.Fatal("no routes registered — wiring broke")
	}
	for _, pat := range rec.patterns {
		if specRoutes[pat] {
			continue
		}
		aliased := false
		for specOp, routeOp := range specRouteAliases {
			if routeOp == pat && specRoutes[specOp] {
				aliased = true
				break
			}
		}
		if !aliased {
			t.Errorf("route %q is not in api/openapi.yaml (method+path)", pat)
		}
	}
}

// recordingMux captures the patterns routes() registers.
type recordingMux struct {
	patterns []string
}

func (r *recordingMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	r.patterns = append(r.patterns, pattern)
}

// deferredSpecOps records spec METHOD+path pairs documented but not yet
// routed via routes(), with the milestone that owns them. Accounting is
// method-level: a path registered for GET but documented POST+GET is
// drift the forward tripwire would catch, and this one must too. The
// healthz/readyz/jwks trio is permanent — registered on the public mux,
// outside routes().
var deferredSpecOps = map[string]string{
	"GET /healthz":               "public-mux ops surface (server.go), outside routes()",
	"GET /readyz":                "public-mux ops surface (server.go), outside routes()",
	"GET /.well-known/jwks.json": "public-mux ops surface (server.go), outside routes()",
}

// TestOpenAPIPathsAllRegistered is the reverse tripwire: every method+
// path the spec documents must be registered by routes() or recorded in
// deferredSpecOps with a reason — a spec op that silently grows no route
// is the same contract drift as the forward direction.
func TestOpenAPIPathsAllRegistered(t *testing.T) {
	doc, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatalf("openapi.yaml unreadable: %v", err)
	}
	var spec struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := yaml.Unmarshal(doc, &spec); err != nil {
		t.Fatalf("openapi.yaml parse: %v", err)
	}

	rec := &recordingMux{}
	(&Server{}).routes(rec)
	if len(rec.patterns) == 0 {
		t.Fatal("no routes registered — wiring broke")
	}
	routed := map[string]bool{}
	for _, pat := range rec.patterns {
		routed[pat] = true
	}
	for path, item := range spec.Paths {
		if !strings.HasPrefix(path, "/") {
			continue // x- extensions at the paths level
		}
		for m := range item {
			if _, ok := map[string]bool{"get": true, "post": true, "patch": true, "put": true, "delete": true}[m]; !ok {
				continue // parameters, summaries, x- extensions
			}
			op := strings.ToUpper(m) + " " + path
			if routed[op] || routed[specRouteAliases[op]] {
				continue
			}
			if reason, ok := deferredSpecOps[op]; ok {
				if reason == "" {
					t.Errorf("spec op %q deferred with an empty reason", op)
				}
				continue
			}
			t.Errorf("spec op %q is neither registered nor deferred — register it or record it in deferredSpecOps", op)
		}
	}
}
