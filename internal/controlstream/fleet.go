package controlstream

// Fleet relay: the Core→Fleet client dial and the
// StatusSink backed by Fleet's StatusIngest. The generated surface is
// vendored from weftplane-fleet @ da27b31587dc (internal/fleetinternalv1) —
// Fleet serves it on 9443 with the caller pinned to sa/core.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"connectrpc.com/connect"

	v1 "github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1"
	fleetinternalv1 "github.com/weftplane/weftplane-core/internal/fleetinternalv1"
	fleetinternalv1connect "github.com/weftplane/weftplane-core/internal/fleetinternalv1/fleetinternalv1connect"
	"github.com/weftplane/weftplane-core/internal/store"
)

// FleetClient bundles the two internal-API surfaces Core calls: delivery
// pull (projector) and status fan-in (sink).
type FleetClient struct {
	DesiredState fleetinternalv1connect.DesiredStateClient
	StatusIngest fleetinternalv1connect.StatusIngestClient
}

// DialFleet builds the ConnectRPC clients over base (Fleet's 9443 surface)
// and an optional transport; nil keeps Go's default transport (plain or
// system-roots TLS).
func DialFleet(base string, hc *http.Client) *FleetClient {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &FleetClient{
		DesiredState: fleetinternalv1connect.NewDesiredStateClient(hc, base),
		StatusIngest: fleetinternalv1connect.NewStatusIngestClient(hc, base),
	}
}

// FleetStatusSink relays agent condition frames to Fleet's StatusIngest
// — Fleet is the sole writer of AgentFleet.status, so the hub
// never writes the CR itself — it hands the verified frame over. The
// cluster is addressed by name: the agent's cert identity (agent/{uuid})
// resolves to iam.clusters, whose name is the Fleet-registered cluster.
type FleetStatusSink struct {
	st    *store.Store
	fleet fleetinternalv1connect.StatusIngestClient
	log   *slog.Logger
}

// NewFleetStatusSink wires the sink. A nil log defaults to slog.Default().
func NewFleetStatusSink(st *store.Store, fleet fleetinternalv1connect.StatusIngestClient, log *slog.Logger) *FleetStatusSink {
	if log == nil {
		log = slog.Default()
	}
	return &FleetStatusSink{st: st, fleet: fleet, log: log}
}

// ReportStatus satisfies the hub's StatusSink seam (§6.6 step 6). Errors
// are surfaced (the hub warns and drops) — fan-in is best-effort: the
// agent's next status tick re-reports, so a down Fleet loses snapshots,
// not state.
func (s *FleetStatusSink) ReportStatus(ctx context.Context, clusterID string, rep *v1.StatusReport) error {
	c, err := s.st.GetClusterByID(ctx, clusterID)
	if err != nil {
		return fmt.Errorf("fleet relay: resolve cluster: %w", err)
	}
	if _, err := s.fleet.Report(ctx, connect.NewRequest(&fleetinternalv1.StatusReportRequest{
		Cluster: c.Name,
		Report:  rep,
	})); err != nil {
		return fmt.Errorf("fleet relay: status ingest: %w", err)
	}
	return nil
}
