package fleetinternalv1_test

// Fleet-internal contract tripwire. The generated code is vendored from
// weftplane-fleet @ da27b31587dc (api/proto/fleetinternal/v1 — the fleet
// side serves this exact surface on 9443; Core cannot import fleet's
// internal/ packages, so a re-usable copy lives here). Regenerate with:
//
//	protoc -I <staging with fleetinternal/v1 + controlstream/v1> \
//	  --go_out --go_opt=paths=source_relative \
//	  --go_opt=Mfleetinternal/v1/fleetinternal.proto=github.com/weftplane/weftplane-core/internal/fleetinternalv1 \
//	  --go_opt=Mcontrolstream/v1/controlstream.proto=github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1 \
//	  --connect-go_out --connect-go_opt=... (same M flag) \
//	  staging/fleetinternal/v1/fleetinternal.proto
//
// and re-diff against the fleet repo. Field numbers, service names, and
// procedure paths are frozen at v1 — any drift must fail here before it
// can fork the Core↔Fleet seam.

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	fleetinternalv1 "github.com/weftplane/weftplane-core/internal/fleetinternalv1"
	fleetinternalv1connect "github.com/weftplane/weftplane-core/internal/fleetinternalv1/fleetinternalv1connect"
)

func fieldNumberOf(t *testing.T, msg protoreflect.MessageDescriptor, name string) protoreflect.FieldNumber {
	t.Helper()
	f := msg.Fields().ByName(protoreflect.Name(name))
	if f == nil {
		t.Fatalf("field %q missing from %s", name, msg.FullName())
	}
	return f.Number()
}

func pin(t *testing.T, msg protoreflect.ProtoMessage, want map[string]protoreflect.FieldNumber) {
	t.Helper()
	md := msg.ProtoReflect().Descriptor()
	if got := md.Fields().Len(); got != len(want) {
		t.Errorf("%s has %d fields, tripwire pins %d — extend the pin deliberately", md.FullName(), got, len(want))
	}
	for name, num := range want {
		if got := fieldNumberOf(t, md, name); got != num {
			t.Errorf("%s.%s = %d, want %d", md.FullName(), name, got, num)
		}
	}
}

func TestFleetInternalContractFrozen(t *testing.T) {
	pin(t, (&fleetinternalv1.GetCurrentRequest{}), map[string]protoreflect.FieldNumber{"cluster": 1})
	pin(t, (&fleetinternalv1.GetCurrentResponse{}), map[string]protoreflect.FieldNumber{
		"revision": 1, "manifest_set": 2, "digest_set": 3, "signature_ref": 4,
	})
	pin(t, (&fleetinternalv1.StatusReportRequest{}), map[string]protoreflect.FieldNumber{"cluster": 1, "report": 2})
	pin(t, (&fleetinternalv1.StatusReportResponse{}), map[string]protoreflect.FieldNumber{})

	if fleetinternalv1connect.DesiredStateGetCurrentProcedure != "/weftplane.fleet.v1.DesiredState/GetCurrent" {
		t.Errorf("GetCurrent procedure = %q", fleetinternalv1connect.DesiredStateGetCurrentProcedure)
	}
	if fleetinternalv1connect.StatusIngestReportProcedure != "/weftplane.fleet.v1.StatusIngest/Report" {
		t.Errorf("Report procedure = %q", fleetinternalv1connect.StatusIngestReportProcedure)
	}
	if fleetinternalv1connect.ClusterRegistryUpdateProcedure != "/weftplane.fleet.v1.ClusterRegistry/Update" {
		t.Errorf("Update procedure = %q", fleetinternalv1connect.ClusterRegistryUpdateProcedure)
	}
}

func TestStatusReportBindsCanonicalControlstream(t *testing.T) {
	// The vendored file must reference Core's canonical controlstream.v1
	// (same module) — a shadowed copy would fork the C7 contract.
	md := (&fleetinternalv1.StatusReportRequest{}).ProtoReflect().Descriptor()
	report := md.Fields().ByName("report").Message()
	if got := report.FullName(); got != "weftplane.controlstream.v1.StatusReport" {
		t.Fatalf("report field binds %q, want %q", got, "weftplane.controlstream.v1.StatusReport")
	}
}
