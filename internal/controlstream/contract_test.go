package controlstream

// C7 wire-contract tripwire (design-fleet.md §5): field numbers, service
// name, and procedure paths are FROZEN at v1 — the fleet side vendors this
// proto byte-identical, so any accidental renumbering (or an unpinned
// addition) must fail CI here before it can fork the contract.

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	v1 "github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1"
	"github.com/weftplane/weftplane-core/internal/controlstream/controlstreamv1/controlstreamv1connect"
)

func fieldNumber(t *testing.T, msg protoreflect.MessageDescriptor, name string) protoreflect.FieldNumber {
	t.Helper()
	f := msg.Fields().ByName(protoreflect.Name(name))
	if f == nil {
		t.Fatalf("field %q missing from %s", name, msg.FullName())
	}
	return f.Number()
}

// pinFields freezes one message's fields and fails on extras: a v1
// addition is allowed but must land here deliberately.
func pinFields(t *testing.T, msg protoreflect.ProtoMessage, want map[string]protoreflect.FieldNumber) {
	t.Helper()
	md := msg.ProtoReflect().Descriptor()
	if got := md.Fields().Len(); got != len(want) {
		t.Errorf("%s has %d fields, tripwire pins %d — extend the pin deliberately", md.FullName(), got, len(want))
	}
	for name, num := range want {
		if got := fieldNumber(t, md, name); got != num {
			t.Errorf("%s.%s = %d, want %d", md.FullName(), name, got, num)
		}
	}
}

func TestC7WireContractFrozen(t *testing.T) {
	pinFields(t, (&v1.StreamFrame{}), map[string]protoreflect.FieldNumber{
		"envelope": 1, "desired_state": 2, "ack": 3, "status": 4,
		"log_chunk": 5, "log_request": 6, "heartbeat": 7,
		"cert_renewal": 8, "goaway": 9, "policy_snapshot": 10, "audit_forward": 11,
	})
	pinFields(t, (&v1.RegisterRequest{}), map[string]protoreflect.FieldNumber{
		"nonce": 1, "agent_version": 2, "capabilities": 3,
		"supported_wefteventversion": 4, "cluster": 5,
	})
	pinFields(t, (&v1.RegisterResponse{}), map[string]protoreflect.FieldNumber{
		"client_cert_pem": 1, "ca_bundle": 2, "hub_config": 3,
		"revision_watermark": 4, "nonce": 5, "client_key_pem": 6,
	})
	pinFields(t, (&v1.DesiredState{}), map[string]protoreflect.FieldNumber{
		"revision": 1, "cluster": 2, "digest_set": 3,
		"signature_ref": 4, "chunks": 5, "manifest_set": 6,
	})
	pinFields(t, (&v1.Chunk{}), map[string]protoreflect.FieldNumber{
		"chunk_index": 1, "chunk_total": 2, "data": 3,
	})
	pinFields(t, (&v1.Ack{}), map[string]protoreflect.FieldNumber{
		"revision": 1, "outcome": 2,
	})
	pinFields(t, (&v1.ConditionSnapshot{}), map[string]protoreflect.FieldNumber{
		"kind": 1, "namespace": 2, "name": 3, "type": 4,
		"status": 5, "reason": 6, "message": 7, "last_transition_time": 8,
	})
	pinFields(t, (&v1.StatusReport{}), map[string]protoreflect.FieldNumber{
		"applied_fleet_revision": 1, "conditions": 2,
		"agent_version": 3, "capabilities_healthy": 4,
	})
	pinFields(t, (&v1.LogRequest{}), map[string]protoreflect.FieldNumber{
		"namespace": 1, "pod": 2, "since": 3, "tail_lines": 4,
	})
	pinFields(t, (&v1.LogChunk{}), map[string]protoreflect.FieldNumber{
		"offset": 1, "data": 2, "more": 3,
	})
	pinFields(t, (&v1.Heartbeat{}), map[string]protoreflect.FieldNumber{
		"state": 1, "cert_expires_in": 2,
	})
	pinFields(t, (&v1.CertRenewal{}), map[string]protoreflect.FieldNumber{
		"client_cert_pem": 1, "ca_bundle_pem": 2, "client_key_pem": 3,
	})
	pinFields(t, (&v1.Goaway{}), map[string]protoreflect.FieldNumber{
		"reason": 1,
	})
	pinFields(t, (&v1.PolicySnapshot{}), map[string]protoreflect.FieldNumber{
		"bundle_hash": 1, "bundle": 2,
	})
	pinFields(t, (&v1.AuditForward{}), map[string]protoreflect.FieldNumber{
		"decision_frame": 1, "bundle_hash": 2,
	})

	if got := controlstreamv1connect.ControlStreamName; got != "weftplane.controlstream.v1.ControlStream" {
		t.Errorf("service name = %q, want frozen v1 name", got)
	}
	if got := controlstreamv1connect.ControlStreamRegisterProcedure; got != "/weftplane.controlstream.v1.ControlStream/Register" {
		t.Errorf("register procedure = %q, want frozen v1 path", got)
	}
	if got := controlstreamv1connect.ControlStreamConnectProcedure; got != "/weftplane.controlstream.v1.ControlStream/Connect" {
		t.Errorf("connect procedure = %q, want frozen v1 path", got)
	}
}
