package gatev1_test

// C6 wire-contract tripwire (design-gate.md §5.6): the approval proto is
// vendored byte-identical from weftplane-gate (canonical home, frozen at
// d165410) — field numbers and the reserved decide slots are FROZEN at v1,
// so any accidental renumbering (or an unpinned addition) must fail CI
// before it can fork the contract this proxy rides on.

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/weftplane/weftplane-core/internal/gatev1"
	"github.com/weftplane/weftplane-core/internal/gatev1/gatev1connect"
)

func fieldNumber(t *testing.T, msg protoreflect.ProtoMessage, name string) protoreflect.FieldNumber {
	t.Helper()
	f := msg.ProtoReflect().Descriptor().Fields().ByName(protoreflect.Name(name))
	if f == nil {
		t.Fatalf("field %q missing from %s", name, msg.ProtoReflect().Descriptor().FullName())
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
		if got := fieldNumber(t, msg, name); got != num {
			t.Errorf("%s.%s = %d, want %d", md.FullName(), name, got, num)
		}
	}
}

func TestC6WireContractFrozen(t *testing.T) {
	if got := gatev1connect.ApprovalServiceName; got != "weftplane.gate.v1.ApprovalService" {
		t.Errorf("service name %q, want weftplane.gate.v1.ApprovalService", got)
	}
	for _, proc := range []string{
		gatev1connect.ApprovalServiceListApprovalsProcedure,
		gatev1connect.ApprovalServiceGetApprovalProcedure,
		gatev1connect.ApprovalServiceDecideApprovalProcedure,
	} {
		if len(proc) == 0 || proc[0] != '/' {
			t.Errorf("procedure %q is not a Connect path", proc)
		}
	}
	// The ExpireApprovals sweeper is internal to Gate (§5.6) — the frozen
	// file carries neither the RPC nor its messages.
	if n := (&gatev1.Approval{}).ProtoReflect().Descriptor().ParentFile().Services().Len(); n != 1 {
		t.Errorf("file carries %d services, want exactly ApprovalService", n)
	}
	for _, banned := range []string{"ExpireApprovalsRequest", "ExpireApprovalsResponse"} {
		if md := (&gatev1.Approval{}).ProtoReflect().Descriptor().ParentFile().Messages().ByName(protoreflect.Name(banned)); md != nil {
			t.Errorf("frozen file defines %s — the Expire surface was dropped at v1", banned)
		}
	}
	pinFields(t, (&gatev1.ApproverRef{}), map[string]protoreflect.FieldNumber{
		"type": 1, "id": 2,
	})
	pinFields(t, (&gatev1.DecisionRecord{}), map[string]protoreflect.FieldNumber{
		"by": 1, "at": 2, "decision": 3, "note": 4, "via_groups": 5,
	})
	pinFields(t, (&gatev1.Approval{}), map[string]protoreflect.FieldNumber{
		"id": 1, "decision_id": 2, "change_digest": 3, "subject_kind": 4,
		"subject_ns": 5, "subject_name": 6, "workspace": 19,
		"requested_by": 7, "required_approvers": 8, "approvals_required": 9,
		"status": 10, "expires_at": 11, "decided_by": 12, "decided_at": 13,
		"note": 14, "void_reason": 15, "decisions": 16, "created_at": 17,
		"snapshotted_object": 18,
	})
	pinFields(t, (&gatev1.ListApprovalsRequest{}), map[string]protoreflect.FieldNumber{
		"status": 1, "workspace": 2, "subject": 3, "page_size": 4, "page_token": 5,
	})
	pinFields(t, (&gatev1.Subject{}), map[string]protoreflect.FieldNumber{
		"kind": 1, "ns": 2, "name": 3,
	})
	pinFields(t, (&gatev1.ListApprovalsResponse{}), map[string]protoreflect.FieldNumber{
		"approvals": 1, "next_page_token": 2,
	})
	pinFields(t, (&gatev1.GetApprovalRequest{}), map[string]protoreflect.FieldNumber{
		"id": 1,
	})
	// Fields 2/3 are RESERVED: a wire principal or client digest would let
	// any 9443 caller decide as another principal or void any approval
	// Re-adding them must fail this pin.
	pinFields(t, (&gatev1.DecideApprovalRequest{}), map[string]protoreflect.FieldNumber{
		"approval_id": 1, "decision": 4, "note": 5, "object": 6,
	})
}
