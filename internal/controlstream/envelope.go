package controlstream

// CloudEvents 1.0 envelope helpers (§5.3): every frame carries the
// structured-JSON envelope with the major-only wefteventversion.
// The hub is the sender of hub→agent frames and the validator of
// agent→hub frames.

import (
	"fmt"
	"strings"
	"time"

	"github.com/weftplane/weftplane-core/internal/store"
	"google.golang.org/protobuf/types/known/structpb"
)

// Wefteventversion is the only major v0.x ships (§5.3).
const Wefteventversion = int32(1)

// Hub→agent catalog (§5.4).
const (
	TypeDesiredState   = "io.weftplane.fleet.desired_state"
	TypeAck            = "io.weftplane.fleet.ack"
	TypeAgentStatus    = "io.weftplane.agent.status"
	TypeLogChunk       = "io.weftplane.agent.log_chunk"
	TypeAgentHeartbeat = "io.weftplane.agent.heartbeat"
	TypeCertRenewal    = "io.weftplane.agent.cert_renewal"
	TypePolicySnapshot = "io.weftplane.agent.policy_snapshot"
	TypeAuditForward   = "io.weftplane.agent.audit_forward"
	TypeClusterRevoked = "io.weftplane.cluster.revoked"
	TypeFleetGoaway    = "io.weftplane.fleet.goaway"
	TypeRolloutAborted = "io.weftplane.fleet.rollout_aborted"
)

// agentToHub are the frame types the hub accepts from an agent; anything
// else is refused and audited.
var agentToHub = map[string]bool{
	TypeAck: true, TypeAgentStatus: true, TypeLogChunk: true,
	TypeAgentHeartbeat: true, TypeAuditForward: true,
}

// hubConfig returns the §5.2 hub_config for the agent: endpoints +
// cadences (shape is hub-owned configuration data, not contract-critical).
func hubConfig(endpoint string) (*structpb.Struct, error) {
	return structpb.NewStruct(map[string]any{
		"hub_endpoint":            endpoint,
		"heartbeat_seconds":       15,
		"reconnect_cap_seconds":   5,
		"log_resume_buffer_bytes": 262144,
	})
}

// envelopeFor builds the structured envelope for an outbound frame.
func envelopeFor(typ, source, subject string) (*structpb.Struct, error) {
	return structpb.NewStruct(map[string]any{
		"specversion":      "1.0",
		"type":             typ,
		"wefteventversion": Wefteventversion,
		"source":           source,
		"subject":          subject,
		"id":               store.UUIDv7(),
		"time":             time.Now().UTC().Format(time.RFC3339),
	})
}

// envelopeString reads a required string attribute.
func envelopeString(env *structpb.Struct, key string) string {
	if env == nil {
		return ""
	}
	if v, ok := env.Fields[key]; ok {
		return v.GetStringValue()
	}
	return ""
}

// envelopeVersion reads wefteventversion (0 when absent → refuse).
func envelopeVersion(env *structpb.Struct) int32 {
	if env == nil {
		return 0
	}
	if v, ok := env.Fields["wefteventversion"]; ok {
		return int32(v.GetNumberValue())
	}
	return 0
}

// checkAgentEnvelope validates an agent→hub frame: declared type, major ≤
// supported, and source = /clusters/{cluster} (the agent frames its
// own cluster only). Returns a descriptive refusal on violation.
func checkAgentEnvelope(env *structpb.Struct, cluster string) error {
	typ := envelopeString(env, "type")
	if !agentToHub[typ] {
		return fmt.Errorf("type %q is not an agent→hub frame", typ)
	}
	if v := envelopeVersion(env); v <= 0 || v > Wefteventversion {
		return fmt.Errorf("wefteventversion %d unsupported", v)
	}
	if src := envelopeString(env, "source"); src != "/clusters/"+cluster {
		return fmt.Errorf("source %q does not match authenticated cluster", src)
	}
	return nil
}

// agentSource is the envelope source for an agent's frames.
func agentSource(cluster string) string { return "/clusters/" + cluster }

// fleetSource is the envelope source for hub frames.
func fleetSource() string { return "/fleet" }

// subjectCluster is the resource ref for cluster-scoped hub frames.
func subjectCluster(cluster string) string { return "cluster/" + cluster }

// shortType renders envelope type + source compactly for audit payloads.
func shortType(env *structpb.Struct) string {
	return strings.Join([]string{envelopeString(env, "type"), envelopeString(env, "source")}, " ")
}
