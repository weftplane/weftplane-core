package core

// §5.2 approval surface (C6 proxy, design-gate §5.6): the inbox list and
// the decision POST relay Gate's ApprovalService over the forwarded-context
// channel. Core-only tenancy: every route authorizes approval.decide
// (§5.2 AP rows — service accounts never match it) against
// the approval's bound workspace before any data moves, and the deciding
// principal is minted server-side from the authenticated session — a
// client-supplied X-Weftplane-Actor-Id is structurally unreachable (the
// outbound request is constructed here, never copied from the inbound
// one). The snapshotted object rides only to callers who passed that
// gate; snapshots carry no secret values (secrets are referenced,
// never embedded).

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/weftplane/weftplane-core/internal/gatev1"
	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

func (s *Server) approvalRoutes(mux routeRegistrar) {
	mux.HandleFunc("GET /v1/approvals", s.authenticated(s.handleApprovalList))
	mux.HandleFunc("POST /v1/approvals/{approvalId}/decision", s.authenticated(s.idempotent(s.handleApprovalDecide)))
}

// gateUnavailable answers the shared 503 when the approvals client is nil
// (dev without a Gate URL) — an explicit degradation, never a silent pass.
func (s *Server) gateUnavailable(w http.ResponseWriter, r *http.Request) bool {
	if s.approvals != nil {
		return false
	}
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "gate-unavailable", Title: "Gate client unavailable",
		Status: http.StatusServiceUnavailable,
	})
	return true
}

// writeProtoJSON emits a proto message as its protojson wire form — the
// §4.1 camelCase contract the CLI and Console render.
func writeProtoJSON(w http.ResponseWriter, r *http.Request, code int, m proto.Message) {
	body, err := protojson.Marshal(m)
	if err != nil {
		internal(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func (s *Server) handleApprovalList(w http.ResponseWriter, r *http.Request) {
	if s.gateUnavailable(w, r) {
		return
	}
	ws, ok := s.resolveProxyWorkspace(w, r)
	if !ok {
		return
	}
	target := rbac.Target{WorkspaceID: ws.ID, Kind: "approval"}
	if !s.authorize(w, r, rbac.ActionApprovalDecide, target) {
		return
	}
	in := &gatev1.ListApprovalsRequest{Workspace: ws.ID}
	q := r.URL.Query()
	in.Status = q.Get("status")
	in.PageToken = q.Get("page_token")
	if v := q.Get("page_size"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			invalidPathParameter(w, r, "page_size")
			return
		}
		if n > 100 { // §5.6 max: also kills the int32-overflow forward
			n = 100
		}
		in.PageSize = int32(n) // #nosec G109, G115 -- n is clamped to [1, 100] above
	}
	if sk, sn, snn := q.Get("subject_kind"), q.Get("subject_ns"), q.Get("subject_name"); sk != "" || sn != "" || snn != "" {
		in.Subject = &gatev1.Subject{Kind: sk, Ns: sn, Name: snn}
	}
	cx := s.spokeContext(r, ws.ID, s.forwardedRole(r, target))
	resp, err := s.approvals.List(r.Context(), cx, in)
	if err != nil {
		s.writeGateError(w, r, err)
		return
	}
	writeProtoJSON(w, r, http.StatusOK, resp)
}

// decideBody is the REST decide contract (design-cli §6.7): decision is
// approve | deny, note carries the reason verbatim to the §5.6 record.
type decideBody struct {
	Decision string `json:"decision"`
	Note     string `json:"note"`
}

func (s *Server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	if s.gateUnavailable(w, r) {
		return
	}
	id := r.PathValue("approvalId")
	if !uuidSegmentRe.MatchString(id) {
		invalidPathParameter(w, r, "approvalId")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyJSON+1))
	if err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Unreadable request body",
			Status: http.StatusBadRequest,
		})
		return
	}
	if len(raw) > maxBodyJSON {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "payload-too-large", Title: "Request body exceeds the cap",
			Status: http.StatusRequestEntityTooLarge,
		})
		return
	}
	var body decideBody
	if err := json.Unmarshal(raw, &body); err != nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Undecodable decision body",
			Status: http.StatusBadRequest,
		})
		return
	}
	if body.Decision != "approve" && body.Decision != "deny" {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "decision must be approve or deny",
			Status: http.StatusBadRequest,
		})
		return
	}
	// Belt-and-braces (the RBAC layer already never
	// matches approval.decide for service accounts): minting needs a
	// mapped human, and only users carry session identity.
	p, _ := principalOf(r)
	if p.Type != rbac.SubjectUser {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "forbidden", Title: "Only human principals may decide approvals",
			Status: http.StatusForbidden,
		})
		return
	}
	// Server-side fetch first: the decide's object and tenancy anchor both
	// come from Gate — the caller names only the id. The pre-tenancy fetch
	// rides a workspace-less context; the authorization below decides
	// visibility.
	cx0 := spoke.Context{ActorType: p.Type, ActorID: p.ID, RequestID: httpx.RequestID(r)}
	ap, err := s.approvals.Get(r.Context(), cx0, &gatev1.GetApprovalRequest{Id: id})
	if err != nil {
		s.writeGateError(w, r, err)
		return
	}
	// Tenancy anchors on the approval's bound workspace (the Core-minted
	// UUID Gate recorded at binding): workspace-scoped callers authorize
	// only within it; an empty workspace matches platform bindings only —
	// fail-visible-to-PA, never a cross-tenant grant.
	target := rbac.Target{WorkspaceID: ap.GetWorkspace(), Kind: "approval"}
	if !s.authorize(w, r, rbac.ActionApprovalDecide, target) {
		return
	}
	// Every bound approval carries a snapshot (the digest's source);
	// deciding object-less would fail Gate's digest comparison anyway —
	// refuse here with the actionable answer (seam pin, scaffold 1b).
	if ap.GetSnapshottedObject() == nil {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "validation-failed", Title: "Approval carries no snapshotted object",
			Status: http.StatusBadRequest,
		})
		return
	}
	actor, ok := s.mintApprovalActor(w, r, p.ID, ap.GetRequiredApprovers())
	if !ok {
		return
	}
	cx := s.spokeContext(r, ap.GetWorkspace(), s.forwardedRole(r, target))
	cx.ActorID = actor
	cx.ActorType = rbac.SubjectUser
	// The decide object is the approval's own snapshot, fetched
	// server-side above: Gate derives the change digest from it (never
	// from the caller), and a moved generation refuses superseded there.
	resp, err := s.approvals.Decide(r.Context(), cx, &gatev1.DecideApprovalRequest{
		ApprovalId: id,
		Decision:   body.Decision,
		Note:       body.Note,
		Object:     ap.GetSnapshottedObject(),
	})
	if err != nil {
		s.writeGateError(w, r, err)
		return
	}
	evWS := ""
	if isUUID(ap.GetWorkspace()) {
		evWS = ap.GetWorkspace()
	}
	decidedAt := ""
	if ts := resp.GetDecidedAt(); ts != nil {
		decidedAt = ts.AsTime().UTC().Format(timeRFC3339)
	}
	s.emitEvent(r.Context(), store.Event{
		Type: store.EventApprovalDecided, Subject: id, WorkspaceID: evWS,
		Data: mustJSON(map[string]any{
			"approvalId": id, "workspaceId": ap.GetWorkspace(),
			"decision": body.Decision, "note": body.Note,
			"actorId": p.ID, "decidedAt": decidedAt,
		}),
	})
	writeProtoJSON(w, r, http.StatusOK, resp)
}

// mintApprovalActor resolves the deciding principal in the only form
// Gate's decide-time identity check re-verifies: the k8s principal the
// caller's identity mapping carries (a core-side UUID never resolves
// there). When the caller holds several mapped forms, a user ref in the
// required set wins — the rule names the principal it expects; otherwise
// the sorted-first mapping mints deterministically and Gate's own
// eligibility verdict answers. Unmapped callers are refused fail-closed.
func (s *Server) mintApprovalActor(w http.ResponseWriter, r *http.Request, userID string, refs []*gatev1.ApproverRef) (string, bool) {
	principals, err := s.st.K8sPrincipalsForUser(r.Context(), userID)
	if err != nil {
		internal(w, r)
		return "", false
	}
	if len(principals) == 0 {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type:   "identity-unmapped",
			Title:  "No k8s identity mapping for the caller",
			Detail: "approvals decide as the principal Gate resolves (iam.k8s_identity_mappings); an admin must create the mapping",
			Status: http.StatusForbidden,
		})
		return "", false
	}
	sort.Strings(principals)
	for _, ref := range refs {
		if ref.GetType() == "user" && slices.Contains(principals, ref.GetId()) {
			return ref.GetId(), true
		}
	}
	return principals[0], true
}

// writeGateError maps the ApprovalService Connect surface onto the REST
// problem conventions: §5.6 invariant refusals arrive as
// FailedPrecondition and surface as 409 with the refusal verbatim (the
// CLI renders it per design-cli §6.7), unknown ids as 404, malformed
// decide bodies as 400, and transport failure as the shared 503.
func (s *Server) writeGateError(w http.ResponseWriter, r *http.Request, err error) {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "gate-unavailable", Title: "Gate did not answer",
			Status: http.StatusServiceUnavailable,
		})
		return
	}
	code, ptype := http.StatusBadGateway, "gate-error"
	var detail string
	switch ce.Code() {
	case connect.CodeNotFound:
		code, ptype = http.StatusNotFound, "not-found"
	case connect.CodeInvalidArgument:
		code, ptype = http.StatusBadRequest, "validation-failed"
	case connect.CodeFailedPrecondition:
		// The §5.6 invariant refusal is the caller-facing text (the CLI
		// renders it verbatim, design-cli §6.7); every other code stays
		// generic — gate internals never reach authenticated callers.
		code, ptype = http.StatusConflict, "approval-refused"
		detail = ce.Message()
	case connect.CodePermissionDenied:
		code, ptype = http.StatusForbidden, "forbidden"
	case connect.CodeInternal:
		code, ptype = http.StatusInternalServerError, "gate-error"
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded:
		code, ptype = http.StatusServiceUnavailable, "gate-unavailable"
	}
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: ptype, Title: "Approval request refused", Detail: detail, Status: code,
	})
}
