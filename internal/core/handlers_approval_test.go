package core

// C6 proxy handler tests (design-gate §5.6): the stub ApprovalService
// records the X-Weftplane-Actor-Id it was handed — the minting pin proves
// the actor is derived from the authenticated session's mapped k8s
// principal, never a client-supplied header; tenancy, role and refusal
// surfaces are pinned against the real pg-backed RBAC.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/weftplane/weftplane-core/internal/gatev1"
	"github.com/weftplane/weftplane-core/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-core/internal/rbac"
	"github.com/weftplane/weftplane-core/internal/spoke"
	"github.com/weftplane/weftplane-core/internal/store"
)

const (
	mintedAlpha = "k8s:alpha-principal"
	mintedBeta  = "k8s:beta-principal"
	spoofedID   = "k8s:evil-impersonator"
	c6Approval  = "01920000-0000-7000-8000-00000000c6a1"
)

// stubGate implements ApprovalServiceHandler, recording the forwarded
// actor header per procedure (the minting pin observes it here exactly
// as Gate's admission layer would).
type stubGate struct {
	mu      sync.Mutex
	actors  map[string][]string
	list    *gatev1.ListApprovalsRequest
	decide  *gatev1.DecideApprovalRequest
	gets    int
	decides int
	lists   int
	// call-time fixture state: set after the Server exists (handlers run
	// against it, so post-construction mutation is visible).
	approval *gatev1.Approval
	listRes  *gatev1.ListApprovalsResponse
	err      error
}

func (s *stubGate) record(proc, actor string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actors[proc] = append(s.actors[proc], actor)
}

func (s *stubGate) sawActor(proc string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.actors[proc]
}

func (s *stubGate) ListApprovals(_ context.Context, req *connect.Request[gatev1.ListApprovalsRequest]) (*connect.Response[gatev1.ListApprovalsResponse], error) {
	s.record("list", req.Header().Get(spoke.HeaderActorID))
	s.mu.Lock()
	s.list = req.Msg
	s.lists++
	s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return connect.NewResponse(s.listRes), nil
}

func (s *stubGate) GetApproval(_ context.Context, req *connect.Request[gatev1.GetApprovalRequest]) (*connect.Response[gatev1.Approval], error) {
	s.record("get", req.Header().Get(spoke.HeaderActorID))
	s.mu.Lock()
	s.gets++
	ap := s.approval
	s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return connect.NewResponse(ap), nil
}

func (s *stubGate) DecideApproval(_ context.Context, req *connect.Request[gatev1.DecideApprovalRequest]) (*connect.Response[gatev1.Approval], error) {
	s.record("decide", req.Header().Get(spoke.HeaderActorID))
	s.mu.Lock()
	s.decides++
	s.decide = req.Msg
	s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return connect.NewResponse(s.approval), nil
}

func newStubGate(t *testing.T, st *stubGate) *spoke.Approvals {
	t.Helper()
	path, handler := gatev1connect.NewApprovalServiceHandler(st)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	cl, err := spoke.NewApprovals(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// approvalFixture seeds a pg-backed world: an approver user with two k8s
// mappings in ws1 (no binding in ws2), and a Server whose approvals
// client is the stub.
type approvalFixture struct {
	s      *Server
	st     *store.Store
	stub   *stubGate
	userID string
	saID   string
	ws1    store.Workspace
	ws2    store.Workspace
}

func newApprovalFixture(t *testing.T) *approvalFixture {
	t.Helper()
	st := f4Store(t)
	ctx := context.Background()

	f := &approvalFixture{st: st, stub: &stubGate{actors: map[string][]string{}}, userID: store.UUIDv7(), saID: store.UUIDv7()}
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.users (id, issuer, subject, status) values ($1::uuid, $2, $3, 'active')`,
		f.userID, "https://c6.test", "c6-user-"+f.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.k8s_identity_mappings (cluster_name, k8s_principal, principal_id, created_by)
		 values ($1, $2, $3::uuid, $3::uuid), ($1, $4, $3::uuid, $3::uuid)`,
		uniqueName("c6-cluster"), mintedAlpha, f.userID, mintedBeta); err != nil {
		t.Fatal(err)
	}

	var audit1, audit2 store.AuditEntry
	ws1, err := st.CreateWorkspace(ctx, uniqueName("c6-ws"), "C6 one", "user", f.userID, "req_c6", nil, nil, &audit1)
	if err != nil {
		t.Fatalf("create ws1: %v", err)
	}
	ws2, err := st.CreateWorkspace(ctx, uniqueName("c6-other"), "C6 two", "user", f.userID, "req_c6", nil, nil, &audit2)
	if err != nil {
		t.Fatalf("create ws2: %v", err)
	}
	f.ws1, f.ws2 = ws1, ws2
	if _, err := st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid, $2::uuid, 'workspace', 'approver', 'user', $3::uuid, $3::uuid)`,
		store.UUIDv7(), ws1.ID, f.userID); err != nil {
		t.Fatalf("create binding: %v", err)
	}
	if err := st.BumpRBACVersion(ctx); err != nil {
		t.Fatalf("bump rbac version: %v", err)
	}

	f.s = &Server{
		st:        st,
		idem:      st,
		bindings:  rbac.NewSnapshotCache(st, time.Second),
		approvals: newStubGate(t, f.stub),
	}
	return f
}

func (f *approvalFixture) snapshot() *structpb.Value {
	return structpb.NewStringValue(`{"apiVersion":"weftplane.io/v1","spec":{"replicas":2}}`)
}

func (f *approvalFixture) approvalIn(ws store.Workspace) *gatev1.Approval {
	return &gatev1.Approval{
		Id:                c6Approval,
		Workspace:         string(ws.ID),
		Status:            "pending",
		RequiredApprovers: []*gatev1.ApproverRef{{Type: "user", Id: mintedAlpha}},
		SnapshottedObject: f.snapshot(),
	}
}

func approvalDecideRequest(f *approvalFixture, id, decision string) *http.Request {
	body, _ := json.Marshal(map[string]string{"decision": decision, "note": "c6 note"})
	r := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+id+"/decision", strings.NewReader(string(body)))
	r.SetPathValue("approvalId", id)
	// The spoofed header rides the inbound request the way a malicious
	// verified-peer caller would send it; minting must ignore it.
	r.Header.Set(spoke.HeaderActorID, spoofedID)
	return r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: f.userID}))
}

func approvalListRequest(f *approvalFixture, query string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/approvals"+query, nil)
	return r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: f.userID}))
}

// TestApprovalDecideMintsSessionActor is the security pin: the outbound
// actor is the session principal's mapped k8s principal (ref-preferred),
// the spoofed inbound header never crosses the proxy, and the decide
// object is the server-side snapshot.
func TestApprovalDecideMintsSessionActor(t *testing.T) {
	f := newApprovalFixture(t)
	f.stub.approval = f.approvalIn(f.ws1)

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, approvalDecideRequest(f, c6Approval, "approve"))

	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	saw := f.stub.sawActor("decide")
	if len(saw) != 1 || saw[0] != mintedAlpha {
		t.Fatalf("stub saw actors %v, want exactly [%s]", saw, mintedAlpha)
	}
	for _, s := range f.stub.sawActor("get") {
		if s == spoofedID {
			t.Error("spoofed header reached the pre-fetch")
		}
	}
	if f.stub.decide == nil || f.stub.decide.Decision != "approve" || f.stub.decide.Note != "c6 note" {
		t.Errorf("decide request = %+v", f.stub.decide)
	}
	if f.stub.decide.GetApprovalId() != c6Approval {
		t.Errorf("decide approval id %q", f.stub.decide.GetApprovalId())
	}
	// The object is the approval's own snapshot, fetched server-side.
	if f.stub.decide.GetObject().GetStringValue() != f.snapshot().GetStringValue() {
		t.Errorf("decide object %v, want the snapshotted object", f.stub.decide.GetObject())
	}
}

// TestApprovalDecideRefusalSurfacesVerbatim: §5.6 invariants arrive as
// FailedPrecondition and surface 409 approval-refused with the refusal
// verbatim (the CLI renders it per design-cli §6.7).
func TestApprovalDecideRefusalSurfacesVerbatim(t *testing.T) {
	f := newApprovalFixture(t)
	f.stub.approval = f.approvalIn(f.ws1)
	refusal := "superseded: a later apply voided this approval"
	f.stub.err = connect.NewError(connect.CodeFailedPrecondition, errors.New(refusal))

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, approvalDecideRequest(f, c6Approval, "approve"))

	if w.Code != http.StatusConflict {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.Type, "approval-refused") || !strings.Contains(out.Detail, refusal) {
		t.Errorf("problem = %+v, want approval-refused with the refusal verbatim", out)
	}
}

// TestApprovalDecideCrossWorkspaceRefused: an approver in ws1 cannot
// decide an approval bound to ws2 — core's tenancy anchors on the
// approval's workspace before any decide is forwarded.
func TestApprovalDecideCrossWorkspaceRefused(t *testing.T) {
	f := newApprovalFixture(t)
	f.stub.approval = f.approvalIn(f.ws2)

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, approvalDecideRequest(f, c6Approval, "approve"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if f.stub.decides != 0 {
		t.Error("decide forwarded despite the tenancy denial")
	}
}

// TestApprovalDecideServiceAccountRefused: SAs never decide
// — refused before any gate call, belt-and-braces over the RBAC layer.
func TestApprovalDecideServiceAccountRefused(t *testing.T) {
	f := newApprovalFixture(t)
	f.stub.approval = f.approvalIn(f.ws1)
	r := approvalDecideRequest(f, c6Approval, "approve")
	r = r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectServiceAccount, ID: f.saID}))

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if f.stub.gets != 0 || f.stub.decides != 0 {
		t.Error("gate called for a service-account decide")
	}
}

// TestApprovalDecideUnmappedIdentityRefused: a session user with no k8s
// mapping cannot mint a principal Gate would resolve — fail closed with
// identity-unmapped, nothing forwarded.
func TestApprovalDecideUnmappedIdentityRefused(t *testing.T) {
	f := newApprovalFixture(t)
	f.stub.approval = f.approvalIn(f.ws1)
	// A second approver user in ws1 with no identity mappings at all.
	uid := store.UUIDv7()
	if _, err := f.st.Pool.Exec(context.Background(),
		`insert into iam.users (id, issuer, subject, status) values ($1::uuid, $2, $3, 'active')`,
		uid, "https://c6.test", "c6-unmapped-"+uid); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool.Exec(context.Background(),
		`insert into iam.role_bindings (id, workspace_id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid, $2::uuid, 'workspace', 'approver', 'user', $3::uuid, $3::uuid)`,
		store.UUIDv7(), f.ws1.ID, uid); err != nil {
		t.Fatal(err)
	}
	if err := f.st.BumpRBACVersion(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.userID = uid

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, approvalDecideRequest(f, c6Approval, "approve"))

	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.Type, "identity-unmapped") {
		t.Errorf("problem type %q, want identity-unmapped", out.Type)
	}
	if f.stub.decides != 0 {
		t.Error("decide forwarded for an unmapped identity")
	}
}

// TestApprovalDecidePlatformBoundApproval: a platform-scoped approver
// decides a workspace-less approval — the §5.6 empty-workspace path
// authorizes platform bindings only (S4's demo cast exercises it).
func TestApprovalDecidePlatformBoundApproval(t *testing.T) {
	f := newApprovalFixture(t)
	ap := f.approvalIn(f.ws1)
	ap.Workspace = ""
	f.stub.approval = ap

	uid := store.UUIDv7()
	ctx := context.Background()
	if _, err := f.st.Pool.Exec(ctx,
		`insert into iam.users (id, issuer, subject, status) values ($1::uuid, $2, $3, 'active')`,
		uid, "https://c6.test", "c6-platform-"+uid); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool.Exec(ctx,
		`insert into iam.k8s_identity_mappings (cluster_name, k8s_principal, principal_id, created_by)
		 values ($1, $2, $3::uuid, $3::uuid)`, uniqueName("c6-platform-cluster"), "k8s:platform-approver", uid); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool.Exec(ctx,
		`insert into iam.role_bindings (id, scope, role_name, subject_type, subject_id, created_by)
		 values ($1::uuid, 'platform', 'approver', 'user', $2::uuid, $2::uuid)`,
		store.UUIDv7(), uid); err != nil {
		t.Fatal(err)
	}
	if err := f.st.BumpRBACVersion(ctx); err != nil {
		t.Fatal(err)
	}
	f.userID = uid

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, approvalDecideRequest(f, c6Approval, "approve"))

	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if saw := f.stub.sawActor("decide"); len(saw) != 1 || saw[0] != "k8s:platform-approver" {
		t.Errorf("stub saw actors %v, want exactly [k8s:platform-approver]", saw)
	}
}

// TestApprovalDecideBadBody: non-approve/deny decisions never reach Gate.
func TestApprovalDecideBadBody(t *testing.T) {
	f := newApprovalFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+c6Approval+"/decision",
		strings.NewReader(`{"decision":"allow","note":"x"}`))
	r.SetPathValue("approvalId", c6Approval)
	r = r.WithContext(context.WithValue(r.Context(), principalKey{},
		Principal{Type: rbac.SubjectUser, ID: f.userID}))

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if f.stub.gets != 0 {
		t.Error("gate pre-fetched for an invalid decision body")
	}
}

// TestApprovalListForcesResolvedWorkspace: the forwarded list is scoped
// to the resolved workspace's UUID (C2-proxy pattern) and an ambiguous
// multi-workspace call without ?workspace= is refused client-side.
func TestApprovalListForcesResolvedWorkspace(t *testing.T) {
	f := newApprovalFixture(t)
	f.stub.listRes = &gatev1.ListApprovalsResponse{}

	w := httptest.NewRecorder()
	f.s.handleApprovalList(w, approvalListRequest(f, "?workspace="+f.ws1.Name))

	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if f.stub.list == nil || f.stub.list.GetWorkspace() != string(f.ws1.ID) {
		t.Errorf("forwarded workspace %v, want the resolved UUID", f.stub.list)
	}

	// Two workspaces exist; without ?workspace= the route refuses rather
	// than guessing (resolveProxyWorkspace) — exactly one forward total.
	w2 := httptest.NewRecorder()
	f.s.handleApprovalList(w2, approvalListRequest(f, ""))
	if w2.Code != http.StatusUnprocessableEntity {
		t.Errorf("ambiguous list status %d, want 422 workspace-required", w2.Code)
	}
	if f.stub.lists != 1 {
		t.Errorf("stub saw %d lists, want 1", f.stub.lists)
	}
}

// TestApprovalProxyWithoutClient: no Gate URL configured → the explicit
// 503 degradation, never a silent pass.
func TestApprovalProxyWithoutClient(t *testing.T) {
	f := newApprovalFixture(t)
	f.s.approvals = nil

	w := httptest.NewRecorder()
	f.s.handleApprovalDecide(w, approvalDecideRequest(f, c6Approval, "approve"))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}

	w2 := httptest.NewRecorder()
	f.s.handleApprovalList(w2, approvalListRequest(f, ""))
	if w2.Code != http.StatusServiceUnavailable {
		t.Fatalf("list status %d: %s", w2.Code, w2.Body.String())
	}
}

// TestApprovalListPaginationRoundTrip is the contract-suite audit gap:
// page_token crosses the proxy untouched, page_size clamps to the §5.6
// [1,100] bound (the int32-overflow kill), and Gate's nextPageToken
// renders in the protojson body the CLI pages on.
func TestApprovalListPaginationRoundTrip(t *testing.T) {
	f := newApprovalFixture(t)
	ap := f.approvalIn(f.ws1)
	ap.ExpiresAt = timestamppb.New(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	f.stub.listRes = &gatev1.ListApprovalsResponse{
		Approvals:     []*gatev1.Approval{ap},
		NextPageToken: "tok-next-1",
	}

	w := httptest.NewRecorder()
	f.s.handleApprovalList(w, approvalListRequest(f, "?workspace="+f.ws1.Name+"&page_size=500&page_token=tok-prev-1"))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if f.stub.list.GetPageToken() != "tok-prev-1" {
		t.Errorf("forwarded page_token %q, want tok-prev-1", f.stub.list.GetPageToken())
	}
	if f.stub.list.GetPageSize() != 100 {
		t.Errorf("forwarded page_size %d, want clamped 100", f.stub.list.GetPageSize())
	}

	var body struct {
		Approvals []struct {
			ExpiresAt string `json:"expiresAt"`
		} `json:"approvals"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("protojson body: %v", err)
	}
	if body.NextPageToken != "tok-next-1" {
		t.Errorf("rendered nextPageToken %q, want tok-next-1", body.NextPageToken)
	}
	// §6.7 renders an expiry countdown from this field: it must cross the
	// relay verbatim (protojson camelCase RFC3339), never dropped.
	if len(body.Approvals) != 1 || body.Approvals[0].ExpiresAt != "2026-12-20T00:00:00Z" {
		t.Errorf("rendered approvals %+v, want one with expiresAt 2026-12-20T00:00:00Z", body.Approvals)
	}
}
