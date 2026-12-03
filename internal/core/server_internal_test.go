package core

// Listener split (§3.3): the internal service rides the :9443 mTLS
// listener only — the public surface must not route weftplane.core.v1
// procedures, and the internal handler must.

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/weftplane/weftplane-core/internal/hub"
	hubv1connect "github.com/weftplane/weftplane-core/internal/hub/hubv1/hubv1connect"
)

func TestInternalServiceNotOnPublicSurface(t *testing.T) {
	s := &Server{hub: hub.New(nil, nil)}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, hubv1connect.InternalServiceResolveIdentityProcedure, nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("public surface routed the internal procedure: status %d", w.Code)
	}

	w = httptest.NewRecorder()
	s.InternalHandler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, hubv1connect.InternalServiceResolveIdentityProcedure, nil))
	if w.Code == http.StatusNotFound {
		t.Fatal("internal handler does not route the procedure")
	}
}
