package gin_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

type recorder struct {
	err    error
	events []identityauth.AuditEvent
	mu     sync.Mutex
}

func (r *recorder) RecordAudit(_ context.Context, e identityauth.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)

	return r.err
}

func (r *recorder) only(t *testing.T) identityauth.AuditEvent {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) != 1 {
		t.Fatalf("recorded %d events, want 1: %+v", len(r.events), r.events)
	}

	return r.events[0]
}

func run(
	t *testing.T,
	rec identityauth.AuditRecorder,
	h gin.HandlerFunc,
	setup func(*gin.Context),
) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.POST("/x", func(c *gin.Context) {
		if setup != nil {
			setup(c)
		}
		c.Next()
	}, identitygin.Audit(rec, "test.action"), h)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/x", http.NoBody)
	req.RemoteAddr = "203.0.113.7:4000"
	req.Header.Set("User-Agent", "probe/1")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)

	return w
}

func TestAuditOutcomeFollowsTheStatus(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		want   identityauth.AuditOutcome
		status int
	}{
		{identityauth.AuditSuccess, http.StatusOK},
		{identityauth.AuditSuccess, http.StatusNoContent},
		{identityauth.AuditFailure, http.StatusUnauthorized},
		{identityauth.AuditFailure, http.StatusUnprocessableEntity},
		{identityauth.AuditFailure, http.StatusTooManyRequests},
		{identityauth.AuditDenied, http.StatusForbidden},
		{identityauth.AuditError, http.StatusInternalServerError},
	} {
		rec := &recorder{}
		run(t, rec, func(c *gin.Context) { c.Status(tc.status) }, nil)
		if got := rec.only(t).Outcome; got != tc.want {
			t.Errorf("status %d = %q, want %q", tc.status, got, tc.want)
		}
	}
}

func TestAuditRecordsWhoWhatAndWhere(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	run(t, rec, func(c *gin.Context) {
		identitygin.SetAuditActor(c, "user-1")
		identitygin.SetAuditTarget(c, "user-2")
		identitygin.SetAuditDetail(c, "role", "member")
		c.Status(http.StatusCreated)
	}, nil)

	e := rec.only(t)
	if e.Action != "test.action" || e.ActorID != "user-1" || e.TargetID != "user-2" {
		t.Errorf("event = %+v", e)
	}
	if e.IP != "203.0.113.7" || e.UserAgent != "probe/1" || e.Detail["role"] != "member" {
		t.Errorf("event = %+v", e)
	}
}

func TestAuditActorFallsBackToTheClaims(t *testing.T) {
	t.Parallel()

	rec := &recorder{}
	run(t, rec, func(c *gin.Context) { c.Status(http.StatusOK) }, func(c *gin.Context) {
		identitygin.SetClaimsForTest(c, identityauth.Claims{UserID: "from-claims"})
	})
	if got := rec.only(t).ActorID; got != "from-claims" {
		t.Errorf("actor = %q, want the claims' user", got)
	}
}

func TestAuditFailureToRecordNeverFailsTheRequest(t *testing.T) {
	t.Parallel()

	w := run(t, &recorder{err: errors.New("store down")}, func(c *gin.Context) { c.Status(http.StatusOK) }, nil)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want the handler's 200", w.Code)
	}
}

func TestAuditNilRecorderIsANoOp(t *testing.T) {
	t.Parallel()

	w := run(t, nil, func(c *gin.Context) { c.Status(http.StatusAccepted) }, nil)
	if w.Code != http.StatusAccepted {
		t.Errorf("status = %d, want 202", w.Code)
	}
}

func TestAuditSettersOutsideAnAuditedRouteAreHarmless(t *testing.T) {
	t.Parallel()

	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	identitygin.SetAuditActor(c, "u")
	identitygin.SetAuditTarget(c, "t")
	identitygin.SetAuditDetail(c, "k", "v") // must not panic
}
