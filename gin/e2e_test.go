package gin_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"

	identitygin "go.ralva.dev/identity/gin"
)

// auditLog is an in-memory identityauth.AuditRecorder.
type auditLog struct {
	events []identityauth.AuditEvent
	mu     sync.Mutex
}

// e2eKit is a real identity service over the in-memory stores, behind the real
// routes and middleware of this module.
type e2eKit struct {
	*identitytest.Service
	engine     *gin.Engine
	audit      *auditLog
	adminID    string
	customerID string
}

func (r *auditLog) RecordAudit(_ context.Context, e identityauth.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)

	return nil
}

func (r *auditLog) byAction(action string) []identityauth.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []identityauth.AuditEvent
	for _, e := range r.events {
		if e.Action == action {
			out = append(out, e)
		}
	}

	return out
}

func newE2EKit(t *testing.T, cfg identity.Config) *e2eKit {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	svc := identitytest.NewTestService(t, identitytest.WithConfig(cfg))
	k := &e2eKit{Service: svc, audit: &auditLog{}, engine: gin.New()}

	admin := svc.CreateUser(t, "admin@example.com")
	k.adminID = admin.ID
	k.customerID = svc.CreateUser(t, "customer@example.com").ID
	role, err := svc.CreateRole(ctx, string(identity.DefaultAdminRole), "Administrator", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.AssignRoleToUser(ctx, admin.ID, role.ID, ""); err != nil {
		t.Fatal(err)
	}

	// An agent who may impersonate but is not an administrator.
	svc.CreateUser(t, "agent@example.com")

	quiet := identitygin.WithLogger(slog.New(slog.DiscardHandler))
	opts := []identitygin.Option{quiet}
	cookies := identitygin.Cookies{AccessTTL: 900, RefreshTTL: 3600}
	auth := identitygin.RequireAuth(svc.Service, quiet)
	sameOrigin, err := identitygin.RequireSameOrigin(identitygin.SameOriginConfig{}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	audit := func(action string) gin.HandlerFunc { return identitygin.Audit(k.audit, action) }

	imp := identitygin.ImpersonationRoutes{Service: svc.Service, Cookies: cookies, Options: opts}
	passkey := identitygin.PasskeyLoginRoutes{Service: svc.Service, Cookies: cookies, Options: opts}
	passkeys := identitygin.PasskeyRoutes{Enrollment: svc.Service, Management: svc.Service, Options: opts}
	mail := identitygin.EmailChangeRoutes{Service: svc.Service, Cookies: cookies, Options: opts}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(
		imp.RegisterStart(
			k.engine.Group("", auth, identitygin.RequireSession(quiet), sameOrigin, audit("admin.impersonate.start")),
		),
	)
	must(imp.RegisterEnd(k.engine.Group("", auth, sameOrigin, audit("admin.impersonate.end"))))
	must(
		mail.RegisterRequest(
			k.engine.Group("", auth, identitygin.RequireSession(quiet), sameOrigin, audit("user.email.change")),
		),
	)
	must(mail.RegisterConfirm(k.engine.Group("", sameOrigin)))
	must(passkey.Register(k.engine.Group("", sameOrigin)))
	must(passkeys.Register(
		k.engine.Group("", auth, identitygin.RequireSession(quiet), identitygin.RejectImpersonation(quiet), sameOrigin),
	))

	k.engine.GET("/api/me", auth, audit("user.me"), func(c *gin.Context) {
		claims, _ := identitygin.Claims(c)
		c.JSON(http.StatusOK, gin.H{"user_id": claims.UserID, "actor": claims.Actor})
	})
	k.engine.POST("/api/password", auth, identitygin.RequireSession(quiet), identitygin.RejectImpersonation(quiet),
		func(c *gin.Context) { c.Status(http.StatusNoContent) })

	return k
}

// call sends a same-origin request with the access cookie, when given.
func (k *e2eKit) call(t *testing.T, method, path, accessToken, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if accessToken != "" {
		req.AddCookie(&http.Cookie{Name: identitygin.AccessCookieName, Value: accessToken})
	}
	w := httptest.NewRecorder()
	k.engine.ServeHTTP(w, req)

	return w
}

func (k *e2eKit) login(t *testing.T, addr string) string {
	t.Helper()

	return k.LoginAs(t, addr).Pair.Access
}

// accessCookie returns the access cookie a response set, or nil.
func accessCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == identitygin.AccessCookieName {
			return c
		}
	}

	return nil
}

func TestE2E_EmailChange(t *testing.T) {
	t.Parallel()
	k := newE2EKit(t, identity.Config{})
	access := k.login(t, "customer@example.com")

	if w := k.call(
		t,
		http.MethodPost,
		"/email-change",
		access,
		`{"new_email":"not-an-email"}`,
	); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid address: %d, want 422", w.Code)
	}
	if w := k.call(t, http.MethodPost, "/email-change", access, `{}`); w.Code != http.StatusBadRequest {
		t.Errorf("empty body: %d, want 400", w.Code)
	}
	if w := k.call(
		t,
		http.MethodPost,
		"/email-change",
		"",
		`{"new_email":"new@example.com"}`,
	); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d, want 401", w.Code)
	}
	k.Mailer.Reset()

	if w := k.call(
		t,
		http.MethodPost,
		"/email-change",
		access,
		`{"new_email":"new@example.com"}`,
	); w.Code != http.StatusAccepted {
		t.Fatalf("request: %d %s", w.Code, w.Body)
	}
	sent := k.Mailer.Sent()
	if len(sent) != 2 || !strings.Contains(sent[0].To[0].String(), "customer@example.com") ||
		!strings.Contains(sent[1].To[0].String(), "new@example.com") {
		t.Fatalf("mails = %+v, want the notice to the old address, then the token to the new one", sent)
	}
	token, ok := k.Mailer.LastToken()
	if !ok {
		t.Fatal("no token in the last mail")
	}

	// The address is still the old one until the token is used.
	if u, _ := k.Users.FindByID(t.Context(), k.customerID); u.Email.String() != "customer@example.com" {
		t.Fatalf("email changed before confirmation: %s", u.Email)
	}
	w := k.call(t, http.MethodPost, "/email-change/confirm", "", `{"token":"`+token+`"}`)
	if w.Code != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	if c := accessCookie(w); c == nil || c.MaxAge >= 0 {
		t.Errorf("the confirmation must clear this browser's access cookie: %+v", c)
	}
	if u, _ := k.Users.FindByID(t.Context(), k.customerID); u.Email.String() != "new@example.com" {
		t.Errorf("email = %s, want new@example.com", u.Email)
	}
	if w = k.call(t, http.MethodGet, "/api/me", access, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("the old session after the change: %d, want 401 (every session ends)", w.Code)
	}
	if w = k.call(
		t,
		http.MethodPost,
		"/email-change/confirm",
		"",
		`{"token":"`+token+`"}`,
	); w.Code != http.StatusUnauthorized {
		t.Errorf("a used token: %d, want 401", w.Code)
	}
	if _, err := k.Login(t.Context(), "new@example.com", k.Password, identityauth.DeviceInfo{}); err != nil {
		t.Errorf("sign-in with the new address: %v", err)
	}
	// Three requests reached Audit (the anonymous one stopped at RequireAuth): the
	// two rejected inputs and the accepted one.
	if got := k.audit.byAction("user.email.change"); len(got) != 3 || got[0].Outcome != identityauth.AuditFailure ||
		got[2].Outcome != identityauth.AuditSuccess || got[2].ActorID != k.customerID {
		t.Errorf("audit = %+v", got)
	}
}

func TestE2E_EmailChangeNeedsAFreshSession(t *testing.T) {
	t.Parallel()
	// The bubble's clock is virtual: the session grows stale without the test waiting.
	synctest.Test(t, func(t *testing.T) {
		k := newE2EKit(t, identity.Config{FreshSessionAge: 15 * time.Minute})
		access := k.login(t, "customer@example.com")
		k.Mailer.Reset()

		fresh := k.call(t, http.MethodPost, "/email-change", access, `{"new_email":"new@example.com"}`)
		if fresh.Code != http.StatusAccepted {
			t.Fatalf("fresh session: %d %s, want 202", fresh.Code, fresh.Body)
		}
		k.Mailer.Reset()

		time.Sleep(time.Hour) // virtual: the session is now older than FreshSessionAge
		access = k.login(t, "customer@example.com")
		time.Sleep(20 * time.Minute)

		w := k.call(t, http.MethodPost, "/email-change", access, `{"new_email":"newer@example.com"}`)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("stale session: %d %s, want 401", w.Code, w.Body)
		}
		if k.Mailer.Len() != 0 {
			t.Error("a stale request must send no mail, not even the notice")
		}
		if u, _ := k.Users.FindByID(
			t.Context(),
			k.customerID,
		); u.PendingEmail == nil ||
			*u.PendingEmail != "new@example.com" {
			t.Errorf("a stale request changed the pending address: %v", u.PendingEmail)
		}
	})
}

func TestE2E_Impersonation(t *testing.T) {
	t.Parallel()
	k := newE2EKit(t, identity.Config{})
	agent := k.login(t, "agent@example.com")
	start := `{"user_id":"` + k.customerID + `","reason":"ticket 42"}`

	// Starting: the token replaces the access cookie and acts as the customer.
	w := k.call(t, http.MethodPost, "/impersonate", agent, start)
	if w.Code != http.StatusOK {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	cookie := accessCookie(w)
	if cookie == nil || cookie.MaxAge <= 0 || cookie.Value == "" || cookie.Value == agent || !cookie.HttpOnly {
		t.Fatalf("access cookie = %+v, want a new HttpOnly impersonation token", cookie)
	}
	if strings.Contains(w.Body.String(), cookie.Value) {
		t.Error("the token must travel in the cookie, not the body")
	}
	imp := cookie.Value

	me := k.call(t, http.MethodGet, "/api/me", imp, "")
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), `"user_id":"`+k.customerID+`"`) ||
		!strings.Contains(me.Body.String(), `"actor":"`+agentID(t, k)+`"`) {
		t.Errorf("/api/me under the token: %d %s, want the customer, acting for the agent", me.Code, me.Body)
	}

	// Everything that changes how the user signs in refuses it.
	if r := k.call(t, http.MethodPost, "/api/password", imp, ""); r.Code != http.StatusForbidden {
		t.Errorf("password route under impersonation: %d, want 403 (RejectImpersonation)", r.Code)
	}
	if r := k.call(t, http.MethodPost, "/api/password", agent, ""); r.Code != http.StatusNoContent {
		t.Errorf("password route as the agent: %d, want 204", r.Code)
	}
	if r := k.call(
		t,
		http.MethodPost,
		"/email-change",
		imp,
		`{"new_email":"evil@example.com"}`,
	); r.Code != http.StatusForbidden {
		t.Errorf("email change under impersonation: %d, want 403 (RequireFresh)", r.Code)
	}
	if r := k.call(
		t,
		http.MethodPost,
		"/impersonate",
		imp,
		`{"user_id":"`+k.adminID+`"}`,
	); r.Code != http.StatusForbidden {
		t.Errorf("impersonating again: %d, want 403", r.Code)
	}

	// The audit trail names the agent for what was done under the token.
	var seen bool
	for _, e := range k.audit.byAction("user.me") {
		if e.ActorID == agentID(t, k) && e.Detail["impersonating"] == k.customerID {
			seen = true
		}
	}
	if !seen {
		t.Errorf(
			"audit of /api/me = %+v, want the agent as actor and the customer in the detail",
			k.audit.byAction("user.me"),
		)
	}
	if got := k.audit.byAction("admin.impersonate.start"); len(got) < 1 || got[0].ActorID != agentID(t, k) ||
		got[0].TargetID != k.customerID || got[0].Detail["reason"] != "ticket 42" || got[0].Outcome != identityauth.AuditSuccess {
		t.Errorf("audit of the start = %+v", got)
	}

	// Ending: the cookie is cleared, the token is dead and the agent's own
	// session is untouched.
	end := k.call(t, http.MethodDelete, "/impersonate", imp, "")
	if end.Code != http.StatusNoContent {
		t.Fatalf("end: %d %s", end.Code, end.Body)
	}
	if c := accessCookie(end); c == nil || c.MaxAge >= 0 {
		t.Errorf("ending must clear the access cookie: %+v", c)
	}
	if r := k.call(t, http.MethodGet, "/api/me", imp, ""); r.Code != http.StatusUnauthorized {
		t.Errorf("the token after ending: %d, want 401", r.Code)
	}
	if r := k.call(t, http.MethodGet, "/api/me", agent, ""); r.Code != http.StatusOK {
		t.Errorf("the agent's own session after ending: %d, want 200", r.Code)
	}
	if got := k.audit.byAction("admin.impersonate.end"); len(got) != 1 || got[0].ActorID != agentID(t, k) ||
		got[0].TargetID != k.customerID {
		t.Errorf("audit of the end = %+v", got)
	}
	// An ordinary session cannot use the end route to sign itself out.
	if r := k.call(t, http.MethodDelete, "/impersonate", agent, ""); r.Code != http.StatusConflict {
		t.Errorf("end with an ordinary session: %d, want 409", r.Code)
	}
}

func TestE2E_ImpersonationRefusals(t *testing.T) {
	t.Parallel()
	k := newE2EKit(t, identity.Config{})
	agent := k.login(t, "agent@example.com")
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"an administrator": {`{"user_id":"` + k.adminID + `"}`, http.StatusForbidden},
		"oneself":          {`{"user_id":"` + agentID(t, k) + `"}`, http.StatusForbidden},
		"an unknown user":  {`{"user_id":"no-such-user"}`, http.StatusNotFound},
		"no user":          {`{}`, http.StatusBadRequest},
		"unknown field":    {`{"user_id":"x","admin":true}`, http.StatusBadRequest},
	} {
		w := k.call(t, http.MethodPost, "/impersonate", agent, tc.body)
		if w.Code != tc.want || accessCookie(w) != nil {
			t.Errorf("%s: %d (cookie %v), want %d and no cookie", name, w.Code, accessCookie(w), tc.want)
		}
	}
	if w := k.call(
		t,
		http.MethodPost,
		"/impersonate",
		"",
		`{"user_id":"`+k.customerID+`"}`,
	); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d, want 401", w.Code)
	}
}

// agentID is the id of the agent user, found by signing them in.
func agentID(t *testing.T, k *e2eKit) string {
	t.Helper()
	claims, err := k.ValidateAccessToken(t.Context(), k.LoginAs(t, "agent@example.com").Pair.Access)
	if err != nil {
		t.Fatal(err)
	}

	return claims.UserID
}

func TestE2E_PasskeyLogin(t *testing.T) {
	t.Parallel()
	k := newE2EKit(t, identity.Config{})
	ctx := t.Context()

	// Enroll a passkey for the customer straight on the service.
	options, ceremony, err := k.BeginWebAuthnRegistration(ctx, k.customerID)
	if err != nil {
		t.Fatal(err)
	}
	pk := identitytest.NewPasskey(t)
	attestation, err := pk.Register(options)
	if err != nil {
		t.Fatal(err)
	}
	if err = k.FinishWebAuthnRegistrationFor(ctx, k.customerID, ceremony, attestation); err != nil {
		t.Fatal(err)
	}

	begin := k.call(t, http.MethodPost, "/passkey/login", "", "")
	if begin.Code != http.StatusOK || begin.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("begin: %d %s", begin.Code, begin.Body)
	}
	var started struct {
		Options  json.RawMessage `json:"options"`
		Ceremony json.RawMessage `json:"ceremony"`
	}
	if err = json.Unmarshal(begin.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(started.Options), "allowCredentials") {
		t.Errorf("a usernameless login must name no allowed credential: %s", started.Options)
	}
	assertion, err := pk.Assert(started.Options)
	if err != nil {
		t.Fatal(err)
	}
	finishBody := `{"ceremony":` + string(started.Ceremony) + `,"credential":` + string(assertion) + `}`

	w := k.call(t, http.MethodPost, "/passkey/login/finish", "", finishBody)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"`+k.customerID+`"`) {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	access := accessCookie(w)
	if access == nil || access.Value == "" || !access.HttpOnly {
		t.Fatalf("access cookie = %+v", access)
	}
	if me := k.call(t, http.MethodGet, "/api/me", access.Value, ""); me.Code != http.StatusOK ||
		!strings.Contains(me.Body.String(), k.customerID) {
		t.Errorf("/api/me with the passkey session: %d %s", me.Code, me.Body)
	}

	// The ceremony cannot be used twice.
	if w = k.call(t, http.MethodPost, "/passkey/login/finish", "", finishBody); w.Code != http.StatusUnauthorized ||
		accessCookie(w) != nil {
		t.Errorf("replayed ceremony: %d (cookie %v), want 401 and no cookie", w.Code, accessCookie(w))
	}
	for name, body := range map[string]string{
		"empty":         ``,
		"no credential": `{"ceremony":` + string(started.Ceremony) + `}`,
		"unknown field": `{"credential":{},"admin":true}`,
	} {
		if w = k.call(t, http.MethodPost, "/passkey/login/finish", "", body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, w.Code)
		}
	}
	if w = k.call(
		t,
		http.MethodPost,
		"/passkey/login/finish",
		"",
		`{"ceremony":{"id":"wa-login:nope"},"credential":{}}`,
	); w.Code != http.StatusUnauthorized {
		t.Errorf("unknown ceremony: %d, want 401", w.Code)
	}
}
