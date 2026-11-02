package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	otp "github.com/pquerna/otp/totp"

	"go.ralvarez.dev/outbox/memory"

	"go.ralvarez.dev/identity/v3"
	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/identitytest"
)

// failingWriter refuses every append.
type failingWriter struct{}

// recordingWriter records what a use case appends, in order.
type recordingWriter struct {
	events []identity.Event
}

// Append implements identity.EventWriter.
func (w *recordingWriter) Append(_ context.Context, events ...identity.Event) error {
	w.events = append(w.events, events...)

	return nil
}

// Append implements identity.EventWriter.
func (failingWriter) Append(context.Context, ...identity.Event) error {
	return errors.New("outbox down")
}

// last returns the most recently appended event.
func (w *recordingWriter) last(t *testing.T) identity.Event {
	t.Helper()

	if len(w.events) == 0 {
		t.Fatal("no events appended")
	}

	return w.events[len(w.events)-1]
}

// newEventService wires the catalog to a recording writer over a pass-through
// transaction, so a test reads the events without leasing them.
func newEventService(t *testing.T) (*identitytest.Service, *recordingWriter) {
	t.Helper()

	writer := &recordingWriter{}
	svc := identitytest.NewTestService(t,
		identitytest.WithTransactor(memory.New()),
		identitytest.WithOptions(identity.WithEvents(writer)),
	)

	return svc, writer
}

func TestRegisterAppendsUserRegistered(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	if err := svc.Register(t.Context(), "new@example.test", identitytest.DefaultPassword, "New User"); err != nil {
		t.Fatalf("register: %v", err)
	}

	event := writer.last(t)
	if event.Type != identity.EventUserRegistered {
		t.Errorf("type = %q, want %q", event.Type, identity.EventUserRegistered)
	}
	if event.AggregateID == "" {
		t.Error("aggregate id is empty")
	}

	var payload struct {
		UserID string `json:"user_id"`
		PoolID string `json:"pool_id"`
		Email  string `json:"email"`
		Name   string `json:"name"`
	}
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.UserID != event.AggregateID {
		t.Errorf("payload user_id = %q, want the aggregate id", payload.UserID)
	}
	if payload.PoolID == "" {
		t.Error("payload pool_id is empty")
	}
	if payload.Email != "" || payload.Name != "" {
		t.Error("payload carries the address or the name; ids only")
	}
}

func TestDeleteAccountAppendsUserDeleted(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	u := svc.CreateUser(t, "erase@example.test")

	err := svc.DeleteAccountFresh(t.Context(), auth.Claims{UserID: u.ID, AuthTime: time.Now()})
	if err != nil {
		t.Fatalf("delete account: %v", err)
	}

	event := writer.last(t)
	if event.Type != identity.EventUserDeleted {
		t.Errorf("type = %q, want %q", event.Type, identity.EventUserDeleted)
	}
	var payload struct {
		ByAdmin bool `json:"by_admin"`
	}
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.ByAdmin {
		t.Error("by_admin set for a self-deletion")
	}
}

func TestAdminDeleteAppendsByAdmin(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	u := svc.CreateUser(t, "admin-erase@example.test")

	if err := svc.AdminDeleteUser(t.Context(), u.ID); err != nil {
		t.Fatalf("admin delete: %v", err)
	}

	var payload struct {
		ByAdmin bool `json:"by_admin"`
	}
	if err := json.Unmarshal(writer.last(t).Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !payload.ByAdmin {
		t.Error("by_admin not set for an administrator's deletion")
	}
}

func TestEventsNeedATransactor(t *testing.T) {
	t.Parallel()

	_, err := identity.New(identity.Deps{}, identity.WithEvents(failingWriter{}))
	if !errors.Is(err, identity.ErrEventsNeedTransactor) {
		t.Fatalf("New = %v, want ErrEventsNeedTransactor", err)
	}
}

func TestAFailedAppendFailsTheUseCase(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t,
		identitytest.WithTransactor(memory.New()),
		identitytest.WithOptions(identity.WithEvents(failingWriter{})),
	)

	err := svc.Register(t.Context(), "fail@example.test", identitytest.DefaultPassword, "Fail")
	if err == nil {
		t.Fatal("register succeeded with a failing writer")
	}
}

func TestNoWriterAnnouncesNothing(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t)

	if err := svc.Register(t.Context(), "quiet@example.test", identitytest.DefaultPassword, "Quiet"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if svc.Outbox != nil {
		t.Error("outbox wired without WithOutboxEvents")
	}
}

func TestWithOutboxEventsWiresTheAdapter(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t, identitytest.WithOutboxEvents())
	if err := svc.Register(t.Context(), "adapter@example.test", identitytest.DefaultPassword, "Adapter"); err != nil {
		t.Fatalf("register: %v", err)
	}

	events, err := svc.Outbox.Claim(t.Context(), time.Now(), 10, time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(events) != 1 || events[0].Type != identity.EventUserRegistered {
		t.Fatalf("events = %+v, want one user.registered", events)
	}
}

func TestVerifyEmailAppendsUserEmailVerified(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	if err := svc.Register(t.Context(), "verify@example.test", identitytest.DefaultPassword, "Verify"); err != nil {
		t.Fatalf("register: %v", err)
	}
	token, ok := svc.Mailer.LastToken()
	if !ok {
		t.Fatal("no verification token mailed")
	}
	if err := svc.VerifyEmail(t.Context(), token); err != nil {
		t.Fatalf("verify email: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventUserEmailVerified {
		t.Errorf("last event = %q, want %q", got, identity.EventUserEmailVerified)
	}
}

func TestResetPasswordAppendsUserPasswordReset(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	u := svc.CreateUser(t, "reset@example.test")
	if err := svc.RequestPasswordReset(t.Context(), u.Email.String()); err != nil {
		t.Fatalf("request reset: %v", err)
	}
	token, ok := svc.Mailer.LastToken()
	if !ok {
		t.Fatal("no reset token mailed")
	}
	if err := svc.ResetPassword(t.Context(), token, "a-brand-new-secret"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventUserPasswordReset {
		t.Errorf("last event = %q, want %q", got, identity.EventUserPasswordReset)
	}
}

func TestSuspendAndReactivateAppendTheirEvents(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	u := svc.CreateUser(t, "suspend@example.test")

	if err := svc.SuspendAccount(t.Context(), u.ID); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventUserSuspended {
		t.Errorf("last event = %q, want %q", got, identity.EventUserSuspended)
	}
	if err := svc.ReactivateAccount(t.Context(), u.ID); err != nil {
		t.Fatalf("reactivate: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventUserReactivated {
		t.Errorf("last event = %q, want %q", got, identity.EventUserReactivated)
	}
}

func TestSuspendAccountForCarriesTheActorAndTheEnd(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	u := svc.CreateUser(t, "timed@example.test")
	until := time.Now().Add(24 * time.Hour)

	err := svc.SuspendAccountFor(t.Context(), u.ID, identity.SuspendOptions{
		Reason: "abuse", By: "operator-1", Until: until,
	})
	if err != nil {
		t.Fatalf("suspend for: %v", err)
	}

	event := writer.last(t)
	if event.Type != identity.EventUserSuspended {
		t.Fatalf("type = %q, want %q", event.Type, identity.EventUserSuspended)
	}
	var payload struct {
		Until  *time.Time `json:"until"`
		Reason string     `json:"reason"`
		By     string     `json:"by"`
	}
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.Until == nil || !payload.Until.Equal(until) {
		t.Errorf("until = %v, want %v", payload.Until, until)
	}
	if payload.By != "operator-1" {
		t.Errorf("by = %q, want the operator", payload.By)
	}
	if payload.Reason != "" {
		t.Error("the free-text reason entered the payload; it stays in the audit trail")
	}
}

func TestTOTPAppendsEnabledAndDisabled(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	u := svc.CreateUser(t, "totp@example.test")
	setup, err := svc.GenerateTOTP(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	code, err := otp.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	if err := svc.EnableTOTP(t.Context(), u.ID, code); err != nil {
		t.Fatalf("enable TOTP: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventUserTOTPEnabled {
		t.Errorf("last event = %q, want %q", got, identity.EventUserTOTPEnabled)
	}
	claims := auth.Claims{UserID: u.ID, AuthTime: time.Now()}
	if err := svc.DisableTOTPFresh(t.Context(), claims); err != nil {
		t.Fatalf("disable TOTP: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventUserTOTPDisabled {
		t.Errorf("last event = %q, want %q", got, identity.EventUserTOTPDisabled)
	}
}

func TestImpersonationAppendsStartedAndEnded(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	svc, writer := newEventService(t)
	admin := svc.CreateUser(t, "imp-admin@example.test")
	target := svc.CreateUser(t, "imp-target@example.test")
	role, err := svc.CreateRole(ctx, string(identity.DefaultAdminRole), "Administrator", nil)
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := svc.AssignRoleToUser(ctx, admin.ID, role.ID, ""); err != nil {
		t.Fatalf("assign role: %v", err)
	}
	login := svc.LoginAs(t, admin.Email.String())
	adminClaims, err := svc.ValidateAccessToken(ctx, login.Pair.Access)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}

	impersonation, err := svc.Impersonate(ctx, adminClaims, target.ID, "support")
	if err != nil {
		t.Fatalf("impersonate: %v", err)
	}
	started := writer.last(t)
	if started.Type != identity.EventImpersonationStarted {
		t.Fatalf("type = %q, want %q", started.Type, identity.EventImpersonationStarted)
	}
	if started.AggregateID != target.ID {
		t.Errorf("aggregate = %q, want the target user", started.AggregateID)
	}
	var payload struct {
		ActorID   string `json:"actor_id"`
		TargetID  string `json:"target_id"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(started.Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.ActorID != admin.ID || payload.TargetID != target.ID || payload.SessionID != impersonation.TokenID {
		t.Errorf("payload = %+v, want the actor, the target and the token", payload)
	}

	impClaims, err := svc.ValidateAccessToken(ctx, impersonation.Access)
	if err != nil {
		t.Fatalf("validate impersonation token: %v", err)
	}
	if err := svc.EndImpersonation(ctx, impClaims); err != nil {
		t.Fatalf("end impersonation: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventImpersonationEnded {
		t.Errorf("last event = %q, want %q", got, identity.EventImpersonationEnded)
	}
}

func TestAnAdministrativeCreationAnnouncesRegistered(t *testing.T) {
	t.Parallel()

	svc, writer := newEventService(t)
	_, err := svc.Service.CreateUser(
		t.Context(), "provisioned@example.test", identitytest.DefaultPassword, "Provisioned",
	)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	if got := writer.last(t).Type; got != identity.EventUserRegistered {
		t.Errorf("last event = %q, want %q", got, identity.EventUserRegistered)
	}
}
