package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/user"
)

var errVeto = errors.New("vetoed by a hook")

func TestHooks_RegisterBeforeAbortsAndAfterFiresOnCreation(t *testing.T) {
	t.Parallel()
	var order []string
	var created []identity.RegisterEvent
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithBeforeRegister(func(_ context.Context, in identity.RegisterInput) error {
			order = append(order, "first:"+in.Email)
			if strings.HasSuffix(in.Email, "@blocked.example") {
				return errVeto
			}
			return nil
		}),
		identity.WithBeforeRegister(func(context.Context, identity.RegisterInput) error {
			order = append(order, "second")
			return nil
		}),
		identity.WithBeforeRegister(nil),
		identity.WithAfterRegister(func(_ context.Context, ev identity.RegisterEvent) {
			created = append(created, ev)
		}),
	))
	ctx := context.Background()

	err := svc.Register(ctx, "bad@blocked.example", "long-enough-password", "Bad")
	if !errors.Is(err, errVeto) {
		t.Fatalf("Register = %v, want the hook's error", err)
	}
	if _, findErr := svc.Users.FindByEmail(ctx, "bad@blocked.example"); !errors.Is(findErr, user.ErrNotFound) {
		t.Errorf("a vetoed register created the account: %v", findErr)
	}
	if len(order) != 1 || len(created) != 0 {
		t.Fatalf("after a veto: order = %v, created = %v; want the chain stopped and no event", order, created)
	}

	if err = svc.Register(ctx, "ok@example.com", "long-enough-password", "Ok"); err != nil {
		t.Fatal(err)
	}
	if len(created) != 1 || created[0].Email != "ok@example.com" || created[0].UserID == "" || created[0].Name != "Ok" {
		t.Fatalf("created = %+v", created)
	}
	want := []string{"first:bad@blocked.example", "first:ok@example.com", "second"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("order = %v, want %v", order, want)
	}

	// An address that is already registered answers the same success and
	// creates nothing, so it fires no event.
	if err = svc.Register(ctx, "ok@example.com", "long-enough-password", "Again"); err != nil {
		t.Fatal(err)
	}
	if len(created) != 1 {
		t.Errorf("an existing address fired an After hook: %+v", created)
	}
}

func TestHooks_AfterHookPanicDoesNotFailTheUseCase(t *testing.T) {
	t.Parallel()
	var second bool
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithAfterRegister(func(context.Context, identity.RegisterEvent) { panic("boom") }),
		identity.WithAfterRegister(func(context.Context, identity.RegisterEvent) { second = true }),
	))

	if err := svc.Register(context.Background(), "p@example.com", "long-enough-password", "P"); err != nil {
		t.Fatalf("Register = %v, want success despite the panicking hook", err)
	}
	if !second {
		t.Error("a panicking After hook stopped the ones after it")
	}
	if _, err := svc.Users.FindByEmail(context.Background(), "p@example.com"); err != nil {
		t.Errorf("the account must exist: %v", err)
	}
}

func TestHooks_Login(t *testing.T) {
	t.Parallel()
	var before []identity.LoginInput
	var after []identity.LoginEvent
	var deny bool
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithBeforeLogin(func(_ context.Context, in identity.LoginInput) error {
			before = append(before, in)
			if deny {
				return errVeto
			}
			return nil
		}),
		identity.WithAfterLogin(func(_ context.Context, ev identity.LoginEvent) { after = append(after, ev) }),
	))
	u := svc.CreateUser(t, "login@example.com")
	ctx := context.Background()
	device := auth.DeviceInfo{UserAgent: "ua", IP: "203.0.113.9"}

	if _, err := svc.Login(ctx, "login@example.com", "wrong-password-here", device); err == nil {
		t.Fatal("wrong password accepted")
	}
	if len(before) != 1 || len(after) != 0 {
		t.Fatalf("wrong password: before = %d, after = %d; want 1 and 0", len(before), len(after))
	}

	if _, err := svc.Login(ctx, "login@example.com", svc.Password, device); err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 || after[0].UserID != u.ID || after[0].Device != device || after[0].TwoFA {
		t.Fatalf("after = %+v", after)
	}
	if before[1].Email != "login@example.com" || before[1].Device != device {
		t.Errorf("before = %+v", before[1])
	}

	deny = true
	if _, err := svc.Login(ctx, "login@example.com", svc.Password, device); !errors.Is(err, errVeto) {
		t.Fatalf("Login = %v, want the hook's error", err)
	}
	if len(after) != 1 {
		t.Error("a vetoed login fired an After hook")
	}
}

func TestHooks_ResetPassword(t *testing.T) {
	t.Parallel()
	var events []identity.ResetPasswordEvent
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithAfterResetPassword(func(_ context.Context, ev identity.ResetPasswordEvent) {
			events = append(events, ev)
		}),
	))
	u := svc.CreateUser(t, "reset@example.com")
	ctx := context.Background()

	if err := svc.RequestPasswordReset(ctx, "reset@example.com"); err != nil {
		t.Fatal(err)
	}
	msg, ok := svc.Mailer.Last()
	if !ok {
		t.Fatal("no reset mail")
	}
	fields := strings.Fields(msg.Text)
	token := fields[len(fields)-1]

	if err := svc.ResetPassword(ctx, "not-a-real-token", "another-long-password"); err == nil {
		t.Fatal("a bad token was accepted")
	}
	if len(events) != 0 {
		t.Fatalf("a failed reset fired an After hook: %+v", events)
	}
	if err := svc.ResetPassword(ctx, token, "another-long-password"); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].UserID != u.ID {
		t.Fatalf("events = %+v", events)
	}
}

func TestHooks_DeleteAccount(t *testing.T) {
	t.Parallel()
	var inputs []identity.DeleteAccountInput
	var events []identity.DeleteAccountEvent
	var deny bool
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithBeforeDeleteAccount(func(_ context.Context, in identity.DeleteAccountInput) error {
			inputs = append(inputs, in)
			if deny {
				return errVeto
			}
			return nil
		}),
		identity.WithAfterDeleteAccount(func(_ context.Context, ev identity.DeleteAccountEvent) {
			events = append(events, ev)
		}),
	))
	self := svc.CreateUser(t, "self@example.com")
	other := svc.CreateUser(t, "other@example.com")
	ctx := context.Background()

	deny = true
	if err := svc.AdminDeleteUser(ctx, other.ID); !errors.Is(err, errVeto) {
		t.Fatalf("AdminDeleteUser = %v, want the hook's error", err)
	}
	if got, err := svc.Users.FindByID(ctx, other.ID); err != nil || got.Status == user.StatusDeleted {
		t.Fatalf("a vetoed delete changed the account: %+v, %v", got, err)
	}
	if len(events) != 0 {
		t.Fatalf("a vetoed delete fired an After hook: %+v", events)
	}

	deny = false
	if err := svc.AdminDeleteUser(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteAccountFresh(ctx, auth.Claims{UserID: self.ID, AuthTime: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("events = %+v", events)
	}
	if !events[0].ByAdmin || events[0].UserID != other.ID || events[0].Email != "other@example.com" {
		t.Errorf("admin event = %+v", events[0])
	}
	if events[1].ByAdmin || events[1].UserID != self.ID || events[1].Email != "self@example.com" {
		t.Errorf("self event = %+v", events[1])
	}
	if inputs[1].Email != "other@example.com" || !inputs[1].ByAdmin {
		t.Errorf("before input = %+v", inputs[1])
	}
}

func TestHooks_AfterSuspendReportsTheDetailsAndReplacement(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var events []identity.SuspendEvent
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithAfterSuspend(func(_ context.Context, ev identity.SuspendEvent) {
			events = append(events, ev)
		}),
	))
	first := svc.CreateUser(t, "first@example.com")
	second := svc.CreateUser(t, "second@example.com")

	until := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	if err := svc.SuspendAccountFor(ctx, first.ID, identity.SuspendOptions{
		Until: until, Reason: "abuse", By: "admin-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SuspendAccountFor(ctx, first.ID, identity.SuspendOptions{
		Reason: "extended", By: "admin-2",
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SuspendAccount(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("events = %+v, want 3", events)
	}
	got := events[0]
	if got.UserID != first.ID || got.Email != "first@example.com" || got.Reason != "abuse" ||
		got.By != "admin-1" || got.Until == nil || !got.Until.Equal(until) || got.Replaced {
		t.Errorf("first event = %+v, want the details of a fresh suspension", got)
	}
	if again := events[1]; !again.Replaced || again.Reason != "extended" || again.Until != nil {
		t.Errorf("replacement event = %+v, want Replaced with the new details", again)
	}
	if plain := events[2]; plain.UserID != second.ID || plain.Reason != "" || plain.By != "" || plain.Until != nil {
		t.Errorf("plain event = %+v, want no details", plain)
	}
}
