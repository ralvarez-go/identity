package identity_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/user"
)

func TestSuspendAccountFor_RecordsTheDetailsAndEndsTheSessions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "banned@example.com")
	session := svc.LoginAs(t, "banned@example.com")

	until := time.Now().Add(24 * time.Hour)
	err := svc.SuspendAccountFor(ctx, u.ID, identity.SuspendOptions{Until: until, Reason: "abuse", By: "admin-1"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Users.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != user.StatusSuspended || got.Suspension == nil || got.Suspension.Reason != "abuse" ||
		got.Suspension.By != "admin-1" || got.Suspension.Until == nil || !got.Suspension.Until.Equal(until) {
		t.Fatalf("user = %s %+v, want suspended with the details", got.Status, got.Suspension)
	}
	if _, err = svc.Login(
		ctx,
		"banned@example.com",
		svc.Password,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrUserInactive,
	) {
		t.Errorf("login while suspended = %v, want ErrUserInactive (no reason given away)", err)
	}
	if _, err = svc.RefreshToken(ctx, session.Pair.Refresh, auth.DeviceInfo{}); err == nil {
		t.Error("the refresh token of a suspended user still works")
	}
}

func TestSuspendAccountFor_RejectsBadInput(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "x@example.com")

	for name, opts := range map[string]identity.SuspendOptions{
		"until in the past": {Until: time.Now().Add(-time.Minute), Reason: "x"},
		"reason too long":   {Reason: string(make([]byte, user.MaxSuspensionReasonLen+1))},
		"by too long":       {By: string(make([]byte, user.MaxSuspensionByLen+1))},
	} {
		if err := svc.SuspendAccountFor(ctx, u.ID, opts); !errors.Is(err, user.ErrInvalidSuspension) {
			t.Errorf("%s: %v, want ErrInvalidSuspension", name, err)
		}
	}
	if got, _ := svc.Users.FindByID(ctx, u.ID); got.Status != user.StatusActive {
		t.Errorf("a rejected suspension changed the status to %s", got.Status)
	}
	if err := svc.SuspendAccountFor(ctx, "missing", identity.SuspendOptions{}); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("unknown user: %v, want ErrNotFound", err)
	}
	pending := svc.CreateUserWithPassword(t, "p@example.com", svc.Password)
	if err := svc.Users.SetStatus(ctx, pending.ID, user.StatusActive, user.StatusPending, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := svc.SuspendAccountFor(
		ctx,
		pending.ID,
		identity.SuspendOptions{Reason: "x"},
	); !errors.Is(
		err,
		user.ErrInvalidTransition,
	) {
		t.Errorf("pending user: %v, want ErrInvalidTransition", err)
	}
}

func TestSuspendAccountFor_ReplacesTheDetailsOfASuspendedAccount(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "again@example.com")

	if err := svc.SuspendAccountFor(
		ctx,
		u.ID,
		identity.SuspendOptions{Until: time.Now().Add(time.Hour), Reason: "first"},
	); err != nil {
		t.Fatal(err)
	}
	if err := svc.SuspendAccountFor(ctx, u.ID, identity.SuspendOptions{Reason: "second, open-ended"}); err != nil {
		t.Fatalf("re-suspending: %v", err)
	}
	got, _ := svc.Users.FindByID(ctx, u.ID)
	if got.Suspension == nil || got.Suspension.Reason != "second, open-ended" || got.Suspension.Until != nil {
		t.Errorf("suspension = %+v, want the second, open-ended one", got.Suspension)
	}

	if err := svc.ReactivateAccount(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ = svc.Users.FindByID(ctx, u.ID); got.Status != user.StatusActive || got.Suspension != nil {
		t.Errorf("after reactivation: %s %+v, want active with no details", got.Status, got.Suspension)
	}
}

func TestSuspension_AnElapsedOneEndsAtTheNextSignIn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "back@example.com")
	if err := svc.SuspendAccountFor(
		ctx,
		u.ID,
		identity.SuspendOptions{Until: time.Now().Add(time.Hour), Reason: "cool off"},
	); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(
		ctx,
		"back@example.com",
		svc.Password,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrUserInactive,
	) {
		t.Fatalf("still suspended: %v, want ErrUserInactive", err)
	}

	// Time passes: move the end into the past, as the clock would have.
	stored, _ := svc.Users.FindByID(ctx, u.ID)
	past := time.Now().Add(-time.Second)
	stored.Suspension.Until = &past
	if err := svc.Users.Update(ctx, stored); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Login(ctx, "back@example.com", svc.Password, auth.DeviceInfo{}); err != nil {
		t.Fatalf("login after the suspension elapsed: %v", err)
	}
	got, _ := svc.Users.FindByID(ctx, u.ID)
	if got.Status != user.StatusActive || got.Suspension != nil {
		t.Errorf("after the sign-in: %s %+v, want the account reactivated", got.Status, got.Suspension)
	}
}

func TestSuspension_AnOpenEndedOneNeverElapses(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "forever@example.com")
	if err := svc.SuspendAccountFor(ctx, u.ID, identity.SuspendOptions{Reason: "no end"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(
		ctx,
		"forever@example.com",
		svc.Password,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrUserInactive,
	) {
		t.Errorf("login = %v, want ErrUserInactive", err)
	}
	// A plain suspension (no details) behaves the same.
	plain := svc.CreateUser(t, "plain@example.com")
	if err := svc.SuspendAccount(ctx, plain.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(
		ctx,
		"plain@example.com",
		svc.Password,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrUserInactive,
	) {
		t.Errorf("plain suspension login = %v, want ErrUserInactive", err)
	}
}

func TestReactivateExpired_LiftsOnlyElapsedSuspensions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	elapsed := svc.CreateUser(t, "elapsed@example.com")
	upcoming := svc.CreateUser(t, "later@example.com")
	open := svc.CreateUser(t, "open@example.com")
	for _, u := range []user.User{elapsed, upcoming, open} {
		if err := svc.SuspendAccount(ctx, u.ID); err != nil {
			t.Fatalf("suspend %s: %v", u.Email, err)
		}
	}

	past := time.Now().Add(-time.Hour)
	later := time.Now().Add(time.Hour)
	if err := svc.Users.SetSuspension(
		ctx, elapsed.ID, user.Suspension{Until: &past, Reason: "elapsed", By: "admin"}, time.Now(),
	); err != nil {
		t.Fatal(err)
	}
	if err := svc.Users.SetSuspension(
		ctx, upcoming.ID, user.Suspension{Until: &later, Reason: "later", By: "admin"}, time.Now(),
	); err != nil {
		t.Fatal(err)
	}

	lifted, err := svc.ReactivateExpired(ctx)
	if err != nil {
		t.Fatalf("ReactivateExpired: %v", err)
	}
	if lifted != 1 {
		t.Fatalf("lifted %d accounts, want 1", lifted)
	}
	got, err := svc.Users.FindByID(ctx, elapsed.ID)
	if err != nil || got.Status != user.StatusActive || got.Suspension != nil {
		t.Errorf("elapsed suspension: %s, %+v, %v; want active with no details", got.Status, got.Suspension, err)
	}
	for _, id := range []string{upcoming.ID, open.ID} {
		if u, err := svc.Users.FindByID(ctx, id); err != nil || u.Status != user.StatusSuspended {
			t.Errorf("user %s: %s, %v; want still suspended", id, u.Status, err)
		}
	}
	if again, err := svc.ReactivateExpired(ctx); err != nil || again != 0 {
		t.Errorf("second sweep = %d, %v; want 0, nil", again, err)
	}
}
