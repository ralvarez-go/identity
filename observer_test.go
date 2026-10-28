package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// recordingObserver stores what the service reports.
type recordingObserver struct {
	impersonations []identity.ImpersonationObservation
	logins         []identity.LoginObservation
	refreshes      []identity.RefreshObservation
	panicOnLogin   bool
}

func (o *recordingObserver) Login(_ context.Context, ev identity.LoginObservation) {
	if o.panicOnLogin {
		panic("boom")
	}
	o.logins = append(o.logins, ev)
}

func (o *recordingObserver) Refresh(_ context.Context, ev identity.RefreshObservation) {
	o.refreshes = append(o.refreshes, ev)
}

func (o *recordingObserver) Impersonate(_ context.Context, ev identity.ImpersonationObservation) {
	o.impersonations = append(o.impersonations, ev)
}

func TestObserver_LoginOutcomes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	obs := &recordingObserver{}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(identity.WithObserver(obs)))
	svc.CreateUser(t, "u@example.com")
	dev := auth.DeviceInfo{IP: "203.0.113.9"}

	if _, err := svc.Login(ctx, "u@example.com", "nope", dev); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("wrong password = %v, want ErrInvalidCredentials", err)
	}
	// identitytest locks at five failures: the sixth is refused.
	for range 5 {
		_, _ = svc.Login(ctx, "u@example.com", "nope", dev)
	}
	if _, err := svc.Login(ctx, "u@example.com", "nope", dev); err == nil {
		t.Fatal("expected the lockout")
	}
	if len(obs.logins) != 7 {
		t.Fatalf("login observations = %d, want 7", len(obs.logins))
	}
	if obs.logins[0].Outcome != identity.LoginInvalidCredentials {
		t.Errorf("first outcome = %q", obs.logins[0].Outcome)
	}
	if last := obs.logins[len(obs.logins)-1]; last.Outcome != identity.LoginLockedOut {
		t.Errorf("last outcome = %q, want locked_out", last.Outcome)
	}
	if obs.logins[0].Method != identity.LoginMethodPassword || obs.logins[0].Duration <= 0 {
		t.Errorf("observation = %+v", obs.logins[0])
	}
}

func TestObserver_RefreshOutcomes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	obs := &recordingObserver{}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(identity.WithObserver(obs)))
	svc.CreateUser(t, "r@example.com")
	res, err := svc.Login(ctx, "r@example.com", svc.Password, auth.DeviceInfo{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err = svc.RefreshToken(ctx, res.Pair.Refresh, auth.DeviceInfo{}); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	// The same token again is reuse with the default grace window.
	if _, err = svc.RefreshToken(ctx, res.Pair.Refresh, auth.DeviceInfo{}); err == nil {
		t.Fatal("expected reuse")
	}
	if len(obs.refreshes) != 2 {
		t.Fatalf("refresh observations = %d, want 2", len(obs.refreshes))
	}
	if obs.refreshes[0].Outcome != identity.RefreshSucceeded ||
		obs.refreshes[1].Outcome != identity.RefreshReuse {
		t.Errorf("outcomes = %+v", obs.refreshes)
	}
}

func TestObserver_Impersonation(t *testing.T) {
	t.Parallel()
	obs := &recordingObserver{}
	k := newImpersonationKit(t, identity.WithObserver(obs))

	imp, err := k.Impersonate(context.Background(), k.agentClaims, k.userID, "")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := k.ValidateAccessToken(context.Background(), imp.Access)
	if err != nil {
		t.Fatal(err)
	}
	if err = k.EndImpersonation(context.Background(), claims); err != nil {
		t.Fatal(err)
	}
	if len(obs.impersonations) != 2 ||
		obs.impersonations[0].Action != identity.ImpersonationStarted ||
		obs.impersonations[1].Action != identity.ImpersonationEnded {
		t.Errorf("impersonation observations = %+v", obs.impersonations)
	}
}

func TestObserver_PanicDoesNotFailTheRequest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	obs := &recordingObserver{panicOnLogin: true}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(identity.WithObserver(obs)))
	svc.CreateUser(t, "p@example.com")

	res, err := svc.Login(ctx, "p@example.com", svc.Password, auth.DeviceInfo{})
	if err != nil {
		t.Fatalf("a panicking observer failed the login: %v", err)
	}
	if res.Pair == nil {
		t.Fatal("no tokens")
	}
}
