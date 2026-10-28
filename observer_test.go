package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// recordingObserver stores what the service reports.
type recordingObserver struct {
	impersonations []identity.ImpersonationObservation
	hashes         []identity.PasswordHashObservation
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

func (o *recordingObserver) PasswordHash(_ context.Context, ev identity.PasswordHashObservation) {
	o.hashes = append(o.hashes, ev)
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

func TestObserver_PasswordHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	obs := &recordingObserver{}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(identity.WithObserver(obs)))
	u := svc.CreateUser(t, "hash@example.com")

	if _, err := svc.Login(ctx, "hash@example.com", "not-the-password", auth.DeviceInfo{}); !errors.Is(
		err, auth.ErrInvalidCredentials,
	) {
		t.Fatalf("wrong password = %v, want ErrInvalidCredentials", err)
	}
	if err := svc.ChangePassword(ctx, u.ID, svc.Password, "a-brand-new-password", ""); err != nil {
		t.Fatalf("change password: %v", err)
	}

	// One verification for the refused login, and one verification plus one
	// hash for the password change. The test service hashes with bcrypt.
	want := []struct {
		op      identity.HashOperation
		outcome identity.PasswordHashOutcome
	}{
		{identity.HashOperationVerify, identity.PasswordHashFailed},
		{identity.HashOperationVerify, identity.PasswordHashSucceeded},
		{identity.HashOperationHash, identity.PasswordHashSucceeded},
	}
	if len(obs.hashes) != len(want) {
		t.Fatalf("hash observations = %+v, want %d", obs.hashes, len(want))
	}
	for i, w := range want {
		if obs.hashes[i].Operation != w.op || obs.hashes[i].Outcome != w.outcome {
			t.Errorf("observation %d = %+v, want %s/%s", i, obs.hashes[i], w.op, w.outcome)
		}
		if obs.hashes[i].Algorithm != identity.HashAlgorithmBcrypt {
			t.Errorf("observation %d algorithm = %q, want bcrypt", i, obs.hashes[i].Algorithm)
		}
		if obs.hashes[i].Duration <= 0 {
			t.Errorf("observation %d duration = %v", i, obs.hashes[i].Duration)
		}
	}
}

func TestObserver_TwoFAOutcomes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	obs := &recordingObserver{}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(identity.WithObserver(obs)))
	u := svc.CreateUser(t, "twofa@example.com")
	const secret = "JBSWY3DPEHPK3PXP"
	now := time.Now()
	if err := svc.Users.SetTOTPSecret(ctx, u.ID, secret, now); err != nil {
		t.Fatal(err)
	}
	if err := svc.Users.EnableTOTP(ctx, u.ID, now); err != nil {
		t.Fatal(err)
	}
	dev := auth.DeviceInfo{IP: "203.0.113.9"}

	res, err := svc.Login(ctx, "twofa@example.com", svc.Password, dev)
	if err != nil || !res.NeedsTwoFA || res.PreAuthToken == "" {
		t.Fatalf("login = %+v, %v; want a pending 2FA", res, err)
	}
	if _, err = svc.CompleteTwoFA(ctx, res.PreAuthToken, "000000", dev); !errors.Is(err, auth.ErrTOTPInvalid) {
		t.Fatalf("wrong code = %v, want ErrTOTPInvalid", err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.CompleteTwoFA(ctx, res.PreAuthToken, code, dev); err != nil {
		t.Fatalf("complete 2fa: %v", err)
	}
	// The successful step consumed the pre-auth token.
	if _, err = svc.CompleteTwoFA(ctx, res.PreAuthToken, code, dev); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Fatalf("spent pre-auth = %v, want ErrTokenInvalid", err)
	}

	outcomes := make([]identity.LoginOutcome, 0, len(obs.logins))
	for _, ev := range obs.logins {
		outcomes = append(outcomes, ev.Outcome)
	}
	wantOutcomes := []identity.LoginOutcome{
		identity.LoginTwoFARequired,
		identity.LoginTwoFAInvalid,
		identity.LoginSucceeded,
		identity.LoginTwoFAExpired,
	}
	if len(outcomes) != len(wantOutcomes) {
		t.Fatalf("outcomes = %v, want %v", outcomes, wantOutcomes)
	}
	for i, want := range wantOutcomes {
		if outcomes[i] != want {
			t.Errorf("outcome %d = %q, want %q", i, outcomes[i], want)
		}
	}
	if !obs.logins[2].TwoFA {
		t.Error("the completed sign-in is not marked as two-factor")
	}
}
