package identity_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/user"
)

// enroll registers a passkey for the user and returns the authenticator.
func enroll(t *testing.T, svc *identitytest.Service, userID string) *identitytest.Passkey {
	t.Helper()
	ctx := t.Context()
	options, ceremony, err := svc.BeginWebAuthnRegistration(ctx, userID)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	pk := identitytest.NewPasskey(t)
	attestation, err := pk.Register(options)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.FinishWebAuthnRegistrationFor(ctx, userID, ceremony, attestation); err != nil {
		t.Fatalf("finish registration: %v", err)
	}

	return pk
}

func TestDiscoverableLogin_SignsInWithoutAnEmail(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "pass@example.com")
	other := svc.CreateUser(t, "other@example.com")
	pk := enroll(t, svc, u.ID)
	enroll(t, svc, other.ID)

	options, ceremony, err := svc.BeginDiscoverableWebAuthnLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ceremony.UserID != "" || ceremony.ID == "" {
		t.Fatalf("ceremony = %+v, want a stored ceremony with no user", ceremony)
	}
	assertion, err := pk.Assert(options)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.FinishDiscoverableWebAuthnLogin(ctx, ceremony, assertion, auth.DeviceInfo{UserAgent: "ua"})
	if err != nil {
		t.Fatalf("sign in: %v", err)
	}
	if res.Pair == nil || res.User == nil || res.User.ID != u.ID || res.NeedsTwoFA {
		t.Fatalf("result = %+v, want a signed-in %s", res, u.ID)
	}
	claims, err := svc.ValidateAccessToken(ctx, res.Pair.Access)
	if err != nil || claims.UserID != u.ID || claims.AuthTime.IsZero() {
		t.Errorf("claims = %+v, %v", claims, err)
	}

	// The ceremony is single-use.
	if _, err = svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		ceremony,
		assertion,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("replayed ceremony = %v, want ErrWebAuthnVerificationFailed", err)
	}

	// The next sign-in works, and the sign counter moved on.
	options, ceremony, err = svc.BeginDiscoverableWebAuthnLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertion, _ = pk.Assert(options)
	if _, err = svc.FinishDiscoverableWebAuthnLogin(ctx, ceremony, assertion, auth.DeviceInfo{}); err != nil {
		t.Errorf("second sign-in: %v", err)
	}
	creds, _ := svc.Store.FindCredentialsByUserID(ctx, u.ID)
	if len(creds) != 1 || creds[0].SignCount != 2 {
		t.Errorf("credentials = %+v, want one with sign count 2", creds)
	}
}

func TestDiscoverableLogin_Refusals(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "pass@example.com")
	victim := svc.CreateUser(t, "victim@example.com")
	pk := enroll(t, svc, u.ID)

	try := func(mutate func(options []byte) ([]byte, error)) error {
		options, ceremony, err := svc.BeginDiscoverableWebAuthnLogin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := mutate(options)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.FinishDiscoverableWebAuthnLogin(ctx, ceremony, assertion, auth.DeviceInfo{})

		return err //nolint:wrapcheck // the error under test
	}

	// A passkey claiming to be someone else's user handle: the library checks that
	// the handle and the credential agree.
	err := try(func(o []byte) ([]byte, error) { return pk.AssertAs(o, []byte(victim.ID)) })
	if !errors.Is(err, auth.ErrWebAuthnVerificationFailed) {
		t.Errorf("another user's handle = %v, want ErrWebAuthnVerificationFailed", err)
	}
	// A handle that names nobody.
	err = try(func(o []byte) ([]byte, error) { return pk.AssertAs(o, []byte("no-such-user")) })
	if !errors.Is(err, auth.ErrWebAuthnVerificationFailed) {
		t.Errorf("unknown handle = %v, want ErrWebAuthnVerificationFailed", err)
	}
	// No handle at all.
	err = try(func(o []byte) ([]byte, error) { return pk.AssertAs(o, nil) })
	if !errors.Is(err, auth.ErrWebAuthnVerificationFailed) {
		t.Errorf("empty handle = %v, want ErrWebAuthnVerificationFailed", err)
	}
	// An authenticator the service never enrolled, with a valid-looking handle.
	stranger := identitytest.NewPasskey(t)
	strangerOpts, _, err := svc.BeginWebAuthnRegistration(ctx, victim.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stranger.Register(strangerOpts); err != nil {
		t.Fatal(err)
	}
	err = try(func(o []byte) ([]byte, error) { return stranger.Assert(o) })
	if !errors.Is(err, auth.ErrWebAuthnVerificationFailed) {
		t.Errorf("an unenrolled authenticator = %v, want ErrWebAuthnVerificationFailed", err)
	}
	// A signature that does not verify (the first byte flipped).
	err = try(func(o []byte) ([]byte, error) {
		assertion, assertErr := pk.Assert(o)
		if assertErr != nil {
			return nil, assertErr //nolint:wrapcheck // test helper
		}
		var body struct {
			Response map[string]string `json:"response"`
			ID       string            `json:"id"`
			RawID    string            `json:"rawId"`
			Type     string            `json:"type"`
		}
		if unmarshalErr := json.Unmarshal(assertion, &body); unmarshalErr != nil {
			return nil, unmarshalErr //nolint:wrapcheck // test helper
		}
		sig, _ := base64.RawURLEncoding.DecodeString(body.Response["signature"])
		sig[len(sig)-1] ^= 0xff
		body.Response["signature"] = base64.RawURLEncoding.EncodeToString(sig)

		return json.Marshal(body)
	})
	if !errors.Is(err, auth.ErrWebAuthnVerificationFailed) {
		t.Errorf("a bad signature = %v, want ErrWebAuthnVerificationFailed", err)
	}
	// Garbage.
	err = try(func([]byte) ([]byte, error) { return []byte("{}"), nil })
	if !errors.Is(err, auth.ErrWebAuthnVerificationFailed) {
		t.Errorf("garbage = %v, want ErrWebAuthnVerificationFailed", err)
	}

	// A ceremony begun for a known user cannot be finished as a discoverable one.
	options, known, err := svc.BeginWebAuthnLogin(ctx, "pass@example.com")
	if err != nil {
		t.Fatal(err)
	}
	assertion, _ := pk.Assert(options)
	if _, err = svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		known,
		assertion,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("a user-bound ceremony = %v, want ErrWebAuthnVerificationFailed", err)
	}
}

func TestDiscoverableLogin_AnInactiveAccountIsToldOnlyAfterTheProof(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "gone@example.com")
	pk := enroll(t, svc, u.ID)
	if err := svc.SuspendAccount(ctx, u.ID); err != nil {
		t.Fatal(err)
	}

	options, ceremony, _ := svc.BeginDiscoverableWebAuthnLogin(ctx)
	assertion, _ := pk.Assert(options)
	if _, err := svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		ceremony,
		assertion,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrUserInactive,
	) {
		t.Errorf("suspended = %v, want ErrUserInactive after a valid proof", err)
	}

	// A wrong proof for the same account says nothing about its state.
	options, ceremony, _ = svc.BeginDiscoverableWebAuthnLogin(ctx)
	wrong, _ := pk.AssertAs(options, []byte("not-the-handle"))
	if _, err := svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		ceremony,
		wrong,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("tampered proof for a suspended account = %v, want ErrWebAuthnVerificationFailed", err)
	}
	if got, _ := svc.Users.FindByID(ctx, u.ID); got.Status != user.StatusSuspended {
		t.Errorf("status = %s", got.Status)
	}
}

// TestPasskeyLogin_FiresTheAfterLoginHook checks both passkey sign-ins reach the
// login hooks a consumer audits or provisions from, the way the password and
// second-factor paths do.
func TestPasskeyLogin_FiresTheAfterLoginHook(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var events []identity.LoginEvent
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithAfterLogin(func(_ context.Context, ev identity.LoginEvent) {
			events = append(events, ev)
		}),
	))
	u := svc.CreateUser(t, "hooked@example.com")
	device := auth.DeviceInfo{UserAgent: "ua", IP: "203.0.113.7"}
	pk := enroll(t, svc, u.ID)

	options, ceremony, err := svc.BeginWebAuthnLogin(ctx, u.Email.String())
	if err != nil {
		t.Fatalf("begin login: %v", err)
	}
	assertion, err := pk.Assert(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.FinishWebAuthnLoginFor(ctx, u.ID, ceremony, assertion, device); err != nil {
		t.Fatalf("finish login: %v", err)
	}

	options, ceremony, err = svc.BeginDiscoverableWebAuthnLogin(ctx)
	if err != nil {
		t.Fatalf("begin discoverable login: %v", err)
	}
	assertion, err = pk.Assert(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.FinishDiscoverableWebAuthnLogin(ctx, ceremony, assertion, device); err != nil {
		t.Fatalf("finish discoverable login: %v", err)
	}

	if len(events) != 2 {
		t.Fatalf("login hooks fired %d times, want 2: %+v", len(events), events)
	}
	for i, ev := range events {
		if ev.UserID != u.ID || ev.Email != "hooked@example.com" || ev.Device != device || ev.TwoFA {
			t.Errorf("event %d = %+v, want the signed-in user with the device", i, ev)
		}
	}
}
