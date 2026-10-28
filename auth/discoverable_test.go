package auth

import (
	"errors"
	"testing"
	"time"
)

func TestDiscoverableLogin_StoredCeremony(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"), activeUser("other"))
	regUser(r)
	r.svc.ceremonies = &memCeremonies{}

	options, c, err := r.svc.BeginDiscoverableWebAuthnLogin(ctx)
	if err != nil || len(options) == 0 || c.ID == "" || c.UserID != "" {
		t.Fatalf("begin: %s %+v %v", options, c, err)
	}
	res, err := r.svc.FinishDiscoverableWebAuthnLogin(ctx, c, []byte("u"), DeviceInfo{})
	if err != nil || res.Pair == nil || res.User == nil || res.User.ID != "u" {
		t.Fatalf("finish: %+v %v", res, err)
	}
	if r.creds.signCount["c1"] != 9 {
		t.Errorf("sign count = %v, want 9 stored", r.creds.signCount)
	}
	if _, err = r.svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		c,
		[]byte("u"),
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("reused ceremony: %v", err)
	}

	// A handle that names nobody.
	_, c, _ = r.svc.BeginDiscoverableWebAuthnLogin(ctx)
	if _, err = r.svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		c,
		[]byte("ghost"),
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("unknown handle: %v", err)
	}

	// A ceremony begun for a user, kept in the store, cannot finish as discoverable.
	_, bound, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		bound,
		[]byte("u"),
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("user-bound ceremony: %v", err)
	}
}

func TestDiscoverableLogin_InactiveIsToldAfterTheProofOnly(t *testing.T) {
	t.Parallel()
	gone := activeUser("gone")
	gone.Disabled = true
	r := newRig(Config{}, gone)
	r.creds.list = []Credential{{ID: "c1", UserID: "gone"}}
	r.svc.ceremonies = &memCeremonies{}

	_, c, _ := r.svc.BeginDiscoverableWebAuthnLogin(ctx)
	if _, err := r.svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		c,
		[]byte("gone"),
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrUserInactive,
	) {
		t.Errorf("verified assertion for a disabled account: %v, want ErrUserInactive", err)
	}
	_, c, _ = r.svc.BeginDiscoverableWebAuthnLogin(ctx)
	r.webauthn.finishLoginErr = ErrWebAuthnVerificationFailed
	if _, err := r.svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		c,
		[]byte("gone"),
		DeviceInfo{},
	); !errors.Is(err, ErrWebAuthnVerificationFailed) ||
		errors.Is(err, ErrUserInactive) {
		t.Errorf("failed assertion for a disabled account: %v, want only ErrWebAuthnVerificationFailed", err)
	}
}

func TestDiscoverableLogin_SignedCeremony(t *testing.T) {
	t.Parallel()
	r := newRig(Config{CeremonySigningKey: testSignKey}, activeUser("u"))
	regUser(r)
	_, c, err := r.svc.BeginDiscoverableWebAuthnLogin(ctx)
	if err != nil || len(c.Signature) == 0 || c.ID != "" || c.UserID != "" {
		t.Fatalf("begin: %+v %v, want a signed ceremony with no id and no user", c, err)
	}
	if _, err = r.svc.FinishDiscoverableWebAuthnLogin(ctx, c, []byte("u"), DeviceInfo{}); err != nil {
		t.Fatalf("untouched ceremony rejected: %v", err)
	}

	tamperedState, bound, stripped, later := c, c, c, c
	tamperedState.State = []byte("other-state")
	bound.UserID = "u" // a signature over an empty user does not cover a named one
	stripped.Signature = nil
	later.ExpiresAt = c.ExpiresAt.Add(time.Hour)
	for name, cer := range map[string]LoginCeremony{
		"state": tamperedState, "user": bound, "stripped": stripped, "expiry": later,
	} {
		if _, err = r.svc.FinishDiscoverableWebAuthnLogin(
			ctx,
			cer,
			[]byte("u"),
			DeviceInfo{},
		); !errors.Is(
			err,
			ErrCeremonyTampered,
		) {
			t.Errorf("%s: %v, want ErrCeremonyTampered", name, err)
		}
	}
}

func TestDiscoverableLogin_UnsupportedPort(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"))
	r.svc.webauthn = struct{ WebAuthnPort }{r.webauthn} // hides the discoverable methods
	if _, _, err := r.svc.BeginDiscoverableWebAuthnLogin(ctx); !errors.Is(err, ErrUnsupported) {
		t.Errorf("begin: %v, want ErrUnsupported", err)
	}
	if _, err := r.svc.FinishDiscoverableWebAuthnLogin(
		ctx,
		LoginCeremony{},
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrUnsupported,
	) {
		t.Errorf("finish: %v, want ErrUnsupported", err)
	}
}
