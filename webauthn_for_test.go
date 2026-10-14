package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
)

// forAuthn records the user-bound finish calls.
type forAuthn struct {
	auth.Authenticator
	err                error
	regUser, loginUser string
}

func (f *forAuthn) FinishWebAuthnRegistrationFor(
	_ context.Context,
	userID string,
	_ auth.RegistrationCeremony,
	_ []byte,
) error {
	f.regUser = userID
	return f.err
}

func (f *forAuthn) FinishWebAuthnLoginFor(
	_ context.Context, expectedUserID string, _ auth.LoginCeremony, _ []byte, _ auth.DeviceInfo,
) (auth.Result, error) {
	f.loginUser = expectedUserID
	return auth.Result{}, f.err
}

func TestFinishWebAuthnFor_DelegatesAndWrapsErrors(t *testing.T) {
	t.Parallel()
	f := &forAuthn{err: auth.ErrCeremonyUserMismatch}
	a := &Service{authn: f}
	err := a.FinishWebAuthnRegistrationFor(context.Background(), "u1", auth.RegistrationCeremony{}, nil)
	if !errors.Is(err, auth.ErrCeremonyUserMismatch) || f.regUser != "u1" {
		t.Fatalf("reg: %v %q", err, f.regUser)
	}
	_, err = a.FinishWebAuthnLoginFor(context.Background(), "u2", auth.LoginCeremony{}, nil, auth.DeviceInfo{})
	if !errors.Is(err, auth.ErrCeremonyUserMismatch) || f.loginUser != "u2" {
		t.Fatalf("login: %v %q", err, f.loginUser)
	}
}

func TestFinishWebAuthnFor_UnsupportedAuthenticator(t *testing.T) {
	t.Parallel()
	a := &Service{authn: &fakeAuthn{}}
	if err := a.FinishWebAuthnRegistrationFor(
		context.Background(),
		"u",
		auth.RegistrationCeremony{},
		nil,
	); !errors.Is(
		err,
		auth.ErrUnsupported,
	) {
		t.Fatalf("reg = %v", err)
	}
	if _, err := a.FinishWebAuthnLoginFor(
		context.Background(),
		"",
		auth.LoginCeremony{},
		nil,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrUnsupported,
	) {
		t.Fatalf("login = %v", err)
	}
}
