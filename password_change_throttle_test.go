package identity_test

import (
	"errors"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
)

func TestChangePasswordIsThrottled(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "guess@example.com")

	const maxGuesses = 100
	var err error
	for range maxGuesses {
		err = svc.ChangePassword(ctx, u.ID, "not-the-password", "a-brand-new-password", "")
		if errors.Is(err, auth.ErrLockedOut) {
			break
		}
		if !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("wrong guess = %v", err)
		}
	}
	if !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("%d wrong guesses were never refused", maxGuesses)
	}
	// The right password does not get through a spent budget.
	err = svc.ChangePassword(ctx, u.ID, svc.Password, "a-brand-new-password", "")
	if !errors.Is(err, auth.ErrLockedOut) {
		t.Errorf("after lockout = %v, want auth.ErrLockedOut", err)
	}
}
