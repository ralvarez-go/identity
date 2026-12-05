package identity_test

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
)

func TestTOTPSecretMovedToAnotherUserDoesNotVerify(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t,
		identitytest.WithConfig(identity.Config{AuthExtensions: auth.Extensions{SecretBox: newTestBox(t)}}))
	alice := svc.CreateUser(t, "alice@example.com")
	mallory := svc.CreateUser(t, "mallory@example.com")

	setup, err := svc.GenerateTOTP(ctx, alice.ID)
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	if _, err = svc.GenerateTOTP(ctx, mallory.ID); err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	code, err := totp.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("code: %v", err)
	}

	// A database writer moves alice's sealed secret to mallory.
	stored, err := svc.Users.FindByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("find alice: %v", err)
	}
	if err = svc.Users.SetTOTPSecret(ctx, mallory.ID, stored.TOTPSecret, time.Now()); err != nil {
		t.Fatalf("move secret: %v", err)
	}

	if err = svc.EnableTOTP(ctx, mallory.ID, code); err == nil {
		t.Error("a secret sealed for alice verified for mallory")
	}
	if err = svc.EnableTOTP(ctx, alice.ID, code); err != nil {
		t.Errorf("alice's own secret = %v", err)
	}
}
