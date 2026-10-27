package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// addPasskey stores a credential for the user, as a finished registration would.
func addPasskey(t *testing.T, svc *identitytest.Service, userID, id string) {
	t.Helper()
	err := svc.Store.SaveCredential(context.Background(), auth.Credential{
		ID: id, UserID: userID, PublicKey: []byte("pk-" + id), CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDeleteWebAuthnCredential_KeepsTheLastWayIn(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t)
	ctx := context.Background()

	// With a password, any passkey can go.
	withPassword := svc.CreateUser(t, "pw@example.com")
	addPasskey(t, svc, withPassword.ID, "pw-1")
	if err := svc.DeleteWebAuthnCredential(ctx, withPassword.ID, "pw-1"); err != nil {
		t.Errorf("a user with a password was refused: %v", err)
	}

	// Without a password, the last passkey stays; another one lets the first go.
	only := svc.CreateUser(t, "pk@example.com")
	if err := svc.Users.SetPasswordHash(ctx, only.ID, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	addPasskey(t, svc, only.ID, "pk-1")
	if err := svc.DeleteWebAuthnCredential(ctx, only.ID, "pk-1"); !errors.Is(err, auth.ErrLastSignInMethod) {
		t.Fatalf("last passkey: err = %v, want ErrLastSignInMethod", err)
	}
	if creds, _ := svc.ListWebAuthnCredentials(ctx, only.ID); len(creds) != 1 {
		t.Fatalf("the refused delete removed the credential: %+v", creds)
	}
	addPasskey(t, svc, only.ID, "pk-2")
	if err := svc.DeleteWebAuthnCredential(ctx, only.ID, "pk-1"); err != nil {
		t.Errorf("with a second passkey the first was refused: %v", err)
	}
	if err := svc.DeleteWebAuthnCredential(ctx, only.ID, "pk-2"); !errors.Is(err, auth.ErrLastSignInMethod) {
		t.Errorf("the remaining passkey: err = %v, want ErrLastSignInMethod", err)
	}
}
