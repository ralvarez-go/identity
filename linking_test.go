package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// claimsFor signs the user in and returns the claims of the access token, as
// the HTTP layer would after validating it.
func claimsFor(t *testing.T, svc *identitytest.Service, email string) auth.Claims {
	t.Helper()
	res := svc.LoginAs(t, email)
	claims, err := svc.ValidateAccessToken(context.Background(), res.Pair.Access)
	if err != nil {
		t.Fatal(err)
	}

	return claims
}

// link stores a linked account for the user directly, as an earlier flow would.
func link(t *testing.T, svc *identitytest.Service, userID, provider, subject string) auth.Account {
	t.Helper()
	acct, err := svc.Store.SaveAccount(context.Background(), auth.Account{
		ID: provider + "-" + subject, UserID: userID, Provider: provider, Subject: subject,
		Email: subject + "@" + provider + ".example", EmailVerified: true, SealedTokens: "enc:v1:secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	return acct
}

func TestLinkedAccounts_ListsASafeView(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t)
	ctx := context.Background()
	u := svc.CreateUser(t, "me@example.com")
	other := svc.CreateUser(t, "other@example.com")
	link(t, svc, u.ID, "google", "g-1")
	link(t, svc, u.ID, "github", "h-1")
	link(t, svc, other.ID, "google", "g-2")

	got, err := svc.LinkedAccounts(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Provider != "github" || got[1].Provider != "google" {
		t.Fatalf("accounts = %+v, want the user's own two, ordered by provider", got)
	}
	if got[1].ID != "google-g-1" || got[1].Email != "g-1@google.example" || !got[1].EmailVerified {
		t.Errorf("view = %+v", got[1])
	}
	if none, err := svc.LinkedAccounts(ctx, "nobody"); err != nil || len(none) != 0 {
		t.Errorf("unknown user = %+v, %v; want an empty list", none, err)
	}
}

func TestUnlinkAccount_RemovesTheUsersOwnAccount(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t)
	ctx := context.Background()
	u := svc.CreateUser(t, "me@example.com")
	other := svc.CreateUser(t, "other@example.com")
	mine := link(t, svc, u.ID, "google", "g-1")
	theirs := link(t, svc, other.ID, "google", "g-2")
	claims := claimsFor(t, svc, "me@example.com")

	// Another user's account is "not found", and stays.
	if err := svc.UnlinkAccount(ctx, claims, theirs.ID); !errors.Is(err, auth.ErrAccountNotFound) {
		t.Errorf("foreign account: err = %v, want ErrAccountNotFound", err)
	}
	if err := svc.UnlinkAccount(ctx, claims, "no-such-id"); !errors.Is(err, auth.ErrAccountNotFound) {
		t.Errorf("unknown id: err = %v, want ErrAccountNotFound", err)
	}
	if got, _ := svc.LinkedAccounts(ctx, other.ID); len(got) != 1 {
		t.Fatalf("a foreign unlink touched the other user: %+v", got)
	}

	// With a password the only account can go.
	if err := svc.UnlinkAccount(ctx, claims, mine.ID); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	if got, _ := svc.LinkedAccounts(ctx, u.ID); len(got) != 0 {
		t.Errorf("accounts after unlink = %+v", got)
	}
}

func TestUnlinkAccount_NeedsAFreshSession(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "me@example.com")
	acct := link(t, svc, u.ID, "google", "g-1")
	claims := claimsFor(t, svc, "me@example.com")
	claims.AuthTime = time.Now().Add(-time.Hour)

	if err := svc.UnlinkAccount(context.Background(), claims, acct.ID); !errors.Is(err, auth.ErrStaleSession) {
		t.Fatalf("err = %v, want ErrStaleSession", err)
	}
	if got, _ := svc.LinkedAccounts(context.Background(), u.ID); len(got) != 1 {
		t.Errorf("a stale session unlinked the account: %+v", got)
	}
}

func TestUnlinkAccount_KeepsTheLastWayIn(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t)
	ctx := context.Background()
	u := svc.CreateUser(t, "me@example.com")
	claims := claimsFor(t, svc, "me@example.com")
	if err := svc.Users.SetPasswordHash(ctx, u.ID, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	first := link(t, svc, u.ID, "google", "g-1")

	if err := svc.UnlinkAccount(ctx, claims, first.ID); !errors.Is(err, auth.ErrLastSignInMethod) {
		t.Fatalf("only account, no password: err = %v, want ErrLastSignInMethod", err)
	}
	// A passkey is a way in too.
	addPasskey(t, svc, u.ID, "pk-1")
	second := link(t, svc, u.ID, "github", "h-1")
	if err := svc.UnlinkAccount(ctx, claims, first.ID); err != nil {
		t.Fatalf("with a passkey and another account: %v", err)
	}
	if err := svc.DeleteWebAuthnCredential(ctx, u.ID, "pk-1"); err != nil {
		t.Fatalf("with an account left the passkey can go: %v", err)
	}
	if err := svc.UnlinkAccount(ctx, claims, second.ID); !errors.Is(err, auth.ErrLastSignInMethod) {
		t.Errorf("the last account: err = %v, want ErrLastSignInMethod", err)
	}
}

func TestLinking_NeedsAnAccountStore(t *testing.T) {
	t.Parallel()
	// A service built with no account store reports it, instead of guessing.
	svc := identitytest.NewTestService(t, identitytest.WithoutAccounts())

	if _, err := svc.LinkedAccounts(context.Background(), "u"); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("LinkedAccounts: %v, want ErrUnsupported", err)
	}
	if err := svc.UnlinkAccount(
		context.Background(),
		auth.Claims{UserID: "u"},
		"a",
	); !errors.Is(
		err,
		auth.ErrUnsupported,
	) {
		t.Errorf("UnlinkAccount: %v, want ErrUnsupported", err)
	}
}
