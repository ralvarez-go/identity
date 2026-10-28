package identity_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

func TestLoginCanonicalizesTheAddress(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc := identitytest.NewTestService(t)
	svc.CreateUser(t, "ana@example.com")
	dev := auth.DeviceInfo{IP: "203.0.113.9"}

	// A padded, differently-cased address still finds the account.
	if _, err := svc.Login(ctx, "  ANA@Example.COM ", svc.Password, dev); err != nil {
		t.Fatalf("login with a padded address: %v", err)
	}

	// The lockout counter is the canonical address, so the variants share it.
	for range 5 {
		if _, err := svc.Login(ctx, " ANA@example.com", "wrong", dev); err == nil {
			t.Fatal("expected a failed login")
		}
	}
	if _, err := svc.Login(ctx, "ana@EXAMPLE.com", svc.Password, dev); !errors.Is(
		err, auth.ErrLockedOut,
	) {
		t.Fatalf("err = %v, want ErrLockedOut", err)
	}
}

func TestRequestEmailChangeStoresTheCanonicalAddress(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "old@example.com")
	claims := auth.Claims{UserID: u.ID, AuthTime: time.Now()}

	if err := svc.RequestEmailChangeFresh(ctx, claims, "  New@Example.COM "); err != nil {
		t.Fatalf("request email change: %v", err)
	}
	stored, err := svc.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if stored.PendingEmail == nil || *stored.PendingEmail != "new@example.com" {
		t.Fatalf("pending = %v, want new@example.com", stored.PendingEmail)
	}

	// The old address gets the notice and the new one the verification, both
	// as the canonical string.
	msgs := svc.Mailer.Sent()
	if len(msgs) != 2 {
		t.Fatalf("mails = %d, want 2", len(msgs))
	}
	var to []string
	for _, m := range msgs {
		for _, a := range m.To {
			to = append(to, strings.Trim(a.String(), "<>"))
		}
	}
	if !slices.Contains(to, "new@example.com") {
		t.Errorf("no mail to the canonical address: %v", to)
	}
}

func TestRequestPasswordResetUsesTheCanonicalAddress(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc := identitytest.NewTestService(t)
	svc.CreateUser(t, "reset@example.com")

	if err := svc.RequestPasswordReset(ctx, " Reset@Example.COM\t"); err != nil {
		t.Fatalf("request password reset: %v", err)
	}
	msg, ok := svc.Mailer.Last()
	if !ok || len(msg.To) != 1 || strings.Trim(msg.To[0].String(), "<>") != "reset@example.com" {
		t.Fatalf("mail = %+v, want one message to reset@example.com", msg)
	}
	if _, err := svc.FindUserByEmail(ctx, "  RESET@example.com "); err != nil {
		t.Errorf("find by padded address: %v", err)
	}
}
