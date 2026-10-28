package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/ratelimit"
	"github.com/ralvarezdev/ratelimit/memory"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// brokenLimiter always fails, as an unreachable store would.
type brokenLimiter struct{}

func (brokenLimiter) Allow(context.Context, string) (ratelimit.Result, error) {
	return ratelimit.Result{}, errors.New("valkey unreachable")
}

// threePerHour is a memory limiter for "3 per hour".
func threePerHour(t *testing.T) *memory.Limiter {
	t.Helper()
	l, err := memory.New(ratelimit.PerWindow(3, time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	return l
}

func TestFlowLimit_PasswordResetIsPerAddressAndNeutral(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithFlowLimit(identity.FlowPasswordReset, threePerHour(t)),
	))
	svc.CreateUser(t, "known@example.com")
	ctx := context.Background()

	for i := range 3 {
		if err := svc.RequestPasswordReset(ctx, "known@example.com"); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}
	if svc.Mailer.Len() != 3 {
		t.Fatalf("mails = %d, want 3", svc.Mailer.Len())
	}

	// The same address, spelled differently, shares the budget.
	err := svc.RequestPasswordReset(ctx, "  Known@Example.com ")
	var limited *identity.RateLimitedError
	if !errors.Is(err, identity.ErrRateLimited) || !errors.As(err, &limited) {
		t.Fatalf("4th request = %v, want ErrRateLimited", err)
	}
	if limited.Flow != identity.FlowPasswordReset || limited.RetryAfter <= 0 {
		t.Errorf("limited = %+v", limited)
	}
	if svc.Mailer.Len() != 3 {
		t.Errorf("a limited request sent mail: %d", svc.Mailer.Len())
	}

	// An address with no account is limited the same way, so the limit says
	// nothing about whether an account exists.
	for i := range 3 {
		if err = svc.RequestPasswordReset(ctx, "nobody@example.com"); err != nil {
			t.Fatalf("unknown request %d: %v", i+1, err)
		}
	}
	if err = svc.RequestPasswordReset(ctx, "nobody@example.com"); !errors.Is(err, identity.ErrRateLimited) {
		t.Errorf("4th unknown request = %v, want ErrRateLimited", err)
	}

	// Another address has its own budget.
	svc.CreateUser(t, "other@example.com")
	if err = svc.RequestPasswordReset(ctx, "other@example.com"); err != nil {
		t.Errorf("another address was limited: %v", err)
	}
}

func TestFlowLimit_RegisterResendAndEmailChange(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithFlowLimit(identity.FlowRegister, threePerHour(t)),
		identity.WithFlowLimit(identity.FlowResendVerification, threePerHour(t)),
		identity.WithFlowLimit(identity.FlowEmailChange, threePerHour(t)),
	))
	ctx := context.Background()
	u := svc.CreateUser(t, "me@example.com")

	for i := range 3 {
		if err := svc.Register(ctx, "new@example.com", "long-enough-password", "New"); err != nil {
			t.Fatalf("register %d: %v", i+1, err)
		}
		if err := svc.ResendVerification(ctx, "new@example.com"); err != nil {
			t.Fatalf("resend %d: %v", i+1, err)
		}
		if err := svc.RequestEmailChangeFresh(
			ctx,
			auth.Claims{UserID: u.ID, AuthTime: time.Now()},
			"moved@example.com",
		); err != nil {
			t.Fatalf("email change %d: %v", i+1, err)
		}
	}
	if err := svc.Register(
		ctx,
		"new@example.com",
		"long-enough-password",
		"New",
	); !errors.Is(
		err,
		identity.ErrRateLimited,
	) {
		t.Errorf("register = %v, want ErrRateLimited", err)
	}
	if err := svc.ResendVerification(ctx, "new@example.com"); !errors.Is(err, identity.ErrRateLimited) {
		t.Errorf("resend = %v, want ErrRateLimited", err)
	}
	if err := svc.RequestEmailChangeFresh(
		ctx,
		auth.Claims{UserID: u.ID, AuthTime: time.Now()},
		"moved@example.com",
	); !errors.Is(
		err,
		identity.ErrRateLimited,
	) {
		t.Errorf("email change = %v, want ErrRateLimited", err)
	}
	// The flows do not share a budget with each other.
	if err := svc.RequestPasswordReset(ctx, "new@example.com"); err != nil {
		t.Errorf("an unlimited flow was limited: %v", err)
	}
}

func TestFlowLimit_FailsOpenOnALimiterError(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithFlowLimit(identity.FlowPasswordReset, brokenLimiter{}),
	))
	svc.CreateUser(t, "known@example.com")

	for i := range 5 {
		if err := svc.RequestPasswordReset(context.Background(), "known@example.com"); err != nil {
			t.Fatalf("request %d with a broken limiter: %v", i+1, err)
		}
	}
	if svc.Mailer.Len() != 5 {
		t.Errorf("mails = %d, want 5: an outage must not block recovery", svc.Mailer.Len())
	}
}

func TestFlowLimit_NoLimiterMeansUnlimitedAndNilIsIgnored(t *testing.T) {
	t.Parallel()
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithFlowLimit(identity.FlowPasswordReset, nil),
	))
	svc.CreateUser(t, "known@example.com")
	for i := range 10 {
		if err := svc.RequestPasswordReset(context.Background(), "known@example.com"); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}
}
