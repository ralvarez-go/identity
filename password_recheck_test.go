package identity_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// countingPolicy is a breach policy that records what it was asked about, so a
// test can tell a check from a skipped one.
type countingPolicy struct {
	weak  map[string]bool
	calls []string
	mu    sync.Mutex
}

func (p *countingPolicy) CheckPassword(_ context.Context, plain string) error {
	p.mu.Lock()
	p.calls = append(p.calls, plain)
	weak := p.weak[plain]
	p.mu.Unlock()
	if weak {
		return auth.ErrPasswordBreached
	}

	return nil
}

func (p *countingPolicy) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.calls)
}

func TestPasswordRecheck_FlagsABreachedPassword(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	policy := &countingPolicy{weak: map[string]bool{"breached-password": true}}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithPasswordPolicy(policy),
		identity.WithPasswordRecheck(identity.PasswordRecheckConfig{}),
	))
	u := svc.CreateUserWithPassword(t, "weak@example.com", "breached-password")

	res, err := svc.Login(ctx, "weak@example.com", "breached-password", auth.DeviceInfo{})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if res.User == nil || res.User.MustChangePassword {
		t.Fatalf("user = %+v; the flag is only known after the background check", res.User)
	}
	if err = svc.WaitPasswordRechecks(ctx); err != nil {
		t.Fatalf("wait: %v", err)
	}
	stored, err := svc.Users.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if !stored.MustChangePassword || stored.PasswordRecheckedAt == nil {
		t.Fatalf("stored = %+v; want the flag and the check time", stored)
	}

	// The next sign-in carries the flag, and the interval keeps it from
	// checking the same password again.
	res, err = svc.Login(ctx, "weak@example.com", "breached-password", auth.DeviceInfo{})
	if err != nil {
		t.Fatalf("second login: %v", err)
	}
	if res.User == nil || !res.User.MustChangePassword {
		t.Errorf("second login user = %+v, want the flag", res.User)
	}
	if n := policy.count(); n != 1 {
		t.Errorf("policy checks = %d, want 1: the interval already covered it", n)
	}
}

func TestPasswordRecheck_CleanPasswordIsRecordedNotFlagged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	policy := &countingPolicy{}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithPasswordPolicy(policy),
		identity.WithPasswordRecheck(identity.PasswordRecheckConfig{}),
	))
	// Neither word shares a fragment with the default name ("Test User").
	const plain = "correct horse battery"
	u := svc.CreateUserWithPassword(t, "clean@example.com", plain)

	if _, err := svc.Login(ctx, "clean@example.com", plain, auth.DeviceInfo{}); err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := svc.WaitPasswordRechecks(ctx); err != nil {
		t.Fatalf("wait: %v", err)
	}
	stored, err := svc.Users.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if stored.MustChangePassword || stored.PasswordRecheckedAt == nil {
		t.Fatalf("stored = %+v; want no flag and a check time", stored)
	}
}

func TestPasswordRecheck_FlagsAPasswordWithTheAccountIdentity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	policy := &countingPolicy{}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithPasswordPolicy(policy),
		identity.WithPasswordRecheck(identity.PasswordRecheckConfig{}),
	))
	const plain = "anaperez-2026"
	u := svc.CreateUserWithPassword(t, "ana.perez@example.com", plain)

	if _, err := svc.Login(ctx, "ana.perez@example.com", plain, auth.DeviceInfo{}); err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := svc.WaitPasswordRechecks(ctx); err != nil {
		t.Fatalf("wait: %v", err)
	}
	stored, err := svc.Users.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if !stored.MustChangePassword {
		t.Errorf("stored = %+v; want the identity rule to flag it", stored)
	}
}

func TestPasswordRecheck_NeedsAPolicy(t *testing.T) {
	t.Parallel()
	_, err := identity.New(identity.Deps{}, identity.WithPasswordRecheck(identity.PasswordRecheckConfig{}))
	if !errors.Is(err, identity.ErrPasswordRecheckNeedsPolicy) {
		t.Fatalf("err = %v, want ErrPasswordRecheckNeedsPolicy", err)
	}
}
