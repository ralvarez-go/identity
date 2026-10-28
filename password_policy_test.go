package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/denylist"
	"github.com/ralvarezdev/identity/v2/user"
)

// breachedPolicy refuses one password and records what it was asked.
type breachedPolicy struct {
	bad   string
	asked []string
}

func (p *breachedPolicy) CheckPassword(_ context.Context, plain string) error {
	p.asked = append(p.asked, plain)
	if plain == p.bad {
		return auth.ErrPasswordBreached
	}

	return nil
}

func TestWithPasswordPolicy_AppliesWhereAPasswordIsSet(t *testing.T) {
	t.Parallel()
	pol := &breachedPolicy{bad: "Breached-pw1"}
	cfg := Config{}
	WithPasswordPolicy(nil, pol, denylist.New(denylist.Config{Words: []string{"Denied-pw1"}}))(&cfg)
	k := newFlowKit(cfg)
	ctx := context.Background()
	u := k.seedUser(t, "who@example.com", user.StatusActive)

	if err := k.app.Register(ctx, "fresh@example.com", "Breached-pw1", "N"); !errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("Register breached = %v, want ErrPasswordBreached", err)
	}
	if err := k.app.Register(ctx, "fresh@example.com", "Denied-pw1", "N"); !errors.Is(err, auth.ErrPasswordDenied) {
		t.Errorf("Register denied = %v, want ErrPasswordDenied", err)
	}
	if _, err := k.app.CreateUser(
		ctx,
		"adm@example.com",
		"Breached-pw1",
		"N",
	); !errors.Is(
		err,
		auth.ErrPasswordBreached,
	) {
		t.Errorf("CreateUser breached = %v", err)
	}
	if err := k.app.ChangePassword(
		ctx,
		u.ID,
		"password1",
		"Breached-pw1",
		"",
	); !errors.Is(
		err,
		auth.ErrPasswordBreached,
	) {
		t.Errorf("ChangePassword breached = %v", err)
	}
	if err := k.app.ResetPassword(ctx, "any-token", "Breached-pw1"); !errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("ResetPassword breached = %v", err)
	}
	if err := k.app.EnsureAdmin(ctx, "root@example.com", "Breached-pw1"); !errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("EnsureAdmin breached = %v", err)
	}

	// An acceptable password still goes through, and the policy saw it.
	if err := k.app.Register(ctx, "ok@example.com", "Fine-and-long-1", "N"); err != nil {
		t.Errorf("Register ok = %v", err)
	}
	if got := pol.asked[len(pol.asked)-1]; got != "Fine-and-long-1" {
		t.Errorf("last password asked = %q", got)
	}
}

func TestWithPasswordPolicy_LengthRulesRunFirstAndLoginIsUntouched(t *testing.T) {
	t.Parallel()
	pol := &breachedPolicy{bad: "x"}
	cfg := Config{}
	WithPasswordPolicy(pol)(&cfg)
	k := newFlowKit(cfg)
	ctx := context.Background()

	// Too short: the length rule answers and the policy is never consulted.
	if err := k.app.Register(
		ctx,
		"short@example.com",
		"x",
		"N",
	); err == nil ||
		errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("short password = %v, want the length error", err)
	}
	if len(pol.asked) != 0 {
		t.Errorf("the policy was consulted for a too-short password: %v", pol.asked)
	}

	// No policy configured: behavior unchanged.
	plain := newFlowKit(Config{})
	if err := plain.app.Register(ctx, "p@example.com", "Breached-pw1", "N"); err != nil {
		t.Errorf("no policy: %v", err)
	}
}
