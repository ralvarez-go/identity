package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/user"
)

// staleAfter returns claims whose last authentication was age ago.
func staleAfter(userID string, age time.Duration) auth.Claims {
	return auth.Claims{UserID: userID, AuthTime: time.Now().Add(-age)}
}

// freshWindowCalls runs the three sensitive actions with the given claims and
// reports, per action, whether the freshness gate refused them.
func freshWindowCalls(t *testing.T, cfg Config, claims func(userID string) auth.Claims) map[string]bool {
	t.Helper()
	k := newFlowKit(cfg)
	u := k.seedUser(t, "fresh@example.com", user.StatusActive)
	ctx := context.Background()

	stale := map[string]bool{}
	record := func(name string, err error) {
		stale[name] = errors.Is(err, auth.ErrStaleSession)
	}
	record("totp", k.app.DisableTOTPFresh(ctx, claims(u.ID)))
	record("email", k.app.RequestEmailChangeFresh(ctx, claims(u.ID), "new@example.com"))
	record("delete", k.app.DeleteAccountFresh(ctx, claims(u.ID)))

	return stale
}

func TestFreshWindowsInheritTheSharedAgeWhenUnset(t *testing.T) {
	t.Parallel()
	stale := freshWindowCalls(t, Config{FreshSessionAge: time.Hour}, func(id string) auth.Claims {
		return staleAfter(id, 2*time.Hour)
	})
	for name, refused := range stale {
		if !refused {
			t.Errorf("%s: a login two hours old must be refused under a one-hour shared age", name)
		}
	}
}

func TestFreshWindowOverridesApplyPerAction(t *testing.T) {
	t.Parallel()
	cfg := Config{FreshSessionAge: time.Hour, FreshAgeDeleteAccount: time.Minute}

	stale := freshWindowCalls(t, cfg, func(id string) auth.Claims {
		return staleAfter(id, 10*time.Minute)
	})
	if !stale["delete"] {
		t.Error("account deletion has a one-minute window: a ten-minute login must be refused")
	}
	if stale["totp"] {
		t.Error("TOTP disable inherits the one-hour shared age: a ten-minute login must pass")
	}
	if stale["email"] {
		t.Error("email change inherits the one-hour shared age: a ten-minute login must pass")
	}
}

func TestFreshWindowCanBeLongerThanTheSharedAge(t *testing.T) {
	t.Parallel()
	cfg := Config{FreshSessionAge: time.Minute, FreshAgeTOTPDisable: time.Hour}

	stale := freshWindowCalls(t, cfg, func(id string) auth.Claims {
		return staleAfter(id, 10*time.Minute)
	})
	if stale["totp"] {
		t.Error("TOTP disable has an hour: a ten-minute login must pass though the shared age is a minute")
	}
	if !stale["delete"] {
		t.Error("account deletion inherits the one-minute shared age: a ten-minute login must be refused")
	}
}

func TestFreshWindowNegativeDisablesTheCheckForThatAction(t *testing.T) {
	t.Parallel()
	cfg := Config{FreshSessionAge: time.Minute, FreshAgeEmailChange: -1}

	stale := freshWindowCalls(t, cfg, func(id string) auth.Claims {
		return staleAfter(id, 24*time.Hour)
	})
	if stale["email"] {
		t.Error("a negative email-change window disables the check: a day-old login must pass")
	}
	if !stale["totp"] {
		t.Error("TOTP disable still uses the one-minute shared age: a day-old login must be refused")
	}
}

func TestFreshWindowDefaultsAreTheSharedDefault(t *testing.T) {
	t.Parallel()
	cfg := Config{}
	cfg.setDefaults()

	if cfg.FreshSessionAge != DefaultFreshSessionAge {
		t.Fatalf("shared age = %v, want %v", cfg.FreshSessionAge, DefaultFreshSessionAge)
	}
	for name, got := range map[string]time.Duration{
		"totp":   cfg.FreshAgeTOTPDisable,
		"email":  cfg.FreshAgeEmailChange,
		"delete": cfg.FreshAgeDeleteAccount,
	} {
		if got != DefaultFreshSessionAge {
			t.Errorf("%s window = %v, want the shared default %v", name, got, DefaultFreshSessionAge)
		}
	}
}
