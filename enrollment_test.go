package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

func TestEnrollmentNeedsAFreshSession(t *testing.T) {
	t.Parallel()

	tests := []struct {
		want   error
		claims func(userID string) auth.Claims
		name   string
		window time.Duration
	}{
		{name: "stale", want: auth.ErrStaleSession, claims: func(id string) auth.Claims {
			return staleAfter(id, 24*time.Hour)
		}},
		{name: "impersonated", want: auth.ErrImpersonated, claims: func(id string) auth.Claims {
			c := staleAfter(id, 0)
			c.Actor = "admin"

			return c
		}},
		{name: "personal access token", want: auth.ErrStaleSession, claims: func(id string) auth.Claims {
			return auth.Claims{Subject: id, UserID: id}
		}},
		{name: "token with the age check off", want: auth.ErrStaleSession, window: -1,
			claims: func(id string) auth.Claims {
				return auth.Claims{Subject: id, UserID: id}
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			k := newFlowKit(Config{FreshAgeEnrollment: tt.window})
			u := k.seedUser(t, "enrol@example.com", user.StatusActive)
			claims, ctx := tt.claims(u.ID), context.Background()

			_, totpErr := k.app.GenerateTOTPFresh(ctx, claims)
			_, _, passkeyErr := k.app.BeginWebAuthnRegistrationFresh(ctx, claims)
			for name, err := range map[string]error{
				"generate TOTP":  totpErr,
				"enable TOTP":    k.app.EnableTOTPFresh(ctx, claims, "000000"),
				"begin passkey":  passkeyErr,
				"finish passkey": k.app.FinishWebAuthnRegistrationFresh(ctx, claims, auth.RegistrationCeremony{}, nil),
			} {
				if !errors.Is(err, tt.want) {
					t.Errorf("%s = %v, want %v", name, err, tt.want)
				}
			}
		})
	}
}

func TestEnrollmentAcceptsAFreshSession(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	u := k.seedUser(t, "enrol@example.com", user.StatusActive)

	if _, err := k.app.GenerateTOTPFresh(context.Background(), staleAfter(u.ID, time.Minute)); err != nil {
		t.Errorf("GenerateTOTPFresh = %v, want nil", err)
	}
}
