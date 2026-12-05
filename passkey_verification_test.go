package identity_test

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
)

func TestEmailFirstPasskeyLoginAsksForTOTPWithoutUserVerification(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		skipUV     bool
		totp       bool
		wantSecond bool
	}{
		{name: "touch only, TOTP enabled", skipUV: true, totp: true, wantSecond: true},
		{name: "verified, TOTP enabled", totp: true},
		{name: "touch only, no TOTP", skipUV: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			svc := identitytest.NewTestService(t)
			u := svc.CreateUser(t, "touch@example.com")
			pk := enroll(t, svc, u.ID)
			if tt.totp {
				setup, err := svc.GenerateTOTP(ctx, u.ID)
				if err != nil {
					t.Fatalf("generate TOTP: %v", err)
				}
				code, err := totp.GenerateCode(setup.Secret, time.Now())
				if err != nil {
					t.Fatalf("code: %v", err)
				}
				if err = svc.EnableTOTP(ctx, u.ID, code); err != nil {
					t.Fatalf("enable TOTP: %v", err)
				}
			}
			pk.SkipUserVerification = tt.skipUV

			options, ceremony, err := svc.BeginWebAuthnLogin(ctx, "touch@example.com")
			if err != nil {
				t.Fatalf("begin login: %v", err)
			}
			assertion, err := pk.Assert(options)
			if err != nil {
				t.Fatal(err)
			}
			res, err := svc.FinishWebAuthnLoginFor(ctx, "", ceremony, assertion, auth.DeviceInfo{})
			if err != nil {
				t.Fatalf("finish login: %v", err)
			}
			if res.NeedsTwoFA != tt.wantSecond || (res.Pair == nil) != tt.wantSecond {
				t.Errorf("result: needs 2FA %v, pair %v, want second factor %v",
					res.NeedsTwoFA, res.Pair != nil, tt.wantSecond)
			}
		})
	}
}
