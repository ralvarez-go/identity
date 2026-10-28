package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// captchaVerifier accepts one proof token and records every proof it sees.
type captchaVerifier struct {
	proofs []auth.ChallengeProof
}

func (v *captchaVerifier) Verify(_ context.Context, proof auth.ChallengeProof) error {
	v.proofs = append(v.proofs, proof)
	if proof.Token != "captcha-ok" {
		return errors.New("captcha: invalid response")
	}

	return nil
}

func TestLoginWithChallenge_DemandsProofOverTheAddressBudget(t *testing.T) {
	t.Parallel()

	v := &captchaVerifier{}
	svc := identitytest.NewTestService(t, identitytest.WithOptions(
		identity.WithStepUp(identity.StepUpConfig{Verifier: v, After: 2}),
	))
	svc.CreateUser(t, "stepup@example.com")
	ctx := context.Background()
	attacker := auth.DeviceInfo{IP: "203.0.113.9"}
	fresh := auth.DeviceInfo{IP: "198.51.100.7"}

	for i := range 2 {
		if _, err := svc.Login(
			ctx, "stepup@example.com", "nope", attacker,
		); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("failure %d = %v, want ErrInvalidCredentials", i+1, err)
		}
	}

	// The correct password from another address is still refused without a
	// proof: the budget is per address, not per client.
	if _, err := svc.Login(ctx, "stepup@example.com", svc.Password, fresh); !errors.Is(err, auth.ErrChallengeRequired) {
		t.Fatalf("login without a proof = %v, want ErrChallengeRequired", err)
	}
	if len(v.proofs) != 0 {
		t.Fatalf("verifier called without a proof: %+v", v.proofs)
	}

	res, err := svc.LoginWithChallenge(ctx, "stepup@example.com", svc.Password, fresh, "captcha-ok")
	if err != nil {
		t.Fatalf("LoginWithChallenge: %v", err)
	}
	if res.Pair == nil || res.User == nil || res.User.Email != "stepup@example.com" {
		t.Fatalf("result = %+v, want a signed-in user", res)
	}
	if len(v.proofs) != 1 || v.proofs[0].Token != "captcha-ok" || v.proofs[0].IP != fresh.IP {
		t.Fatalf("proofs = %+v, want the client's proof, email and IP", v.proofs)
	}

	// The sign-in cleared the budget: a new wrong password is a credential
	// failure again, not a challenge.
	if _, err := svc.Login(ctx, "stepup@example.com", "nope", fresh); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("failure after the reset = %v, want ErrInvalidCredentials", err)
	}
}

func TestLoginWithChallenge_IgnoresTheProofWithoutStepUp(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t)
	svc.CreateUser(t, "plain@example.com")
	ctx := context.Background()

	for range 10 {
		_, _ = svc.Login(ctx, "plain@example.com", "nope", auth.DeviceInfo{IP: "203.0.113.9"})
	}
	// The per-IP lockout still applies, and no challenge is ever demanded.
	if _, err := svc.Login(ctx, "plain@example.com", svc.Password, auth.DeviceInfo{IP: "198.51.100.7"}); err != nil {
		t.Fatalf("sign-in from another address = %v, want a sign-in", err)
	}
	if _, err := svc.LoginWithChallenge(
		ctx, "plain@example.com", svc.Password, auth.DeviceInfo{IP: "198.51.100.7"}, "ignored",
	); err != nil {
		t.Errorf("LoginWithChallenge without step-up = %v, want a sign-in", err)
	}
}
