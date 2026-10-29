package auth

import (
	"context"
	"errors"
	"testing"
)

const (
	stepUpTestEmail = "u1@x.io"
	stepUpTestProof = "proof"
	stepUpTestPass  = "pw"
)

// stepUpConfigCase is one row of TestValidate_StepUpConfig.
type stepUpConfigCase struct {
	verifier ChallengeVerifier
	name     string
	after    int
	wantErr  bool
}

// recordingVerifier records the proofs it checks and answers with err.
type recordingVerifier struct {
	err    error
	proofs []ChallengeProof
}

func (v *recordingVerifier) Verify(_ context.Context, proof ChallengeProof) error {
	v.proofs = append(v.proofs, proof)

	return v.err
}

// stepUpRig builds a rig in which the address may spend after unproven
// failures before a challenge is demanded.
func stepUpRig(after int, v ChallengeVerifier) *rig {
	r := newRig(Config{StepUpAfter: after}, activeUser("u1"))
	r.svc = r.svc.WithExtensions(Extensions{Challenge: v})

	return r
}

func TestAuthenticate_StepUpDemandsProofAfterAddressBudget(t *testing.T) {
	t.Parallel()

	v := &recordingVerifier{}
	r := stepUpRig(2, v)
	attacker := DeviceInfo{IP: "203.0.113.9"}
	fresh := DeviceInfo{IP: "198.51.100.7"}

	// Two failures from one address spend the address-wide budget, however the
	// address is spelled.
	for _, email := range []string{"U1@X.io", " u1@x.io "} {
		if _, err := r.svc.Authenticate(ctx, email, "nope", attacker); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Authenticate(%q) = %v, want ErrInvalidCredentials", email, err)
		}
	}
	if n := r.limiter.counts[stepUpKey(context.Background(), stepUpTestEmail)]; n != 2 {
		t.Fatalf("step-up counter = %d, want 2 (counts: %v)", n, r.limiter.counts)
	}
	if len(v.proofs) != 0 {
		t.Fatalf("verifier called before the budget was spent: %+v", v.proofs)
	}

	// A fresh client IP does not refill the address budget: without a proof the
	// login is refused, and nothing is counted as an attempt.
	if _, err := r.svc.Authenticate(ctx, stepUpTestEmail, "nope", fresh); !errors.Is(err, ErrChallengeRequired) {
		t.Fatalf("failure from a fresh IP = %v, want ErrChallengeRequired", err)
	}
	if n := r.limiter.counts[loginKey(context.Background(), stepUpTestEmail, fresh.IP)]; n != 0 {
		t.Errorf("a refused challenge consumed an attempt: %d", n)
	}
	if n := r.limiter.counts[stepUpKey(context.Background(), stepUpTestEmail)]; n != 2 {
		t.Errorf("a refused challenge grew the budget: %d", n)
	}

	// With a proof the attempt is checked as usual and the budget grows.
	if _, err := r.svc.AuthenticateWithChallenge(
		ctx, stepUpTestEmail, "nope", stepUpTestProof, fresh,
	); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("authentication with a proof = %v, want ErrInvalidCredentials", err)
	}
	want := ChallengeProof{Token: stepUpTestProof, Email: stepUpTestEmail, IP: fresh.IP}
	if len(v.proofs) != 1 || v.proofs[0] != want {
		t.Fatalf("proofs = %+v, want [%+v]", v.proofs, want)
	}
	if n := r.limiter.counts[stepUpKey(context.Background(), stepUpTestEmail)]; n != 3 {
		t.Errorf("step-up counter = %d, want 3", n)
	}
}

func TestAuthenticate_StepUpRejectedProofIsChallengeRequired(t *testing.T) {
	t.Parallel()

	v := &recordingVerifier{err: errBoom}
	r := stepUpRig(1, v)
	dev := DeviceInfo{IP: "203.0.113.9"}

	if _, err := r.svc.Authenticate(ctx, stepUpTestEmail, "nope", dev); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first failure = %v, want ErrInvalidCredentials", err)
	}

	_, err := r.svc.AuthenticateWithChallenge(ctx, stepUpTestEmail, stepUpTestPass, "bad", dev)
	if !errors.Is(err, ErrChallengeRequired) {
		t.Fatalf("err = %v, want it to wrap ErrChallengeRequired", err)
	}
	if !errors.Is(err, errBoom) {
		t.Errorf("err = %v, want it to keep the verifier's cause", err)
	}
	// The refused attempt was neither counted nor checked.
	if n := r.limiter.counts[loginKey(context.Background(), stepUpTestEmail, dev.IP)]; n != 1 {
		t.Errorf("per-IP counter = %d, want 1", n)
	}
	if n := r.limiter.counts[stepUpKey(context.Background(), stepUpTestEmail)]; n != 1 {
		t.Errorf("step-up counter = %d, want 1", n)
	}
}

func TestAuthenticate_StepUpResetsOnSuccessfulLogin(t *testing.T) {
	t.Parallel()

	v := &recordingVerifier{}
	r := stepUpRig(1, v)
	dev := DeviceInfo{IP: "203.0.113.9"}

	if _, err := r.svc.Authenticate(ctx, stepUpTestEmail, "nope", dev); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first failure = %v, want ErrInvalidCredentials", err)
	}
	if _, err := r.svc.Authenticate(ctx, stepUpTestEmail, "nope", dev); !errors.Is(err, ErrChallengeRequired) {
		t.Fatalf("second failure = %v, want ErrChallengeRequired", err)
	}
	if _, err := r.svc.AuthenticateWithChallenge(
		ctx, stepUpTestEmail, stepUpTestPass, stepUpTestProof, dev,
	); err != nil {
		t.Fatalf("sign-in with a proof = %v, want a sign-in", err)
	}
	if n := r.limiter.counts[stepUpKey(context.Background(), stepUpTestEmail)]; n != 0 {
		t.Errorf("step-up counter after a sign-in = %d, want 0", n)
	}
	// A correct password refills the budget for the next run of failures.
	if _, err := r.svc.Authenticate(ctx, stepUpTestEmail, "nope", dev); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("failure after the reset = %v, want ErrInvalidCredentials", err)
	}
}

// TestAuthenticate_StepUpWithoutCounterUsesLockout covers a limiter that does
// not implement AttemptCounter: the lockout of the step-up key is the trigger,
// as with Config.MaxTwoFAAttempts.
func TestAuthenticate_StepUpWithoutCounterUsesLockout(t *testing.T) {
	t.Parallel()

	v := &recordingVerifier{}
	r := stepUpRig(2, v)
	r.svc.counter = nil
	dev := DeviceInfo{IP: "203.0.113.9"}

	for i := range 3 {
		if _, err := r.svc.Authenticate(ctx, stepUpTestEmail, "nope", dev); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	if _, err := r.svc.Authenticate(
		ctx, stepUpTestEmail, "nope", DeviceInfo{IP: "198.51.100.7"},
	); !errors.Is(err, ErrChallengeRequired) {
		t.Fatalf("failure from a fresh IP = %v, want ErrChallengeRequired", err)
	}
}

func TestValidate_StepUpConfig(t *testing.T) {
	t.Parallel()

	v := &recordingVerifier{}
	cases := []stepUpConfigCase{
		{name: "off", after: 0},
		{name: "configured", verifier: v, after: 2},
		{name: "missing verifier", after: 2, wantErr: true},
		{name: "negative budget", verifier: v, after: -1, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(Config{StepUpAfter: tc.after}, activeUser("u1"))
			if tc.verifier != nil {
				r.svc = r.svc.WithExtensions(Extensions{Challenge: tc.verifier})
			}

			err := r.svc.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrChallengeConfig) {
				t.Errorf("Validate() = %v, want it to wrap ErrChallengeConfig", err)
			}
		})
	}
}
