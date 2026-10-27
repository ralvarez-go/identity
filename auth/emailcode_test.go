package auth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// emailRig is a rig whose limiter lets the service's own attempt cap decide.
func emailRig(users ...UserIdentity) *rig {
	r := newRig(Config{}, users...)
	r.svc.limiter = newLimiter(1000)
	r.svc.incrementer, _ = r.svc.limiter.(AttemptIncrementer)

	return r
}

func TestEmailCode_IssueAndVerify(t *testing.T) {
	t.Parallel()
	r := emailRig(activeUser("u"))

	code, err := r.svc.IssueEmailCode(ctx, "u", 6, time.Minute)
	if err != nil || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatalf("code = %q, %v; want six digits", code, err)
	}
	mem, ok := r.svc.otts.(*memOTT)
	if !ok || len(mem.m) != 1 {
		t.Fatalf("otts = %T with %d tokens, want one", r.svc.otts, len(mem.m))
	}
	for _, stored := range mem.m {
		if strings.Contains(stored.Hash, code) || stored.Kind != OTTEmailCode || stored.UserID != "u" {
			t.Errorf("stored = %+v: the code must not be stored, only a salted hash", stored)
		}
	}

	id, err := r.svc.VerifyEmailCode(ctx, "u@x.io", " "+code+" ", 5)
	if err != nil || id != "u" {
		t.Fatalf("verify = %q, %v", id, err)
	}
	if _, err = r.svc.VerifyEmailCode(ctx, "u@x.io", code, 5); !errors.Is(err, ErrTokenUsed) {
		t.Errorf("replay: err = %v, want ErrTokenUsed", err)
	}
}

func TestEmailCode_LengthIsConfigurableWithinBounds(t *testing.T) {
	t.Parallel()
	r := emailRig(activeUser("u"))

	for _, n := range []int{MinEmailCodeLength, 8, MaxEmailCodeLength} {
		code, err := r.svc.IssueEmailCode(ctx, "u", n, time.Minute)
		if err != nil || len(code) != n {
			t.Errorf("length %d: code %q, err %v", n, code, err)
		}
	}
	for _, n := range []int{-1, 0, MinEmailCodeLength - 1, MaxEmailCodeLength + 1} {
		if _, err := r.svc.IssueEmailCode(ctx, "u", n, time.Minute); !errors.Is(err, ErrEmailCodeLength) {
			t.Errorf("length %d: err = %v, want ErrEmailCodeLength", n, err)
		}
	}
}

func TestEmailCode_ASaltedHashKeepsTwoUsersCodesApart(t *testing.T) {
	t.Parallel()
	if emailCodeHash("a", "123456") == emailCodeHash("b", "123456") {
		t.Fatal("two users holding the same code share a hash: the unique column would reject the second")
	}
	r := emailRig(activeUser("a"), activeUser("b"))
	codeA, _ := r.svc.IssueEmailCode(ctx, "a", 6, time.Minute)
	codeB, _ := r.svc.IssueEmailCode(ctx, "b", 6, time.Minute)

	// A's code does not open B's account, even when the two differ by luck only.
	if codeA != codeB {
		if _, err := r.svc.VerifyEmailCode(ctx, "b@x.io", codeA, 5); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("another user's code: err = %v, want ErrTokenInvalid", err)
		}
	}
	if id, err := r.svc.VerifyEmailCode(ctx, "a@x.io", codeA, 5); err != nil || id != "a" {
		t.Errorf("own code: %q, %v", id, err)
	}
}

func TestEmailCode_NewCodeRevokesTheOldOne(t *testing.T) {
	t.Parallel()
	r := emailRig(activeUser("u"))
	first, _ := r.svc.IssueEmailCode(ctx, "u", 6, time.Minute)
	second, _ := r.svc.IssueEmailCode(ctx, "u", 6, time.Minute)

	if first != second {
		if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", first, 5); !errors.Is(err, ErrTokenUsed) {
			t.Errorf("the superseded code: err = %v, want ErrTokenUsed (revoked)", err)
		}
	}
	if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", second, 5); err != nil {
		t.Errorf("the current code: %v", err)
	}
}

func TestEmailCode_ExpiredAndUnknown(t *testing.T) {
	t.Parallel()
	r := emailRig(activeUser("u"))
	code, _ := r.svc.IssueEmailCode(ctx, "u", 6, -time.Second) // already expired

	if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", code, 5); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("expired: err = %v, want ErrTokenExpired", err)
	}
	if _, err := r.svc.VerifyEmailCode(ctx, "nobody@x.io", "123456", 5); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("unknown address: err = %v, want ErrTokenInvalid", err)
	}
	if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", "", 5); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("empty code: err = %v, want ErrTokenInvalid", err)
	}
}

func TestEmailCode_GuessingIsBoundedPerAddress(t *testing.T) {
	t.Parallel()
	const maxAttempts = 3
	r := emailRig(activeUser("u"))
	code, _ := r.svc.IssueEmailCode(ctx, "u", 6, time.Minute)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}

	for i := range maxAttempts {
		if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", wrong, maxAttempts); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("attempt %d: err = %v, want ErrTokenInvalid", i+1, err)
		}
	}
	// The next attempt is over the limit, even with the right code, and the
	// outstanding code is revoked so it cannot outlast the lock.
	if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", code, maxAttempts); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("over the limit: err = %v, want ErrLockedOut", err)
	}
	r.svc.limiter = newLimiter(1000) // the lock expires with the limiter's window
	r.svc.incrementer, _ = r.svc.limiter.(AttemptIncrementer)
	if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", code, maxAttempts); !errors.Is(err, ErrTokenUsed) {
		t.Errorf("after the lock: err = %v, want ErrTokenUsed: the code was revoked", err)
	}
}

func TestEmailCode_AnUnknownAddressIsLockedAfterTheSameNumberOfTries(t *testing.T) {
	t.Parallel()
	const maxAttempts = 3
	r := emailRig(activeUser("u"))

	known, unknown := make([]error, 0, maxAttempts+1), make([]error, 0, maxAttempts+1)
	code, _ := r.svc.IssueEmailCode(ctx, "u", 6, time.Minute)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for range maxAttempts + 1 {
		_, ke := r.svc.VerifyEmailCode(ctx, "u@x.io", wrong, maxAttempts)
		_, ue := r.svc.VerifyEmailCode(ctx, "ghost@x.io", wrong, maxAttempts)
		known, unknown = append(known, ke), append(unknown, ue)
	}
	for i := range known {
		if errors.Is(known[i], ErrLockedOut) != errors.Is(unknown[i], ErrLockedOut) ||
			errors.Is(known[i], ErrTokenInvalid) != errors.Is(unknown[i], ErrTokenInvalid) {
			t.Errorf("try %d: known gave %v, unknown gave %v; they must match", i+1, known[i], unknown[i])
		}
	}
}

func TestEmailCode_WorksWithALimiterThatCannotCountAhead(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"))
	r.svc.limiter = counterOnlyLimiter{l: newLimiter(2)}
	r.svc.incrementer = nil
	code, _ := r.svc.IssueEmailCode(ctx, "u", 6, time.Minute)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}

	for range 2 {
		_, _ = r.svc.VerifyEmailCode(ctx, "u@x.io", wrong, 5)
	}
	if _, err := r.svc.VerifyEmailCode(ctx, "u@x.io", code, 5); !errors.Is(err, ErrLockedOut) {
		t.Errorf("err = %v, want ErrLockedOut from the limiter's own threshold", err)
	}
}
