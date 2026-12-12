package auth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// countingTOTP counts how many codes were actually validated.
type countingTOTP struct {
	fakeTOTP
	validations atomic.Int64
}

// epochCache is an in-memory PermCacheEpoch: Invalidate and InvalidateAll bump
// the epoch; SetIfEpoch only writes while it is unchanged.
type epochCache struct {
	m     map[string][]string
	epoch int
}

// failFirstHash fails its first Hash call.
type failFirstHash struct {
	fakeHasher
	hashes int
}

// trimmingTOTP mimics pquerna/otp, which trims whitespace before comparing, so
// only the service's own normalization stands between a padded code and the
// replay guard.
type trimmingTOTP struct{ fakeTOTP }

func (trimmingTOTP) ValidateCode(secret, code string) bool {
	return secret == "SECRET" && strings.TrimSpace(code) == validTOTP
}

func (c *countingTOTP) ValidateCode(secret, code string) bool {
	c.validations.Add(1)
	return c.fakeTOTP.ValidateCode(secret, code)
}

func TestNormalizeTOTPCode(t *testing.T) {
	t.Parallel()
	good := map[string]string{"123456": "123456", " 123456": "123456", "123456\n": "123456", "\t123456 ": "123456"}
	for in, want := range good {
		if got, ok := normalizeTOTPCode(in); !ok || got != want {
			t.Errorf("normalizeTOTPCode(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "12345", "1234567", "12 456", "abcdef", "12345a", "１２３４５６", "+12345", "-12345"} {
		if _, ok := normalizeTOTPCode(in); ok {
			t.Errorf("normalizeTOTPCode(%q) accepted, want invalid", in)
		}
	}
}

func TestVerifyTOTPCode_PaddedVariantsAreReplays(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	svc := r.svc.WithExtensions(Extensions{TOTPReplayGuard: &memReplay{}})
	svc.totp = trimmingTOTP{}

	ok, err := svc.VerifyTOTPCode(ctx, "u", "SECRET", validTOTP)
	if err != nil || !ok {
		t.Fatalf("first use = %v, %v; want accepted", ok, err)
	}
	for _, variant := range []string{validTOTP, " " + validTOTP, validTOTP + "\n", "\t" + validTOTP + " "} {
		if ok, err = svc.VerifyTOTPCode(ctx, "u", "SECRET", variant); err != nil || ok {
			t.Errorf("replay %q = %v, %v; want rejected", variant, ok, err)
		}
	}
	// A padded FIRST use is claimed under the normalized form, too.
	svc2 := r.svc.WithExtensions(Extensions{TOTPReplayGuard: &memReplay{}})
	svc2.totp = trimmingTOTP{}
	if ok, _ = svc2.VerifyTOTPCode(ctx, "u", "SECRET", " "+validTOTP); !ok {
		t.Fatal("padded first use rejected")
	}
	if ok, _ = svc2.VerifyTOTPCode(ctx, "u", "SECRET", validTOTP); ok {
		t.Error("clean code accepted after padded use")
	}
	if ok, _ = svc2.VerifyTOTPCode(ctx, "u", "SECRET", "12345"); ok {
		t.Error("short code accepted")
	}
	if svc2.ValidateTOTPCode("SECRET", "123456 7") {
		t.Error("ValidateTOTPCode accepted a malformed code")
	}
}

func TestCompleteTwoFA_PaddedCodeIsReplay(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	r.svc = r.svc.WithExtensions(Extensions{TOTPReplayGuard: &memReplay{}})
	r.svc.totp = trimmingTOTP{}

	tok := preAuthFor(t, r, "u@x.io")
	if _, err := r.svc.CompleteTwoFA(ctx, tok, validTOTP, DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{" " + validTOTP, validTOTP + "\n"} {
		tok = preAuthFor(t, r, "u@x.io")
		if _, err := r.svc.CompleteTwoFA(ctx, tok, variant, DeviceInfo{}); !errors.Is(err, ErrTOTPInvalid) {
			t.Errorf("replay %q = %v, want ErrTOTPInvalid", variant, err)
		}
	}
}

func TestAuthenticate_LoginKeyDoesNotCollideWithTwoFA(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("victim"))
	tok := preAuthFor(t, r, "victim@x.io")

	// Attack: use the victim's 2FA limiter key as the "email".
	for range 10 {
		_, _ = r.svc.Authenticate(ctx, twoFAKey("victim"), "x", DeviceInfo{})
	}
	if n := r.limiter.counts[twoFAKey("victim")]; n != 0 {
		t.Fatalf("2fa counter of the victim = %d, want 0", n)
	}
	if _, ok := r.preAuth.m[tok]; !ok {
		t.Fatal("victim's pre-auth token was destroyed")
	}
	if _, err := r.svc.CompleteTwoFA(ctx, tok, validTOTP, DeviceInfo{}); err != nil {
		t.Fatalf("victim's 2FA blocked: %v", err)
	}
}

func TestAuthenticate_LoginKeyIsCaseFoldedAndTrimmed(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u1"))
	for _, email := range []string{"U1@X.io", " u1@x.io", "u1@x.io\n"} {
		_, _ = r.svc.Authenticate(ctx, email, "nope", DeviceInfo{})
	}
	if n := r.limiter.counts["login:u1@x.io"]; n != 3 {
		t.Fatalf("shared login counter = %d, want 3 (counts: %v)", n, r.limiter.counts)
	}
	if _, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", DeviceInfo{}); !errors.Is(err, ErrLockedOut) {
		t.Errorf("case variants did not share one counter: %v", err)
	}
}

func TestThrottleMethods_UseLoginNamespace(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u1"))
	if err := r.svc.RecordFailure(ctx, " U1@X.io ", ""); err != nil {
		t.Fatal(err)
	}
	if r.limiter.counts["login:u1@x.io"] != 1 {
		t.Fatalf("RecordFailure key: %v", r.limiter.counts)
	}
	// A caller-supplied 2fa-looking key stays in the login namespace.
	_ = r.svc.RecordFailure(ctx, "2fa:victim", "")
	if r.limiter.counts["2fa:victim"] != 0 || r.limiter.counts["login:2fa:victim"] != 1 {
		t.Fatalf("2fa collision via RecordFailure: %v", r.limiter.counts)
	}
	_ = r.svc.RecordFailure(ctx, "u1@x.io", "")
	_ = r.svc.RecordFailure(ctx, "u1@x.io", "")
	if err := r.svc.CheckAttempts(ctx, "U1@x.io", ""); !errors.Is(err, ErrLockedOut) {
		t.Errorf("CheckAttempts = %v, want ErrLockedOut", err)
	}
	if err := r.svc.ResetAttempts(ctx, "U1@X.IO", ""); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.CheckAttempts(ctx, "u1@x.io", ""); err != nil {
		t.Errorf("after reset = %v", err)
	}

	// The client address is part of the key: a failure recorded for one client
	// does not count for another.
	if err := r.svc.RecordFailure(ctx, "u1@x.io", "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if n := r.limiter.counts["login:u1@x.io|203.0.113.9"]; n != 1 {
		t.Fatalf("client-keyed counter = %d, want 1 (counts: %v)", n, r.limiter.counts)
	}
	if err := r.svc.CheckAttempts(ctx, "u1@x.io", ""); err != nil {
		t.Errorf("another client = %v, want no lockout", err)
	}
}

// TestAuthenticate_LockoutIsPerAddressAndClient checks the lockout a third
// party can trigger: failures from one client no longer lock the account for
// everyone else, which is what made the email-only key a denial of service.
func TestAuthenticate_LockoutIsPerAddressAndClient(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u1"))
	attacker := DeviceInfo{IP: "203.0.113.9", UserAgent: "attempt"}
	owner := DeviceInfo{IP: "198.51.100.7", UserAgent: "owner"}

	for i := range 3 {
		_, err := r.svc.Authenticate(ctx, "u1@x.io", "nope", attacker)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	if n := r.limiter.counts["login:u1@x.io|203.0.113.9"]; n != 3 {
		t.Errorf("attacker's counter after three failures = %d, want 3", n)
	}
	if _, err := r.svc.Authenticate(ctx, "u1@x.io", "nope", attacker); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("attempt 4 = %v, want ErrLockedOut", err)
	}
	// The refused attempt is not counted: only a verified password failure spends
	// the budget, so the counter stays at the limit.
	if n := r.limiter.counts["login:u1@x.io|203.0.113.9"]; n != 3 {
		t.Errorf("attacker's counter after the refusal = %d, want 3", n)
	}

	// The owner, from another address, still signs in.
	if _, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", owner); err != nil {
		t.Fatalf("owner from another address = %v, want a sign-in", err)
	}
	// That success reset the owner's own counter and left the attacker's spent.
	if n := r.limiter.counts["login:u1@x.io|198.51.100.7"]; n != 0 {
		t.Errorf("owner's counter = %d, want 0", n)
	}
	if n := r.limiter.counts["login:u1@x.io|203.0.113.9"]; n != 3 {
		t.Errorf("attacker's counter after the owner's sign-in = %d, want 3", n)
	}
	// And the attacker is still locked out.
	if _, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", attacker); !errors.Is(err, ErrLockedOut) {
		t.Errorf("attacker after the owner's sign-in = %v, want ErrLockedOut", err)
	}
}

func TestCompleteTwoFA_ConcurrentGuessesNeverExceedMax(t *testing.T) {
	t.Parallel()
	const maxAttempts, workers = 5, 64
	r := newRig(Config{MaxTwoFAAttempts: maxAttempts}, totpUser("u"))
	r.limiter.max = 1000
	counting := &countingTOTP{}
	r.svc.totp = counting
	tok := preAuthFor(t, r, "u@x.io")

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Go(func() {
			<-start
			_, _ = r.svc.CompleteTwoFA(ctx, tok, "000000", DeviceInfo{})
		})
	}
	close(start)
	wg.Wait()

	if got := counting.validations.Load(); got > maxAttempts {
		t.Fatalf("%d codes validated, want at most %d", got, maxAttempts)
	}
	if _, ok := r.preAuth.m[tok]; ok {
		t.Error("pre-auth token must be gone once attempts are exhausted")
	}
}

func TestCompleteTwoFA_FallbackWithoutIncrementer(t *testing.T) {
	t.Parallel()
	r := newRig(Config{MaxTwoFAAttempts: 2}, totpUser("u"))
	r.limiter.max = 1000
	r.svc.limiter = counterOnlyLimiter{r.limiter}
	r.svc.incrementer = nil
	tok := preAuthFor(t, r, "u@x.io")
	for range 2 {
		if _, err := r.svc.CompleteTwoFA(ctx, tok, "000000", DeviceInfo{}); !errors.Is(err, ErrTOTPInvalid) {
			t.Fatalf("wrong code = %v", err)
		}
	}
	if _, ok := r.preAuth.m[tok]; ok {
		t.Error("fallback path must still delete the token at the limit")
	}
}

func TestCompleteTwoFA_InactiveAccountRejected(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*UserIdentity){
		"disabled":   func(u *UserIdentity) { u.Disabled = true },
		"unverified": func(u *UserIdentity) { u.Verified = false },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(Config{}, totpUser("u"))
			tok := preAuthFor(t, r, "u@x.io")
			u := r.lookup.byID["u"]
			mutate(&u)
			r.lookup.byID["u"] = u

			res, err := r.svc.CompleteTwoFA(ctx, tok, validTOTP, DeviceInfo{})
			if !errors.Is(err, ErrUserInactive) || res.Pair != nil {
				t.Fatalf("res = %+v, err = %v; want ErrUserInactive and no tokens", res, err)
			}
		})
	}
}

func (c *epochCache) tok() string {
	return string(rune('a' + c.epoch))
}

func (c *epochCache) Get(_ context.Context, id string) (perms []string, ok bool, _ error) {
	v, ok := c.m[id]
	return v, ok, nil
}

func (c *epochCache) Set(_ context.Context, id string, p []string, _ time.Duration) error {
	c.m[id] = p
	return nil
}

func (c *epochCache) Invalidate(_ context.Context, id string) error {
	c.epoch++
	delete(c.m, id)
	return nil
}

func (c *epochCache) InvalidateAll(context.Context) error {
	c.epoch++
	c.m = map[string][]string{}
	return nil
}

func (c *epochCache) GetWithEpoch(_ context.Context, id string) (perms []string, ok bool, epoch string, _ error) {
	v, ok := c.m[id]
	return v, ok, c.tok(), nil
}

func (c *epochCache) SetIfEpoch(_ context.Context, id string, p []string, _ time.Duration, e string) (bool, error) {
	if e != c.tok() {
		return false, nil
	}
	c.m[id] = p
	return true, nil
}

func TestGetPermissionsForUser_InvalidateDuringDBReadIsNotOverwritten(t *testing.T) {
	t.Parallel()
	for name, invalidate := range map[string]func(*Service){
		"per-user": func(s *Service) { _ = s.InvalidatePermCache(ctx, "u") },
		"all":      func(s *Service) { _ = s.InvalidateAllPermCache(ctx) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(Config{}, activeUser("u"))
			cache := &epochCache{m: map[string][]string{}}
			r.svc.permCache, r.svc.permEpoch, r.svc.invalidator = cache, cache, cache
			r.perms.perms = []string{"old"}
			// A role change commits and invalidates while the read is in flight.
			r.perms.onRead = func() {
				r.perms.onRead = nil
				invalidate(r.svc)
			}

			got, err := r.svc.GetPermissionsForUser(ctx, "u")
			if err != nil || len(got) != 1 || got[0] != "old" {
				t.Fatalf("first read = %v, %v", got, err)
			}
			if _, hit, _ := cache.Get(ctx, "u"); hit {
				t.Fatal("stale permission set was cached after the invalidation")
			}
			r.perms.perms = []string{"new"}
			if got, _ = r.svc.GetPermissionsForUser(ctx, "u"); len(got) != 1 || got[0] != "new" {
				t.Fatalf("next read = %v, want the fresh set", got)
			}
			if got, _ = r.svc.GetPermissionsForUser(ctx, "u"); r.perms.calls != 2 || got[0] != "new" {
				t.Errorf("fresh set not cached: calls = %d", r.perms.calls)
			}
		})
	}
}

func TestDummyVerifier_RetriesAfterFailedDerivation(t *testing.T) {
	t.Parallel()
	h := &failFirstHash{}
	d := &dummyVerifier{}
	d.verify(h, "pw")
	if d.hash != "" {
		t.Fatal("hash cached from a failed derivation")
	}
	d.verify(h, "pw")
	if d.hash == "" {
		t.Fatal("hash still empty after a successful retry")
	}
	first := d.hash
	d.verify(h, "pw")
	if d.hash != first || h.hashes != 2 {
		t.Errorf("hash re-derived needlessly: hashes = %d", h.hashes)
	}
}

func (h *failFirstHash) Hash(plain string) (string, error) {
	h.hashes++
	if h.hashes == 1 {
		return "", errBoom
	}
	return "h:" + plain, nil
}

func TestRevokeOTTs(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"), activeUser("v"))
	otts := &memOTT{}
	svc := r.svc.WithExtensions(Extensions{})
	svc.otts = otts

	reset, err := svc.IssueOTT(ctx, "u", OTTPasswordReset, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := svc.IssueOTT(ctx, "u", OTTEmailChange, time.Hour)
	foreign, _ := svc.IssueOTT(ctx, "v", OTTPasswordReset, time.Hour)

	if err = svc.RevokeOTTs(ctx, "u", OTTPasswordReset); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ConsumeOTT(ctx, reset, OTTPasswordReset); !errors.Is(err, ErrTokenUsed) {
		t.Errorf("revoked OTT consume = %v, want ErrTokenUsed", err)
	}
	if _, err = svc.ConsumeOTT(ctx, other, OTTEmailChange); err != nil {
		t.Errorf("other kind revoked: %v", err)
	}
	if _, err = svc.ConsumeOTT(ctx, foreign, OTTPasswordReset); err != nil {
		t.Errorf("other user's OTT revoked: %v", err)
	}

	svc.otts = &fakeOTTs{}
	if err = svc.RevokeOTTs(ctx, "u", OTTPasswordReset); !errors.Is(err, ErrUnsupported) {
		t.Errorf("store without OTTRevoker = %v, want ErrUnsupported", err)
	}
}

// Not parallel: swaps the process-wide slog default.
func TestConfigWarnings_LoggedOncePerService(t *testing.T) { //nolint:paralleltest // swaps slog default
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	r := newRig(Config{}, totpUser("u"))
	for range 3 {
		_, _, _ = r.svc.BeginWebAuthnLogin(ctx, "u@x.io")
		_, _ = r.svc.VerifyTOTPCode(ctx, "u", "SECRET", validTOTP)
	}
	if n := strings.Count(buf.String(), "without a CeremonyStore"); n != 1 {
		t.Errorf("CeremonyStore warning logged %d times, want 1", n)
	}
	if n := strings.Count(buf.String(), "no TOTPReplayGuard"); n != 1 {
		t.Errorf("TOTPReplayGuard warning logged %d times, want 1", n)
	}

	buf.Reset()
	wired := r.svc.WithExtensions(Extensions{CeremonyStore: &memCeremonies{}, TOTPReplayGuard: &memReplay{}})
	wired.warned = &warnings{}
	_, _, _ = wired.BeginWebAuthnLogin(ctx, "u@x.io")
	_, _ = wired.VerifyTOTPCode(ctx, "u", "SECRET", validTOTP)
	if buf.Len() != 0 {
		t.Errorf("warnings logged despite wired extensions: %s", buf.String())
	}
}

func TestAuthenticate_ParallelWrongPasswordsStopAtTheLimit(t *testing.T) {
	t.Parallel()
	// The fake hasher sleeps to widen the race window; the bubble's clock
	// is virtual, so the overlap costs no wall time.
	synctest.Test(t, func(t *testing.T) {
		r := newRig(Config{}, activeUser("u1"))
		r.hasher.delay = 20 * time.Millisecond
		var wg sync.WaitGroup
		var locked atomic.Int32
		const guesses = 40
		for range guesses {
			wg.Go(func() {
				if _, err := r.svc.Authenticate(ctx, "u1@x.io", "nope", DeviceInfo{}); errors.Is(err, ErrLockedOut) {
					locked.Add(1)
				}
			})
		}
		wg.Wait()
		if r.hasher.verifies != r.limiter.max {
			t.Errorf("%d guesses reached the hasher, want exactly the limit of %d", r.hasher.verifies, r.limiter.max)
		}
		if got := int(locked.Load()); got != guesses-r.limiter.max {
			t.Errorf("locked out = %d, want %d", got, guesses-r.limiter.max)
		}
	})
}

func TestAuthenticate_InactiveAccountWithTheRightPasswordIsNotAFailure(t *testing.T) {
	t.Parallel()
	u := activeUser("dis")
	u.Disabled = true
	r := newRig(Config{}, u)
	for range 5 {
		if _, err := r.svc.Authenticate(ctx, "dis@x.io", "pw", DeviceInfo{}); !errors.Is(err, ErrUserInactive) {
			t.Fatalf("err = %v, want ErrUserInactive on every attempt", err)
		}
	}
}

func TestAuthenticate_FailuresAreRecordedAfterTheCheck(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u1"))
	for range 3 {
		_, _ = r.svc.Authenticate(ctx, "u1@x.io", "nope", DeviceInfo{})
	}
	if _, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", DeviceInfo{}); !errors.Is(err, ErrLockedOut) {
		t.Errorf("the recorded failures did not lock out: %v", err)
	}
}

func TestAuthenticate_ExactlyMaxFailuresAreAllowedThenLockedWithoutHashing(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u1"))
	for i := range r.limiter.max {
		if _, err := r.svc.Authenticate(ctx, "u1@x.io", "nope", DeviceInfo{}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	before := r.hasher.verifies
	if _, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", DeviceInfo{}); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("attempt max+1: err = %v, want ErrLockedOut", err)
	}
	if r.hasher.verifies != before {
		t.Errorf("the locked attempt reached the hasher (%d -> %d verifies)", before, r.hasher.verifies)
	}
}
