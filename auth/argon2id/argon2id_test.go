package argon2id_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/argon2id"
)

// referenceHash was produced on 2026-10-28 by argon2-cffi 25.1.0, which wraps
// the reference C implementation (phc-winner-argon2), with
// PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32,
// salt_len=16) and the password "correct horse battery staple". It pins the
// format an implementation other than x/crypto writes and reads.
//
// The reverse direction was checked by hand the same day: argon2-cffi verified
// this adapter's output ($argon2id$v=19$m=64,t=1,p=1$x69W…$ATPz…), so both ends
// of the encoding agree.
const referenceHash = "$argon2id$v=19$m=19456,t=2,p=1$" +
	"pLNvFOuGjXOPtdagLsLNig$XYphoNM3CTWHQRTHAvJvLKcWC6sFD3xm76K2UNFsRC4"

var (
	_ auth.PasswordHasher        = (*argon2id.Hasher)(nil)
	_ auth.PasswordLengthLimiter = (*argon2id.Hasher)(nil)
)

// fast keeps the tests quick; the parameters are the minimum Argon2 accepts.
func fast(t *testing.T, mut func(*argon2id.Config)) *argon2id.Hasher {
	t.Helper()
	cfg := argon2id.Config{MemoryKiB: 64, Iterations: 1, Parallelism: 1}
	if mut != nil {
		mut(&cfg)
	}
	h, err := argon2id.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return h
}

func TestHasher_RoundTripAndFormat(t *testing.T) {
	t.Parallel()
	h := fast(t, nil)
	hash, err := h.Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=64,t=1,p=1$") || strings.Count(hash, "$") != 5 {
		t.Fatalf("hash = %q, want a PHC string recording its parameters", hash)
	}
	if err = h.Verify("correct horse battery staple", hash); err != nil {
		t.Errorf("right password: %v", err)
	}
	if err = h.Verify("correct horse battery stapl", hash); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("wrong password: %v, want ErrInvalidCredentials", err)
	}
	other, _ := h.Hash("correct horse battery staple")
	if other == hash {
		t.Error("two hashes of one password are equal: the salt is not random")
	}
}

func TestHasher_MatchesTheReferenceDerivation(t *testing.T) {
	t.Parallel()
	// Build a PHC string by hand with the library, as another implementation
	// would, and check this Hasher verifies it: the format is the standard one.
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("hunter2-hunter2"), salt, 3, 128, 2, 32)
	b64 := base64.RawStdEncoding
	hash := "$argon2id$v=19$m=128,t=3,p=2$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(key)
	if err := fast(t, nil).Verify("hunter2-hunter2", hash); err != nil {
		t.Errorf("a standard PHC hash with other parameters: %v", err)
	}
}

func TestHasher_VerifiesAHashFromTheReferenceImplementation(t *testing.T) {
	t.Parallel()
	if err := fast(t, nil).Verify("correct horse battery staple", referenceHash); err != nil {
		t.Errorf("a hash from the reference implementation: %v", err)
	}
	if err := fast(t, nil).Verify(
		"correct horse battery stapl",
		referenceHash,
	); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("a wrong password: %v, want ErrInvalidCredentials", err)
	}
}

func TestHasher_VerifiesWithTheStoredParameters(t *testing.T) {
	t.Parallel()
	old := fast(t, func(c *argon2id.Config) { c.MemoryKiB, c.Iterations = 64, 1 })
	hash, _ := old.Hash("pw-for-the-test")
	stronger := fast(t, func(c *argon2id.Config) { c.MemoryKiB, c.Iterations = 256, 3 })

	if err := stronger.Verify("pw-for-the-test", hash); err != nil {
		t.Errorf("a hash made at lower cost must still verify: %v", err)
	}
	if !stronger.NeedsRehash(hash) {
		t.Error("a lower-cost hash should need a rehash")
	}
	fresh, _ := stronger.Hash("pw-for-the-test")
	if stronger.NeedsRehash(fresh) {
		t.Error("a current hash should not need a rehash")
	}
	if old.NeedsRehash(fresh) {
		t.Error("a hash made at higher cost should not need a rehash")
	}
}

func TestHasher_BcryptHashesVerifyAndAreRehashed(t *testing.T) {
	t.Parallel()
	h := fast(t, nil)
	legacy, err := bcrypt.GenerateFromPassword([]byte("old-password-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Verify("old-password-1", string(legacy)); err != nil {
		t.Errorf("bcrypt hash: %v", err)
	}
	if err = h.Verify("old-password-2", string(legacy)); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("bcrypt wrong password: %v", err)
	}
	if !h.NeedsRehash(string(legacy)) {
		t.Error("a bcrypt hash must be reported for rehash")
	}
	// Past bcrypt's 72 bytes the stored hash cannot be for this password.
	if err = h.Verify(strings.Repeat("a", 80), string(legacy)); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("long password vs bcrypt: %v, want ErrInvalidCredentials", err)
	}
}

func TestHasher_RejectsMalformedHashes(t *testing.T) {
	t.Parallel()
	h := fast(t, nil)
	good, _ := h.Hash("pw-for-the-test")
	parts := strings.Split(good, "$")
	for name, bad := range map[string]string{
		"empty":         "",
		"plain":         "not-a-hash",
		"wrong algo":    strings.Replace(good, "argon2id", "argon2i", 1),
		"old version":   strings.Replace(good, "v=19", "v=16", 1),
		"missing field": strings.Join(parts[:5], "$"),
		"bad base64":    strings.Join(append(append([]string{}, parts[:4]...), "!!!", parts[5]), "$"),
		"short salt":    strings.Join(append(append([]string{}, parts[:4]...), "AAAA", parts[5]), "$"),
		"zero lanes":    strings.Replace(good, "p=1", "p=0", 1),
		"huge memory":   strings.Replace(good, "m=64", "m=4000000000", 1),
		"many passes":   strings.Replace(good, "t=1", "t=1000", 1),
		"unknown param": strings.Replace(good, "p=1", "p=1,x=1", 1),
	} {
		if err := h.Verify("pw-for-the-test", bad); err == nil || errors.Is(err, auth.ErrInvalidCredentials) {
			t.Errorf("%s: %v, want a malformed-hash error (not a plain mismatch)", name, err)
		}
		if !h.NeedsRehash(bad) {
			t.Errorf("%s: a malformed hash must be reported for rehash", name)
		}
	}
}

func TestHasher_PasswordLimit(t *testing.T) {
	t.Parallel()
	h := fast(t, func(c *argon2id.Config) { c.MaxPasswordBytes = 200 })
	if h.MaxPasswordBytes() != 200 || fast(t, nil).MaxPasswordBytes() != argon2id.DefaultMaxPasswordBytes {
		t.Fatal("MaxPasswordBytes mismatch")
	}
	long := strings.Repeat("é", 90) // 180 bytes: past bcrypt's 72, inside the limit
	hash, err := h.Hash(long)
	if err != nil {
		t.Fatalf("a long password must hash: %v", err)
	}
	if err = h.Verify(long, hash); err != nil {
		t.Errorf("long password: %v", err)
	}
	// Two long passwords that share their first 72 bytes are different passwords.
	if err = h.Verify(long[:170]+"zz", hash); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("a password differing after byte 72 must not match: %v", err)
	}
	if _, err = h.Hash(strings.Repeat("a", 201)); !errors.Is(err, auth.ErrPasswordTooLong) {
		t.Errorf("past the limit: %v, want ErrPasswordTooLong", err)
	}
	if err = h.Verify(strings.Repeat("a", 201), hash); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("verify past the limit: %v", err)
	}
}

func TestNew_ValidatesTheConfig(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]argon2id.Config{
		"memory below the lane minimum": {MemoryKiB: 8, Parallelism: 2},
		"memory too large":              {MemoryKiB: 2 << 20},
		"too many passes":               {Iterations: 65},
		"too many lanes":                {Parallelism: 65},
		"short salt":                    {SaltLength: 4},
		"short key":                     {KeyLength: 8},
		"negative concurrency":          {MaxConcurrent: -1},
		"negative password limit":       {MaxPasswordBytes: -1},
	} {
		if _, err := argon2id.New(cfg); !errors.Is(err, argon2id.ErrConfig) {
			t.Errorf("%s: %v, want ErrConfig", name, err)
		}
	}
	if _, err := argon2id.New(argon2id.Config{}); err != nil {
		t.Errorf("zero config: %v", err)
	}
}

func TestHasher_BoundsConcurrentWork(t *testing.T) {
	t.Parallel()
	h := fast(t, func(c *argon2id.Config) { c.MaxConcurrent = 2 })
	hash, _ := h.Hash("pw-for-the-test")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() { errs <- h.Verify("pw-for-the-test", hash) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("a queued verification failed: %v", err)
		}
	}
}
