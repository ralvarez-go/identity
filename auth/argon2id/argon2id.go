// Package argon2id implements auth.PasswordHasher with Argon2id, the memory-hard
// function OWASP recommends for password storage, in the PHC string format
// ($argon2id$v=19$m=...,t=...,p=...$salt$hash). It also verifies bcrypt hashes
// and reports them as needing a rehash, so a deployment moves from bcrypt as its
// users sign in: identity re-hashes a password with the current hasher after a
// successful login.
//
// Argon2id spends memory on every hash, so a flood of logins costs RAM as well
// as CPU. Config.MaxConcurrent bounds how many hashes run at once; size it with
// MemoryKiB so MaxConcurrent × MemoryKiB fits comfortably in the process.
package argon2id

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"go.ralva.dev/identity/v3/auth"
)

const (
	// DefaultMemoryKiB is the memory per hash, in KiB: 19 MiB, the first setting
	// OWASP recommends for Argon2id.
	DefaultMemoryKiB = 19 * 1024
	// DefaultIterations is the number of passes (OWASP's first setting).
	DefaultIterations = 2
	// DefaultParallelism is the number of lanes (OWASP's first setting).
	DefaultParallelism = 1
	// DefaultSaltLength is the salt size in bytes.
	DefaultSaltLength = 16
	// DefaultKeyLength is the derived key size in bytes.
	DefaultKeyLength = 32
	// DefaultMaxPasswordBytes is the longest password accepted. Argon2id has no
	// real limit, but an unbounded one would let a request choose how much to
	// hash.
	DefaultMaxPasswordBytes = 1024

	// maxMemoryKiB, maxIterations and maxParallelism bound what a stored hash may
	// ask Verify to spend, so a corrupt or hostile value cannot exhaust the process.
	maxMemoryKiB   = 1 << 20 // 1 GiB
	maxIterations  = 64
	maxParallelism = 64
	minKiBPerLane  = 8 // Argon2 needs at least 8 KiB per lane
	minSaltLength  = 8
	maxSaltLength  = 64
	minKeyLength   = 16
	maxKeyLength   = 64

	bcryptMaxBytes = 72
	paramCount     = 3 // m, t and p
	prefix         = "$argon2id$"
)

// ErrConfig is returned, wrapped, by New for an unusable configuration.
var ErrConfig = errors.New("argon2id: invalid config")

// errMalformed is the cause of a stored hash that is not a valid PHC string.
var errMalformed = errors.New("malformed hash")

// Config sets the Argon2id parameters. The zero value is OWASP's first
// recommendation.
type Config struct {
	// MemoryKiB is the memory per hash, in KiB. Zero means DefaultMemoryKiB.
	MemoryKiB uint32
	// Iterations is the number of passes. Zero means DefaultIterations.
	Iterations uint32
	// Parallelism is the number of lanes. Zero means DefaultParallelism.
	Parallelism uint8
	// SaltLength and KeyLength are in bytes. Zero means the defaults.
	SaltLength uint32
	KeyLength  uint32
	// MaxConcurrent bounds the hashes (and verifications) running at once; a
	// further caller waits for a slot. Zero means GOMAXPROCS.
	MaxConcurrent int
	// MaxPasswordBytes is the longest password accepted. Zero means
	// DefaultMaxPasswordBytes.
	MaxPasswordBytes int
}

// Hasher implements auth.PasswordHasher and auth.PasswordLengthLimiter.
type Hasher struct {
	slots       chan struct{}
	memory      uint32
	iterations  uint32
	saltLen     uint32
	keyLen      uint32
	maxPassword int
	parallelism uint8
}

// params are the cost parameters a PHC string records.
type params struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
}

// phcParams are the named fields of a PHC string: version, parameters, salt and key.
type phcParams struct {
	version    string
	parameters string
	salt       string
	key        string
}

// New builds a Hasher. It fails with ErrConfig for a parameter outside what
// Argon2id or this package accepts.
func New(cfg Config) (*Hasher, error) {
	h := &Hasher{
		memory: cfg.MemoryKiB, iterations: cfg.Iterations, parallelism: cfg.Parallelism,
		saltLen: cfg.SaltLength, keyLen: cfg.KeyLength, maxPassword: cfg.MaxPasswordBytes,
	}
	if h.memory == 0 {
		h.memory = DefaultMemoryKiB
	}
	if h.iterations == 0 {
		h.iterations = DefaultIterations
	}
	if h.parallelism == 0 {
		h.parallelism = DefaultParallelism
	}
	if h.saltLen == 0 {
		h.saltLen = DefaultSaltLength
	}
	if h.keyLen == 0 {
		h.keyLen = DefaultKeyLength
	}
	if h.maxPassword == 0 {
		h.maxPassword = DefaultMaxPasswordBytes
	}
	concurrent := cfg.MaxConcurrent
	if concurrent == 0 {
		concurrent = runtime.GOMAXPROCS(0)
	}
	switch {
	case concurrent < 0:
		return nil, fmt.Errorf("%w: MaxConcurrent is negative", ErrConfig)
	case h.maxPassword < 0:
		return nil, fmt.Errorf("%w: MaxPasswordBytes is negative", ErrConfig)
	case h.memory > maxMemoryKiB || h.memory < minKiBPerLane*uint32(h.parallelism):
		return nil, fmt.Errorf(
			"%w: MemoryKiB %d must be between %d and %d",
			ErrConfig,
			h.memory,
			minKiBPerLane*uint32(h.parallelism),
			maxMemoryKiB,
		)
	case h.iterations > maxIterations:
		return nil, fmt.Errorf("%w: Iterations %d is above %d", ErrConfig, h.iterations, maxIterations)
	case h.parallelism > maxParallelism:
		return nil, fmt.Errorf("%w: Parallelism %d is above %d", ErrConfig, h.parallelism, maxParallelism)
	case h.saltLen < minSaltLength || h.saltLen > maxSaltLength:
		return nil, fmt.Errorf("%w: SaltLength must be %d to %d bytes", ErrConfig, minSaltLength, maxSaltLength)
	case h.keyLen < minKeyLength || h.keyLen > maxKeyLength:
		return nil, fmt.Errorf("%w: KeyLength must be %d to %d bytes", ErrConfig, minKeyLength, maxKeyLength)
	}
	h.slots = make(chan struct{}, concurrent)

	return h, nil
}

// MaxPasswordBytes implements auth.PasswordLengthLimiter.
func (h *Hasher) MaxPasswordBytes() int {
	return h.maxPassword
}

// Hash derives an Argon2id hash of plain with a fresh random salt, as a PHC
// string.
func (h *Hasher) Hash(plain string) (string, error) {
	if len(plain) > h.maxPassword {
		return "", auth.ErrPasswordTooLong
	}
	salt := make([]byte, h.saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("argon2id: salt: %w", err)
	}
	h.acquire()
	key := argon2.IDKey([]byte(plain), salt, h.iterations, h.memory, h.parallelism, h.keyLen)
	h.release()

	return encode(params{memory: h.memory, iterations: h.iterations, parallelism: h.parallelism}, salt, key), nil
}

// Verify returns nil when plain matches hash, or auth.ErrInvalidCredentials
// when it does not. hash is an Argon2id PHC string, verified with the
// parameters it records, or a bcrypt hash. A password longer than the limit can
// never have been stored, so it is a mismatch without being hashed.
func (h *Hasher) Verify(plain, hash string) error {
	if len(plain) > h.maxPassword {
		return auth.ErrInvalidCredentials
	}
	if isBcrypt(hash) {
		return h.verifyBcrypt(plain, hash)
	}
	p, salt, want, err := decode(hash)
	if err != nil {
		return fmt.Errorf("argon2id: verify: %w", err)
	}
	if len(want) > math.MaxUint32 {
		return auth.ErrInvalidCredentials
	}
	keyLen := uint32(min(len(want), math.MaxUint32))
	h.acquire()
	got := argon2.IDKey([]byte(plain), salt, p.iterations, p.memory, p.parallelism, keyLen)
	h.release()
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return auth.ErrInvalidCredentials
	}

	return nil
}

func (h *Hasher) verifyBcrypt(plain, hash string) error {
	if len(plain) > bcryptMaxBytes {
		return auth.ErrInvalidCredentials // bcrypt cannot have hashed it whole
	}
	h.acquire()
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain))
	h.release()
	if err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return auth.ErrInvalidCredentials
		}

		return fmt.Errorf("argon2id: verify bcrypt: %w", err)
	}

	return nil
}

// NeedsRehash reports whether hash should be replaced at the next successful
// login: a bcrypt hash, a malformed one, or an Argon2id hash made with lower
// memory, fewer passes, fewer lanes or a shorter salt or key than this Hasher
// uses.
func (h *Hasher) NeedsRehash(hash string) bool {
	p, salt, key, err := decode(hash)
	if err != nil {
		return true
	}

	return p.memory < h.memory || p.iterations < h.iterations || p.parallelism < h.parallelism ||
		int64(len(salt)) < int64(h.saltLen) || int64(len(key)) < int64(h.keyLen)
}

func (h *Hasher) acquire() {
	h.slots <- struct{}{}
}

func (h *Hasher) release() {
	<-h.slots
}

func isBcrypt(hash string) bool {
	return strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") ||
		strings.HasPrefix(hash, "$2y$") || strings.HasPrefix(hash, "$2x$")
}

func encode(p params, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("%sv=%d$m=%d,t=%d,p=%d$%s$%s", prefix, argon2.Version, p.memory, p.iterations, p.parallelism,
		b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decode parses a PHC string. The parameters are bounded so a corrupt hash
// cannot make Verify spend unbounded memory or time.
func decode(hash string) (p params, salt, key []byte, err error) {
	if !strings.HasPrefix(hash, prefix) {
		return params{}, nil, nil, fmt.Errorf("%w: not an argon2id hash", errMalformed)
	}
	fields, err := parsePHC(hash[len(prefix):])
	if err != nil {
		return params{}, nil, nil, err
	}
	if fields.version != "v="+strconv.Itoa(argon2.Version) {
		return params{}, nil, nil, fmt.Errorf("%w: unsupported version %q", errMalformed, fields.version)
	}
	if p, err = decodeParams(fields.parameters); err != nil {
		return params{}, nil, nil, err
	}
	b64 := base64.RawStdEncoding
	if salt, err = b64.DecodeString(fields.salt); err != nil || len(salt) < minSaltLength || len(salt) > maxSaltLength {
		return params{}, nil, nil, fmt.Errorf("%w: salt", errMalformed)
	}
	if key, err = b64.DecodeString(fields.key); err != nil || len(key) < minKeyLength || len(key) > maxKeyLength {
		return params{}, nil, nil, fmt.Errorf("%w: key", errMalformed)
	}

	return p, salt, key, nil
}

// parsePHC splits a PHC string without a leading prefix into its named fields.
func parsePHC(s string) (phcParams, error) {
	version, rest, ok := strings.Cut(s, "$")
	if !ok {
		return phcParams{}, fmt.Errorf("%w: wrong number of fields", errMalformed)
	}
	parameters, rest, ok := strings.Cut(rest, "$")
	if !ok {
		return phcParams{}, fmt.Errorf("%w: wrong number of fields", errMalformed)
	}
	salt, key, ok := strings.Cut(rest, "$")
	if !ok || strings.Contains(key, "$") {
		return phcParams{}, fmt.Errorf("%w: wrong number of fields", errMalformed)
	}

	return phcParams{version: version, parameters: parameters, salt: salt, key: key}, nil
}

func decodeParams(s string) (params, error) {
	var p params
	seen := 0
	for kv := range strings.SplitSeq(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil {
			return params{}, fmt.Errorf("%w: parameter %q", errMalformed, kv)
		}
		switch k {
		case "m":
			p.memory = uint32(n)
		case "t":
			p.iterations = uint32(n)
		case "p":
			if n > maxParallelism {
				return params{}, fmt.Errorf("%w: parallelism %d", errMalformed, n)
			}
			p.parallelism = uint8(n)
		default:
			return params{}, fmt.Errorf("%w: unknown parameter %q", errMalformed, k)
		}
		seen++
	}
	if seen != paramCount || p.parallelism == 0 || p.iterations == 0 || p.iterations > maxIterations ||
		p.memory > maxMemoryKiB || p.memory < minKiBPerLane*uint32(p.parallelism) {
		return params{}, fmt.Errorf("%w: parameters out of range", errMalformed)
	}

	return p, nil
}
