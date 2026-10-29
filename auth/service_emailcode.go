package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tokenhash"
)

const (
	// emailCodeKeyPrefix namespaces the attempt counter of the code flow.
	emailCodeKeyPrefix = "emailcode:"

	// emailCodeSaveTries is how often IssueEmailCode retries a code whose salted
	// hash is already stored (an earlier, spent code of the same user).
	emailCodeSaveTries = 3

	// decimalBase is the base of the digits in a code.
	decimalBase = 10
)

var _ EmailCodeAuthenticator = (*Service)(nil)

// emailCodeHash is the stored hash of a code: salted with the kind and the user
// id, so two users holding the same code have different hashes.
func emailCodeHash(userID, code string) string {
	return tokenhash.Sum(string(OTTEmailCode) + ":" + userID + ":" + code)
}

// emailCodeKey is the attempt counter of an address in the context's pool.
func emailCodeKey(ctx context.Context, email string) string {
	return emailCodeKeyPrefix + scope.Pool(ctx) + ":" + foldAddress(email)
}

// randomDigits returns n random decimal digits, leading zeros included.
func randomDigits(n int) (string, error) {
	limit := new(big.Int).Exp(big.NewInt(decimalBase), big.NewInt(int64(n)), nil)
	v, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", fmt.Errorf("auth: email code: random: %w", err)
	}

	return fmt.Sprintf("%0*d", n, v), nil
}

// IssueEmailCode implements EmailCodeAuthenticator.
func (s *Service) IssueEmailCode(ctx context.Context, userID string, length int, ttl time.Duration) (string, error) {
	if length < MinEmailCodeLength || length > MaxEmailCodeLength {
		return "", ErrEmailCodeLength
	}
	// An earlier code must not outlive the one being mailed now.
	if err := s.RevokeOTTs(ctx, userID, OTTEmailCode); err != nil && !errors.Is(err, ErrUnsupported) {
		return "", err
	}
	var saveErr error
	for range emailCodeSaveTries {
		code, err := randomDigits(length)
		if err != nil {
			return "", err
		}
		saveErr = s.otts.SaveOTT(ctx, OneTimeToken{
			ID:        uuid.NewV7().String(),
			UserID:    userID,
			Kind:      OTTEmailCode,
			Hash:      emailCodeHash(userID, code),
			ExpiresAt: time.Now().Add(ttl),
			Shared:    s.sharedOrFalse(ctx),
		})
		if saveErr == nil {
			return code, nil
		}
	}

	return "", fmt.Errorf("auth: save email code: %w", saveErr)
}

// beginEmailCodeAttempt counts one attempt against key before the code is
// checked, so parallel guesses cannot all slip under the limit. Without an
// incrementer it only checks the lockout and failEmailCode records the failure
// afterwards.
func (s *Service) beginEmailCodeAttempt(ctx context.Context, key string, maxAttempts int) error {
	if err := s.limiter.Check(ctx, key); err != nil {
		return fmt.Errorf("auth: check email code attempts: %w", err)
	}
	if s.incrementer == nil {
		return nil
	}
	n, err := s.incrementer.IncrementAttempts(ctx, key)
	if err != nil {
		return fmt.Errorf("auth: count email code attempt: %w", err)
	}
	if n > maxAttempts {
		return ErrLockedOut
	}

	return nil
}

// failEmailCode records a wrong attempt for a limiter that cannot count ahead.
func (s *Service) failEmailCode(ctx context.Context, key string) {
	if s.incrementer == nil {
		_ = s.limiter.RecordFailure(ctx, key)
	}
}

// VerifyEmailCode implements EmailCodeAuthenticator.
func (s *Service) VerifyEmailCode(ctx context.Context, email, code string, maxAttempts int) (string, error) {
	key := emailCodeKey(ctx, email)
	// The lookup comes first for known and unknown addresses alike, so the
	// attempt that locks an address costs the same either way.
	identity, lookupErr := s.lookup.FindByEmail(ctx, email)
	known := lookupErr == nil
	if lookupErr != nil && !errors.Is(lookupErr, ErrNotFound) {
		return "", fmt.Errorf("auth: find user for email code: %w", lookupErr)
	}

	if err := s.beginEmailCodeAttempt(ctx, key, maxAttempts); err != nil {
		if errors.Is(err, ErrLockedOut) && known {
			// Someone is guessing: the outstanding code must not outlast the lock.
			_ = s.RevokeOTTs(ctx, identity.ID, OTTEmailCode)
		}
		return "", err
	}
	if !known {
		s.failEmailCode(ctx, key)
		return "", ErrTokenInvalid
	}

	t, err := s.otts.FindOTTByHash(ctx, emailCodeHash(identity.ID, strings.TrimSpace(code)), OTTEmailCode)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			s.failEmailCode(ctx, key)
			return "", ErrTokenInvalid
		}
		return "", fmt.Errorf("auth: find email code: %w", err)
	}
	if t.UsedAt != nil {
		return "", ErrTokenUsed
	}
	if time.Now().After(t.ExpiresAt) {
		return "", ErrTokenExpired
	}
	if err = s.otts.MarkOTTUsed(ctx, t.ID); err != nil {
		if errors.Is(err, ErrTokenUsed) {
			return "", ErrTokenUsed
		}
		return "", fmt.Errorf("auth: mark email code used: %w", err)
	}
	_ = s.limiter.Reset(ctx, key)

	return identity.ID, nil
}
