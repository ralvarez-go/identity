package auth

import (
	"context"
	"errors"
	"fmt"
)

// CheckAttempts implements Authenticator. The throttle methods operate on the
// LOGIN namespace with the same key Authenticate builds: email is the address,
// trimmed and lower-cased, and ip the client address the attempt came from
// (DeviceInfo.IP). An empty ip keeps the account-wide counter of earlier
// versions. They cannot reach the "2fa:" keys, and counters written before v1.9
// under the raw key are no longer consulted.
//
// A lockout is a LockedOutError carrying the time left in the window when the
// limiter can report it, so a transport can answer Retry-After; errors.Is with
// ErrLockedOut still matches.
func (s *Service) CheckAttempts(ctx context.Context, email, ip string) error {
	key := loginKey(ctx, email, ip)
	err := s.limiter.Check(ctx, key)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrLockedOut) || s.window == nil {
		return fmt.Errorf("auth: check attempts: %w", err)
	}
	wait, waitErr := s.window.RetryAfter(ctx, key)
	if waitErr != nil || wait <= 0 {
		return fmt.Errorf("auth: check attempts: %w", err)
	}

	return &LockedOutError{Wait: wait}
}

// VerifyPasswordThrottled is VerifyPassword under the attempt limiter, for a
// caller who is already signed in and re-proves the password. subject names the
// budget, apart from the sign-in counters of any address. Attempts of one subject
// run one at a time, failures are counted and a success clears them. A spent
// budget is ErrLockedOut without verifying; a limiter that cannot be asked or
// written is an error.
func (s *Service) VerifyPasswordThrottled(ctx context.Context, subject, plain, hash string) error {
	key := "reauth:" + loginKey(ctx, subject, "")
	release, err := s.logins.acquire(ctx, key)
	if err != nil {
		return fmt.Errorf("auth: wait for the password slot: %w", err)
	}
	defer release()

	if err = s.limiter.Check(ctx, key); err != nil {
		return fmt.Errorf("auth: check attempts: %w", err)
	}
	if verifyErr := s.VerifyPassword(plain, hash); verifyErr != nil {
		if recordErr := s.limiter.RecordFailure(ctx, key); recordErr != nil {
			return fmt.Errorf("auth: record failure: %w", recordErr)
		}

		return verifyErr
	}
	// A counter left behind only costs the user budget.
	_ = s.limiter.Reset(ctx, key)

	return nil
}

// RecordFailure implements Authenticator.
func (s *Service) RecordFailure(ctx context.Context, email, ip string) error {
	if err := s.limiter.RecordFailure(ctx, loginKey(ctx, email, ip)); err != nil {
		return fmt.Errorf("auth: record failure: %w", err)
	}
	return nil
}

// ResetAttempts implements Authenticator.
func (s *Service) ResetAttempts(ctx context.Context, email, ip string) error {
	if err := s.limiter.Reset(ctx, loginKey(ctx, email, ip)); err != nil {
		return fmt.Errorf("auth: reset attempts: %w", err)
	}
	return nil
}
