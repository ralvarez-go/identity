package auth

import (
	"context"
	"fmt"
)

// CheckAttempts implements Authenticator. The throttle methods operate on the
// LOGIN namespace: key is the email, trimmed and lower-cased, and stored as
// "login:<email>" (the same counter Authenticate uses). They cannot reach the
// "2fa:" keys. Signatures are unchanged from earlier versions, but counters
// written by them before v1.9 under the raw key are no longer consulted.
func (s *Service) CheckAttempts(ctx context.Context, key string) error {
	if err := s.limiter.Check(ctx, loginKey(key)); err != nil {
		return fmt.Errorf("auth: check attempts: %w", err)
	}
	return nil
}

// RecordFailure implements Authenticator.
func (s *Service) RecordFailure(ctx context.Context, key string) error {
	if err := s.limiter.RecordFailure(ctx, loginKey(key)); err != nil {
		return fmt.Errorf("auth: record failure: %w", err)
	}
	return nil
}

// ResetAttempts implements Authenticator.
func (s *Service) ResetAttempts(ctx context.Context, key string) error {
	if err := s.limiter.Reset(ctx, loginKey(key)); err != nil {
		return fmt.Errorf("auth: reset attempts: %w", err)
	}
	return nil
}
