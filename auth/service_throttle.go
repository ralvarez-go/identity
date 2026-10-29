package auth

import (
	"context"
	"fmt"
)

// CheckAttempts implements Authenticator. The throttle methods operate on the
// LOGIN namespace with the same key Authenticate builds: email is the address,
// trimmed and lower-cased, and ip the client address the attempt came from
// (DeviceInfo.IP). An empty ip keeps the account-wide counter of earlier
// versions. They cannot reach the "2fa:" keys, and counters written before v1.9
// under the raw key are no longer consulted.
func (s *Service) CheckAttempts(ctx context.Context, email, ip string) error {
	if err := s.limiter.Check(ctx, loginKey(ctx, email, ip)); err != nil {
		return fmt.Errorf("auth: check attempts: %w", err)
	}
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
