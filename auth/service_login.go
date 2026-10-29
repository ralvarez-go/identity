package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/identity/v2/scope"
)

// Authenticate implements Authenticator.
//
// Ordering: the account's Disabled/Verified state is evaluated only after the
// password check, and the unknown-email path spends a dummy hash verification,
// so neither the returned error nor the response time reveals whether an
// email is registered or what state it is in to a caller without the password.
//
// The attempt counter is keyed by the address and the client IP, so failures
// from one address cannot lock the account out for another. With a step-up
// challenge configured (Config.StepUpAfter), an address whose unproven
// failures have been spent must pass the challenge first; see
// AuthenticateWithChallenge.
func (s *Service) Authenticate(ctx context.Context, email, password string, device DeviceInfo) (Result, error) {
	return s.authenticate(ctx, email, password, "", device)
}

// AuthenticateWithChallenge implements ChallengeAuthenticator: Authenticate
// carrying the proof a step-up challenge demanded. While the address is within
// Config.StepUpAfter, or no challenge is configured, challenge is ignored.
func (s *Service) AuthenticateWithChallenge(
	ctx context.Context,
	email, password, challenge string,
	device DeviceInfo,
) (Result, error) {
	return s.authenticate(ctx, email, password, challenge, device)
}

// authenticate is the shared body of Authenticate and
// AuthenticateWithChallenge.
func (s *Service) authenticate(
	ctx context.Context,
	email, password, challenge string,
	device DeviceInfo,
) (Result, error) {
	if err := s.checkStepUp(ctx, email, challenge, device.IP); err != nil {
		return Result{}, err
	}
	key := loginKey(ctx, email, device.IP)
	if err := s.beginLoginAttempt(ctx, key); err != nil {
		return Result{}, err
	}

	identity, err := s.lookup.FindByEmail(ctx, email)
	if err != nil {
		s.failLoginAttempt(ctx, email, key)
		if errors.Is(err, ErrNotFound) {
			s.dummyVerify(password)
			return Result{}, ErrInvalidCredentials
		}
		return Result{}, fmt.Errorf("auth: find by email: %w", err)
	}

	if verifyErr := s.hasher.Verify(password, identity.PasswordHash); verifyErr != nil {
		s.failLoginAttempt(ctx, email, key)
		return Result{}, ErrInvalidCredentials
	}

	s.resetStepUp(ctx, email)

	if identity.Disabled || !identity.Verified {
		// The password was right, so the attempt the gate counted is not a failure.
		if s.gate != nil {
			_ = s.limiter.Reset(ctx, key)
		}
		return Result{}, ErrUserInactive
	}

	_ = s.limiter.Reset(ctx, key)

	if identity.TOTPEnabled {
		preAuthToken, issueErr := s.issuePreAuth(ctx, identity.ID)
		if issueErr != nil {
			return Result{}, issueErr
		}
		return Result{PreAuthToken: preAuthToken, NeedsTwoFA: true, User: userInfoFrom(identity)}, nil
	}

	pair, err := s.IssueTokenPair(ctx, identity.ID, device)
	if err != nil {
		return Result{}, err
	}
	return Result{Pair: &pair, User: userInfoFrom(identity)}, nil
}

// beginLoginAttempt gates one password attempt. With an AttemptGate the
// attempt is counted atomically BEFORE the password is verified (record-first),
// so parallel guesses cannot exceed the limit. Without one it only checks the
// lockout, and failLoginAttempt records the failure afterwards.
func (s *Service) beginLoginAttempt(ctx context.Context, key string) error {
	if s.gate != nil {
		if err := s.gate.BeginAttempt(ctx, key); err != nil {
			return fmt.Errorf("auth: begin attempt: %w", err)
		}
		return nil
	}
	if err := s.limiter.Check(ctx, key); err != nil {
		return fmt.Errorf("auth: check attempts: %w", err)
	}
	return nil
}

// failLoginAttempt records a failed password attempt unless beginLoginAttempt
// already counted it, and always grows the address-wide step-up budget.
func (s *Service) failLoginAttempt(ctx context.Context, email, key string) {
	if s.gate == nil {
		_ = s.limiter.RecordFailure(ctx, key)
	}
	s.recordStepUpFailure(ctx, email)
}

// dummyVerify burns one password verification to equalize timing.
func (s *Service) dummyVerify(password string) {
	d := s.dummy
	if d == nil {
		d = &dummyVerifier{}
	}
	d.verify(s.hasher, password)
}

// twoFALocked reports ErrLockedOut when the user's second-factor attempts are
// exhausted, by the limiter's threshold or by MaxTwoFAAttempts when countable.
func (s *Service) twoFALocked(ctx context.Context, key string) error {
	if err := s.limiter.Check(ctx, key); err != nil {
		return fmt.Errorf("auth: check 2fa attempts: %w", err)
	}
	if s.counter == nil {
		return nil
	}
	n, err := s.counter.Attempts(ctx, key)
	if err != nil {
		return fmt.Errorf("auth: count 2fa attempts: %w", err)
	}
	if n >= s.maxTwoFAAttempts() {
		return ErrLockedOut
	}
	return nil
}

func (s *Service) maxTwoFAAttempts() int {
	if s.cfg.MaxTwoFAAttempts <= 0 {
		return DefaultMaxTwoFAAttempts
	}
	return s.cfg.MaxTwoFAAttempts
}

// beginTwoFAAttempt gates one second-factor attempt. With an
// AttemptIncrementer the attempt is counted atomically BEFORE the code is
// validated (record-first), so parallel guesses cannot exceed the limit: the
// attempt is rejected when the new count is above the maximum. It returns the
// new count (0 on the non-atomic fallback). Without one it falls back to the
// racy check / validate / record sequence.
func (s *Service) beginTwoFAAttempt(ctx context.Context, key, preAuthToken string) (int, error) {
	if s.incrementer == nil {
		return 0, s.lockedTwoFA(ctx, key, preAuthToken)
	}
	if err := s.limiter.Check(ctx, key); err != nil {
		if errors.Is(err, ErrLockedOut) {
			_ = s.preAuth.Delete(ctx, preAuthToken)
		}
		return 0, fmt.Errorf("auth: check 2fa attempts: %w", err)
	}
	n, err := s.incrementer.IncrementAttempts(ctx, key)
	if err != nil {
		return 0, fmt.Errorf("auth: count 2fa attempt: %w", err)
	}
	if n > s.maxTwoFAAttempts() {
		_ = s.preAuth.Delete(ctx, preAuthToken)
		return 0, ErrLockedOut
	}
	return n, nil
}

// lockedTwoFA is the non-atomic lock check; it destroys the token on lockout.
func (s *Service) lockedTwoFA(ctx context.Context, key, preAuthToken string) error {
	err := s.twoFALocked(ctx, key)
	if errors.Is(err, ErrLockedOut) {
		_ = s.preAuth.Delete(ctx, preAuthToken)
	}
	return err
}

// failTwoFA handles a wrong code and destroys the pre-auth token once the
// user's attempts are exhausted. attempt is beginTwoFAAttempt's count; when it
// is positive the failure is already recorded.
func (s *Service) failTwoFA(ctx context.Context, key, preAuthToken string, attempt int) {
	if attempt > 0 {
		if attempt >= s.maxTwoFAAttempts() || errors.Is(s.limiter.Check(ctx, key), ErrLockedOut) {
			_ = s.preAuth.Delete(ctx, preAuthToken)
		}
		return
	}
	_ = s.limiter.RecordFailure(ctx, key)
	if errors.Is(s.twoFALocked(ctx, key), ErrLockedOut) {
		_ = s.preAuth.Delete(ctx, preAuthToken)
	}
}

// CompleteTwoFA implements Authenticator.
//
// Wrong codes are limited per user (limiter key "2fa:<userID>", see
// Config.MaxTwoFAAttempts); when the limit is hit the pre-auth token is
// deleted. With an AttemptIncrementer on the limiter every attempt is counted
// atomically before the code is validated, so concurrent guesses cannot exceed
// the limit. With a TOTPReplayGuard a TOTP code is accepted once. The account
// is re-checked after the pre-auth token resolves: a user disabled or
// unverified in the meantime gets ErrUserInactive.
func (s *Service) CompleteTwoFA(ctx context.Context, preAuthToken, code string, device DeviceInfo) (Result, error) {
	userID, ok, err := s.getPreAuth(ctx, preAuthToken)
	if err != nil {
		return Result{}, fmt.Errorf("auth: get pre-auth: %w", err)
	}
	if !ok {
		return Result{}, ErrTokenInvalid
	}

	limitKey := twoFAKey(userID)
	attempt, lockErr := s.beginTwoFAAttempt(ctx, limitKey, preAuthToken)
	if lockErr != nil {
		return Result{}, lockErr
	}

	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		return Result{}, fmt.Errorf("auth: find by id: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return Result{}, ErrUserInactive
	}

	validTOTP := false
	if identity.TOTPEnabled {
		validTOTP, err = s.VerifyTOTPCode(ctx, userID, identity.TOTPSecret, code)
		if err != nil {
			return Result{}, err
		}
	}
	if !validTOTP {
		if err = s.ValidateBackupCode(ctx, userID, code); err != nil {
			if errors.Is(err, ErrBackupCodeInvalid) {
				s.failTwoFA(ctx, limitKey, preAuthToken, attempt)
				return Result{}, ErrTOTPInvalid
			}
			return Result{}, err
		}
	}

	if err = s.preAuth.Delete(ctx, preAuthToken); err != nil {
		return Result{}, fmt.Errorf("auth: consume pre-auth: %w", err)
	}
	_ = s.limiter.Reset(ctx, limitKey)

	pair, err := s.IssueTokenPair(ctx, userID, device)
	if err != nil {
		return Result{}, err
	}
	return Result{Pair: &pair, User: userInfoFrom(identity)}, nil
}

// userInfoFrom projects auth's internal UserIdentity to the client-safe
// UserInfo returned in an AuthResult.
func userInfoFrom(u UserIdentity) *UserInfo {
	return &UserInfo{
		ID: u.ID, Email: u.Email, Name: u.Name, MustChangePassword: u.MustChangePassword,
	}
}

func (s *Service) issuePreAuth(ctx context.Context, userID string) (string, error) {
	token := generateToken(TokenLength)
	if err := s.setPreAuth(ctx, token, userID); err != nil {
		return "", fmt.Errorf("auth: set pre-auth token: %w", err)
	}
	return token, nil
}

// setPreAuth stores the pending second factor with the pool and application
// that began it when the store supports it, so it cannot complete elsewhere.
func (s *Service) setPreAuth(ctx context.Context, token, userID string) error {
	if store, ok := s.preAuth.(ScopedPreAuthStore); ok && scope.HasApplication(ctx) {
		if err := store.SetScoped(
			ctx, token, userID, scope.Pool(ctx), scope.ApplicationID(ctx), s.cfg.PreAuthTTL,
		); err != nil {
			return fmt.Errorf("auth: set scoped pre-auth: %w", err)
		}

		return nil
	}
	if err := s.preAuth.Set(ctx, token, userID, s.cfg.PreAuthTTL); err != nil {
		return fmt.Errorf("auth: set pre-auth: %w", err)
	}

	return nil
}

// getPreAuth reads the pending second factor and refuses one begun in another
// pool or application. A store without the scoped extension keeps the old
// user-only lookup.
func (s *Service) getPreAuth(ctx context.Context, token string) (userID string, ok bool, err error) {
	store, scoped := s.preAuth.(ScopedPreAuthStore)
	if !scoped {
		userID, ok, err := s.preAuth.Get(ctx, token)
		if err != nil {
			return "", false, fmt.Errorf("auth: get pre-auth: %w", err)
		}

		return userID, ok, nil
	}
	userID, poolID, appID, found, err := store.GetScoped(ctx, token)
	if err != nil {
		return "", false, fmt.Errorf("auth: get scoped pre-auth: %w", err)
	}
	if found {
		if poolID != scope.Pool(ctx) || (appID != "" && appID != scope.ApplicationID(ctx)) {
			return "", false, nil
		}

		return userID, true, nil
	}
	// A token stored before the scoped extension lives in the plain map.
	userID, ok, err = s.preAuth.Get(ctx, token)
	if err != nil {
		return "", false, fmt.Errorf("auth: get pre-auth: %w", err)
	}

	return userID, ok, nil
}
