package auth

import (
	"context"
	"errors"
	"fmt"
)

// ChallengeProof is what a client presents to satisfy a step-up challenge
// before a password login: the proof the front end obtained (for example a
// CAPTCHA response token) with the context of the attempt.
type ChallengeProof struct {
	// Token is the opaque proof the client obtained. It is never empty: a
	// missing proof is ErrChallengeRequired and no verifier sees it.
	Token string
	// Email is the address the client typed for the login, as typed
	// (unvalidated), so a verifier can bind the proof to it when its provider
	// supports that.
	Email string
	// IP is the client address of the attempt, empty when the caller does not
	// know it.
	IP string
}

// ChallengeVerifier checks the proof a client presents when a step-up
// challenge is demanded. Implement it over the provider the front end uses
// (Cloudflare Turnstile, hCaptcha, reCAPTCHA, ...).
//
// Verify must return nil only for a valid, unspent proof. Return an error for
// an invalid proof and for a provider failure alike: the login fails closed, so
// a verifier outage blocks challenged logins until it recovers, and until the
// address's failure window ends.
type ChallengeVerifier interface {
	// Verify checks proof for the login it accompanies.
	Verify(ctx context.Context, proof ChallengeProof) error
}

// ChallengeAuthenticator is CredentialAuthenticator plus the step-up variant.
// It is deliberately not part of Authenticator, so adding it is not a breaking
// change for outside implementations; callers type-assert for it, as with
// OtherSessionTerminator.
type ChallengeAuthenticator interface {
	// AuthenticateWithChallenge is Authenticate carrying the proof a step-up
	// challenge demanded. With no verifier configured, or while the address is
	// within Config.StepUpAfter, challenge is ignored.
	AuthenticateWithChallenge(
		ctx context.Context, email, password, challenge string, device DeviceInfo,
	) (Result, error)
}

// stepUpActive reports whether a step-up challenge can be demanded. Both a
// verifier and a positive budget are needed; Service.Validate refuses the
// mismatched combinations at startup.
func (s *Service) stepUpActive() bool {
	return s.challenge != nil && s.cfg.StepUpAfter > 0
}

// checkStepUp enforces the address-wide budget: once email has spent its
// unproven login budget, a request without an acceptable proof is refused with
// ErrChallengeRequired. It runs before the per-IP lockout, so a client from a
// fresh address cannot keep guessing by rotating its IP.
//
// A missing or rejected proof is not a password attempt: it is neither verified
// nor counted. Only a real credential failure grows the budget.
func (s *Service) checkStepUp(ctx context.Context, email, challenge, ip string) error {
	if !s.stepUpActive() {
		return nil
	}
	required, err := s.stepUpRequired(ctx, email)
	if err != nil {
		return err
	}
	if !required {
		return nil
	}
	if challenge == "" {
		return ErrChallengeRequired
	}
	if err := s.challenge.Verify(ctx, ChallengeProof{Token: challenge, Email: email, IP: ip}); err != nil {
		return fmt.Errorf("%w: %w", ErrChallengeRequired, err)
	}

	return nil
}

// stepUpRequired reports whether email has spent Config.StepUpAfter unproven
// failures in the limiter's current window. It counts through the optional
// AttemptCounter when the limiter offers one (the budget is then independent of
// the limiter's own threshold); otherwise the limiter's lockout of the
// step-up key is the signal, as with Config.MaxTwoFAAttempts.
func (s *Service) stepUpRequired(ctx context.Context, email string) (bool, error) {
	key := stepUpKey(ctx, email)
	if s.counter != nil {
		n, err := s.counter.Attempts(ctx, key)
		if err != nil {
			return false, fmt.Errorf("auth: count step-up attempts: %w", err)
		}

		return n >= s.cfg.StepUpAfter, nil
	}

	err := s.limiter.Check(ctx, key)
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, ErrLockedOut):
		return true, nil
	default:
		return false, fmt.Errorf("auth: check step-up attempts: %w", err)
	}
}

// recordStepUpFailure counts one unproven password failure for email across
// every client IP. It is called for credential failures only; a refused
// challenge never reaches it.
func (s *Service) recordStepUpFailure(ctx context.Context, email string) {
	if !s.stepUpActive() {
		return
	}
	_ = s.limiter.RecordFailure(ctx, stepUpKey(ctx, email))
}

// resetStepUp clears the address-wide budget after a correct password: the
// user proved ownership, so the next failures start from zero.
func (s *Service) resetStepUp(ctx context.Context, email string) {
	if !s.stepUpActive() {
		return
	}
	_ = s.limiter.Reset(ctx, stepUpKey(ctx, email))
}

// checkStepUpConfig is the startup gate for Config.StepUpAfter and the
// ChallengeVerifier wired through WithExtensions.
func (s *Service) checkStepUpConfig() error {
	switch {
	case s.cfg.StepUpAfter < 0:
		return fmt.Errorf("%w: Config.StepUpAfter must not be negative", ErrChallengeConfig)
	case s.cfg.StepUpAfter > 0 && s.challenge == nil:
		return fmt.Errorf("%w: Config.StepUpAfter > 0 needs Extensions.Challenge", ErrChallengeConfig)
	default:
		return nil
	}
}
