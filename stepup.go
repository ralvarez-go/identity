package identity

import (
	"github.com/ralvarezdev/identity/v2/auth"
)

// DefaultStepUpAfter is the number of wrong passwords tolerated for one address,
// across client IPs, before WithStepUp demands a challenge.
const DefaultStepUpAfter = 5

// StepUpConfig enables the login step-up challenge. After After wrong passwords
// for one address (counted across every client IP, in the window of the
// configured AttemptLimiter), a login must carry a proof the Verifier accepts;
// until then the proof is ignored.
//
// The per-IP login lockout cannot cap a distributed attacker, or one holding a
// large IPv6 prefix, because each address brings its own budget. This
// address-wide budget closes that gap at the cost of asking a legitimate user
// who has spent it to solve a challenge.
type StepUpConfig struct {
	// Verifier checks the proof the client obtained (a CAPTCHA response token,
	// say). Required: WithStepUp with a nil Verifier leaves the service
	// unrunnable and New reports auth.ErrChallengeConfig.
	Verifier auth.ChallengeVerifier
	// After is the number of wrong passwords tolerated for an address before
	// the challenge is demanded. Zero selects DefaultStepUpAfter; a negative
	// value is rejected by New.
	After int
}

// WithStepUp demands a step-up challenge (a CAPTCHA) before an address spends
// more than StepUpConfig.After wrong passwords, on top of the per-IP lockout.
// A login over that budget returns auth.ErrChallengeRequired until it carries a
// proof the verifier accepts; call LoginWithChallenge from a route that reads
// the proof from the client.
func WithStepUp(c StepUpConfig) Option {
	return func(cfg *Config) {
		after := c.After
		if after == 0 {
			after = DefaultStepUpAfter
		}
		cfg.Auth.StepUpAfter = after
		cfg.AuthExtensions.Challenge = c.Verifier
	}
}
