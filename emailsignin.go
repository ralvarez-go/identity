package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

// ErrEmailSignInConfig is returned by New for an email sign-in configuration
// that cannot work: no flow enabled, a negative or out-of-range interval or
// count, a composer that cannot build the messages, or an authenticator without
// the capabilities the flow needs.
var ErrEmailSignInConfig = errors.New("app: invalid email sign-in config")

// EmailSignInConfig turns on sign-in by proving control of an email address:
// a link (MagicLink) or a short code (EmailCode) mailed to it. Off unless
// passed to New with WithEmailSignIn; neither flow creates accounts. Every
// interval and count is a field, none is fixed: a zero value takes the default
// constant, a negative or out-of-range one makes New fail with
// ErrEmailSignInConfig.
//
// The lockout window of the code flow is the window of the AttemptLimiter the
// service is wired with (Deps.Limiter), so it is set where that limiter is
// built; the per-address request limits are WithFlowLimit with FlowMagicLink
// and FlowEmailCode.
type EmailSignInConfig struct {
	// MagicLinkTTL is how long a magic-link token lives; zero means
	// DefaultMagicLinkTTL.
	MagicLinkTTL time.Duration
	// EmailCodeTTL is how long a code lives; zero means DefaultEmailCodeTTL.
	EmailCodeTTL time.Duration
	// EmailCodeLength is the number of digits of a code, between
	// auth.MinEmailCodeLength and auth.MaxEmailCodeLength; zero means
	// DefaultEmailCodeLength.
	EmailCodeLength int
	// EmailCodeMaxAttempts is how many wrong codes an address may try inside
	// the limiter's window before it is locked out and the outstanding code is
	// revoked; zero means DefaultEmailCodeMaxAttempts.
	EmailCodeMaxAttempts int
	// MagicLink enables RequestMagicLink and FinishMagicLink.
	MagicLink bool
	// EmailCode enables RequestEmailCode and FinishEmailCode.
	EmailCode bool
}

// WithEmailSignIn enables the sign-in-by-email flows in cfg. The composer must
// implement SignInEmailComposer (the default and link composers do) and the
// authenticator the capabilities the flows use; New reports a missing one with
// ErrEmailSignInConfig.
func WithEmailSignIn(cfg EmailSignInConfig) Option {
	return func(c *Config) { c.emailSignIn = &cfg }
}

// initEmailSignIn validates and defaults the email sign-in configuration. It
// does nothing when the flows are not enabled.
func (a *Service) initEmailSignIn() error {
	cfg := a.cfg.emailSignIn
	if cfg == nil {
		return nil
	}
	es := *cfg
	switch {
	case !es.MagicLink && !es.EmailCode:
		return fmt.Errorf("%w: enable MagicLink, EmailCode or both", ErrEmailSignInConfig)
	case es.MagicLinkTTL < 0, es.EmailCodeTTL < 0:
		return fmt.Errorf("%w: a TTL cannot be negative", ErrEmailSignInConfig)
	case es.EmailCodeMaxAttempts < 0:
		return fmt.Errorf("%w: EmailCodeMaxAttempts cannot be negative", ErrEmailSignInConfig)
	case es.EmailCodeLength != 0 && (es.EmailCodeLength < auth.MinEmailCodeLength || es.EmailCodeLength > auth.MaxEmailCodeLength):
		return fmt.Errorf("%w: EmailCodeLength must be between %d and %d", ErrEmailSignInConfig,
			auth.MinEmailCodeLength, auth.MaxEmailCodeLength)
	}
	_, plain := a.compose.(SignInEmailComposer)
	_, scoped := a.compose.(ContextSignInEmailComposer)
	if !plain && !scoped {
		return fmt.Errorf("%w: the EmailComposer does not implement SignInEmailComposer", ErrEmailSignInConfig)
	}
	if _, ok := a.authn.(auth.ExternalAuthenticator); !ok {
		return fmt.Errorf("%w: the authenticator cannot sign in an externally identified user", ErrEmailSignInConfig)
	}
	if _, ok := a.authn.(auth.EmailCodeAuthenticator); es.EmailCode && !ok {
		return fmt.Errorf("%w: the authenticator cannot issue and verify email codes", ErrEmailSignInConfig)
	}
	if es.MagicLinkTTL == 0 {
		es.MagicLinkTTL = DefaultMagicLinkTTL
	}
	if es.EmailCodeTTL == 0 {
		es.EmailCodeTTL = DefaultEmailCodeTTL
	}
	if es.EmailCodeLength == 0 {
		es.EmailCodeLength = DefaultEmailCodeLength
	}
	if es.EmailCodeMaxAttempts == 0 {
		es.EmailCodeMaxAttempts = DefaultEmailCodeMaxAttempts
	}
	a.emailSignIn = &es

	return nil
}

// RequestMagicLink mails a sign-in link to the account with that address. It
// answers the same success for every address, as RequestPasswordReset does: an
// unknown, suspended or deleted address gets no mail and no error, and the
// FlowMagicLink limit, charged before the lookup, is the same for all of them.
// Set Config.AsyncMail to also remove the latency difference. An earlier unused
// link of the user stops working. It returns auth.ErrUnsupported when the flow
// is not enabled and ErrRateLimited when the limit is spent.
func (a *Service) RequestMagicLink(ctx context.Context, emailAddr string) error {
	es := a.emailSignIn
	if es == nil || !es.MagicLink {
		return auth.ErrUnsupported
	}

	return a.requestEmailSignIn(
		ctx,
		FlowMagicLink,
		"request magic link",
		emailAddr,
		func(ctx context.Context, u user.User) error {
			a.revokeOTTs(ctx, u.ID, auth.OTTMagicLink)
			raw, err := a.authn.IssueOTT(ctx, u.ID, auth.OTTMagicLink, es.MagicLinkTTL)
			if err != nil {
				return fmt.Errorf("app: request magic link: issue token: %w", err)
			}

			return a.sendComposed(ctx, u.Email.String(), raw, a.magicLinkBuilder(ctx))
		},
	)
}

// RequestEmailCode mails a sign-in code to the account with that address, under
// the same neutral answer, limit (FlowEmailCode) and async behavior as
// RequestMagicLink. An earlier unused code of the user is revoked.
func (a *Service) RequestEmailCode(ctx context.Context, emailAddr string) error {
	es := a.emailSignIn
	if es == nil || !es.EmailCode {
		return auth.ErrUnsupported
	}
	issuer, ok := a.authn.(auth.EmailCodeAuthenticator)
	if !ok {
		return auth.ErrUnsupported
	}

	return a.requestEmailSignIn(
		ctx,
		FlowEmailCode,
		"request email code",
		emailAddr,
		func(ctx context.Context, u user.User) error {
			code, err := issuer.IssueEmailCode(ctx, u.ID, es.EmailCodeLength, es.EmailCodeTTL)
			if err != nil {
				return fmt.Errorf("app: request email code: issue code: %w", err)
			}

			return a.sendComposed(ctx, u.Email.String(), code, a.emailCodeBuilder(ctx))
		},
	)
}

// requestEmailSignIn is the neutral request both flows share: charge the limit,
// look the address up, and run issue only for an account that can sign in. An
// active or a pending user qualifies (a pending one proves control of the
// address by using what is mailed).
func (a *Service) requestEmailSignIn(
	ctx context.Context,
	flow Flow,
	op, emailAddr string,
	issue func(ctx context.Context, u user.User) error,
) error {
	emailAddr = canonicalEmail(emailAddr)
	if err := a.allowFlow(ctx, flow, emailAddr); err != nil {
		return fmt.Errorf("app: %s: %w", op, err)
	}
	u, err := a.users.GetByEmail(ctx, emailAddr)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("app: %s: %w", op, err)
	}
	if u.Status != user.StatusActive && u.Status != user.StatusPending {
		return nil
	}

	return a.deliver(ctx, op, func(ctx context.Context) error { return issue(ctx, u) })
}

// FinishMagicLink signs in the user a magic-link token was mailed to. The token
// is single use and expires after EmailSignInConfig.MagicLinkTTL
// (auth.ErrTokenInvalid, ErrTokenUsed or ErrTokenExpired otherwise). A pending
// user is claimed first, as for OAuth: the password and sessions are cleared, so
// whoever pre-registered the address with a known password cannot inherit the
// login. The sign-in is a first factor: a user with TOTP gets NeedsTwoFA and a
// pre-auth token. It is not bound to the browser that asked for it, so a link
// can be opened on another device.
func (a *Service) FinishMagicLink(ctx context.Context, token string, device auth.DeviceInfo) (auth.Result, error) {
	es := a.emailSignIn
	if es == nil || !es.MagicLink {
		return auth.Result{}, auth.ErrUnsupported
	}
	userID, err := a.authn.ConsumeOTT(ctx, token, auth.OTTMagicLink)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: finish magic link: %w", err)
	}

	return a.completeEmailSignIn(ctx, userID, device, auth.OTTMagicLink)
}

// FinishEmailCode signs in the account with that address when code is the one
// last mailed to it. Guessing is bounded per address: more than
// EmailSignInConfig.EmailCodeMaxAttempts wrong tries inside the limiter's window
// is auth.ErrLockedOut and revokes the outstanding code, and an unknown address
// fails the same way and the same number of times (auth.ErrTokenInvalid). The
// rest is as FinishMagicLink.
func (a *Service) FinishEmailCode(
	ctx context.Context,
	emailAddr, code string,
	device auth.DeviceInfo,
) (auth.Result, error) {
	es := a.emailSignIn
	if es == nil || !es.EmailCode {
		return auth.Result{}, auth.ErrUnsupported
	}
	verifier, ok := a.authn.(auth.EmailCodeAuthenticator)
	if !ok {
		return auth.Result{}, auth.ErrUnsupported
	}
	emailAddr = canonicalEmail(emailAddr)
	userID, err := verifier.VerifyEmailCode(ctx, emailAddr, code, es.EmailCodeMaxAttempts)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: finish email code: %w", err)
	}

	return a.completeEmailSignIn(ctx, userID, device, auth.OTTEmailCode)
}

// completeEmailSignIn signs in a user whose control of the address was just
// proved: a pending user is claimed, any other state but active is refused, the
// user's other unused tokens of kind are revoked, and the sign-in goes through
// AuthenticateExternal so TOTP still applies.
func (a *Service) completeEmailSignIn(
	ctx context.Context,
	userID string,
	device auth.DeviceInfo,
	kind auth.OTTKind,
) (auth.Result, error) {
	external, ok := a.authn.(auth.ExternalAuthenticator)
	if !ok {
		return auth.Result{}, auth.ErrUnsupported
	}
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return auth.Result{}, auth.ErrTokenInvalid
		}
		return auth.Result{}, fmt.Errorf("app: finish email sign-in: find user: %w", err)
	}
	if u.Status == user.StatusPending {
		if claimErr := a.claimPendingUser(ctx, u.ID); claimErr != nil {
			return auth.Result{}, claimErr
		}
	} else if u.Status != user.StatusActive {
		return auth.Result{}, auth.ErrUserInactive
	}
	a.revokeOTTs(ctx, u.ID, kind)

	result, err := external.AuthenticateExternal(ctx, u.ID, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: finish email sign-in: %w", err)
	}
	if !result.NeedsTwoFA {
		a.fireAfterLogin(ctx, result, u.Email.String(), device, false)
	}

	return result, nil
}
