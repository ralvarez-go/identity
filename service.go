package identity

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"go.ralva.dev/lib/email"
	"go.ralva.dev/lib/ratelimit"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/invitation"
	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/user"
)

// Config holds all timing/policy parameters for the application layer and
// embeds the auth-domain config so a single struct can be passed to New.
type Config struct {
	// AuthExtensions wires the optional auth ports (CeremonyStore,
	// TOTPReplayGuard, SecretBox) into the underlying auth.Service. Set
	// CeremonyStore here in production; see auth.Config.RequireCeremonyStore.
	AuthExtensions auth.Extensions
	// EmailComposer builds the verification, password-reset, and email-change
	// messages. Supply a LinkEmailComposer (or a custom one) to control the
	// action link, subject, and body. Defaults to DefaultEmailComposer, which
	// mails the raw token — fine for development, not for production UX.
	EmailComposer EmailComposer
	// PATs is the persistence port for personal access tokens. Optional: leave
	// nil when the consuming app does not use PATs, in which case the PAT use
	// cases return ErrPATsNotConfigured. pat/postgres.Store satisfies it.
	PATs pat.Repository
	// Invitations is the persistence port for user invitations. Optional: leave
	// nil when the consuming app does not use invitations, in which case the
	// invitation use cases return ErrInvitationsNotConfigured.
	Invitations invitation.Repository
	// MembershipGranter grants app membership when an invited user accepts.
	// Optional; org.Service satisfies a thin adapter around Grant.
	MembershipGranter MembershipGranter
	// observer is the telemetry sink WithObserver registered; nil is a no-op.
	observer Observer
	// events is the writer WithEvents registered; nil announces nothing.
	events EventWriter
	// PATRateLimiter spends a personal access token's per-minute budget
	// (pat.PersonalAccessToken.RateLimit) on each AuthenticatePAT. Nil keeps
	// the budget recorded and unenforced.
	PATRateLimiter PATRateLimiter
	// MailErrorHook receives errors from asynchronous mail work. op names the
	// flow ("request password reset", "resend verification"). May be nil.
	MailErrorHook func(ctx context.Context, op string, err error)
	// Logger receives best-effort diagnostics (for example a failed revoke of
	// stale one-time tokens). Defaults to slog.Default().
	Logger *slog.Logger
	// impersonationPolicy is the target policy WithImpersonationPolicy
	// registered; nil when no policy was set.
	impersonationPolicy ImpersonationPolicy
	// passwordRecheck is the background breach re-check WithPasswordRecheck
	// configured; nil when it is off.
	passwordRecheck *PasswordRecheckConfig
	// oauth is the sign-in through external providers WithOAuth enabled.
	oauth *OAuthConfig
	// emailSignIn is what WithEmailSignIn enabled.
	emailSignIn *EmailSignInConfig
	// flowLimits are the per-flow limiters WithFlowLimit registered.
	flowLimits map[Flow]ratelimit.Limiter
	// PATPrefix is prepended to newly issued PATs so they are recognizable as
	// this app's (e.g. "fpat_"). Defaults to pat.DefaultTokenPrefix. It only
	// affects new tokens: verification hashes the whole raw string, so tokens
	// issued under any earlier prefix keep working.
	PATPrefix string
	AdminRole auth.RoleCode
	// hooks are the before/after hooks the With... options registered.
	hooks hooks
	// passwordPolicy are the extra checks WithPasswordPolicy registered.
	passwordPolicy   auth.PasswordPolicies
	Auth             auth.Config
	EmailVerifyTTL   time.Duration
	PasswordResetTTL time.Duration
	EmailChangeTTL   time.Duration
	InvitationTTL    time.Duration
	// FreshSessionAge is how old the last authentication may be for the fresh
	// actions that have no window of their own: linking an account, unlinking
	// one, impersonation and the OAuth link. The fresh actions that have one
	// (TOTP disable, email change, account deletion) use their FreshAge field,
	// which falls back to this value. Zero selects DefaultFreshSessionAge; a
	// negative value disables the check.
	FreshSessionAge time.Duration
	// FreshAgeTOTPDisable, FreshAgeEmailChange and FreshAgeDeleteAccount are the
	// windows of the three fresh actions, each overriding FreshSessionAge for
	// that action alone. Zero inherits FreshSessionAge; a negative value
	// disables the check for that action, as it does for FreshSessionAge.
	FreshAgeTOTPDisable   time.Duration
	FreshAgeEmailChange   time.Duration
	FreshAgeDeleteAccount time.Duration
	// FreshAgeEnrollment is the window of the *Fresh methods that add a sign-in
	// method (TOTP setup and enable, passkey registration). It inherits
	// FreshSessionAge like the other windows. A negative value disables the age
	// check only: those methods still refuse an impersonation and a credential
	// that never records an authentication, such as a personal access token.
	FreshAgeEnrollment time.Duration
	// PATMaxTTL caps how long a personal access token may live. When positive,
	// CreatePAT rejects a nil expiry and any expiry further out than PATMaxTTL
	// with ErrPATTTLExceeded. Zero means unlimited (today's behavior).
	PATMaxTTL time.Duration
	// PATTouchInterval is the minimum time between last_used_at writes for one
	// PAT, so a busy token does not write on every request. Defaults to
	// DefaultPATTouchInterval; a negative value writes on every request.
	PATTouchInterval time.Duration
	// MaxUserPageSize caps the number of accounts ListUsers and
	// ListUsersFiltered return in one page. Zero or negative selects
	// MaxUserPageSize (200).
	MaxUserPageSize int
	// MaxUserSearchResults caps the matches SearchUsersByEmail returns. Zero or
	// negative selects MaxUserSearchResults (20).
	MaxUserSearchResults int
	// AsyncMailTimeout bounds each asynchronous mail job. Defaults to
	// DefaultAsyncMailTimeout.
	AsyncMailTimeout time.Duration
	// AsyncMailWorkers bounds how many asynchronous mail jobs run at once.
	// Defaults to DefaultAsyncMailWorkers.
	AsyncMailWorkers int
	// AsyncMailQueue bounds how many further jobs may wait for a worker. When
	// workers and queue are both full a new job is dropped and reported to
	// MailErrorHook with ErrMailQueueFull; the caller still gets nil, so a
	// saturated queue never makes known and unknown addresses behave
	// differently. Defaults to DefaultAsyncMailQueue.
	AsyncMailQueue int
	// DisableAccounts leaves the linked-account store out even when Deps.Store
	// implements auth.AccountStore. Only for a deployment that never enables
	// federated sign-in (and for the test that exercises that wiring).
	DisableAccounts bool
	// MultiPool declares that this instance serves several pools. New then
	// refuses a configuration whose auth store or user store does not require a
	// pool, or whose issuer does not require an application, so a forgotten
	// scope fails closed instead of acting in the default pool. Turn it on with
	// WithMultiPool. Off (the default) keeps single-pool behavior.
	MultiPool bool
	// AsyncMail sends password-reset and resend-verification mail (token
	// issue included) from a background goroutine, so the request's latency no
	// longer reveals whether the address has an account. Delivery failures go
	// to MailErrorHook instead of the caller. Off by default: mail is sent
	// inline and its errors are returned.
	AsyncMail bool
	// ProtectLastAdmin makes DeleteRole, RemoveRoleFromUser, SuspendAccount,
	// DeleteAccount and AdminDeleteUser refuse, with ErrLastAdmin, to leave the
	// AdminRole with no (active) member. Off by default. The check is
	// best-effort: it is a read before the write, so two concurrent operations
	// can still race past it; serialize admin changes if that matters.
	ProtectLastAdmin bool
}

// Service orchestrates identity use-cases. All methods are safe for concurrent use.
type Service struct {
	users   user.Accounts
	authn   auth.Authenticator
	roles   auth.RoleStore
	uroles  auth.UserRoleStore
	perms   auth.PermissionStore
	mailer  email.Mailer
	compose EmailComposer
	// accounts is Deps.Accounts, nil when no account store is wired.
	accounts auth.AccountStore
	// mail is the bounded pool of asynchronous mail jobs; nil when
	// Config.AsyncMail is off and every job runs inline.
	mail *asyncQueue
	// recheck is the bounded pool of background password checks; nil when
	// WithPasswordRecheck was not passed.
	recheck *asyncQueue
	// emailSignIn is the validated, defaulted WithEmailSignIn config, nil unless
	// the option was passed.
	emailSignIn *EmailSignInConfig
	// oauth is nil unless WithOAuth was passed.
	oauth *oauthRuntime
	// flowLimits are cfg.flowLimits wrapped to fail open.
	flowLimits map[Flow]ratelimit.Limiter
	patScope   PATScopePolicy
	// transactor is Deps.Transactor, nil when the use cases run their writes
	// sequentially.
	transactor Transactor
	// events is Config.events, nil when the deployment announces nothing.
	events EventWriter
	cfg    Config
	// scopeRefusals counts the calls refused for a missing or mismatched pool
	// or application.
	scopeRefusals atomic.Uint64
}

// inheritWindow is an action's own window, or the shared one when the action
// has none. A negative window is kept: it disables the check for that action.
func inheritWindow(own, shared time.Duration) time.Duration {
	if own == 0 {
		return shared
	}

	return own
}

func (c *Config) setDefaults() {
	if c.EmailVerifyTTL == 0 {
		c.EmailVerifyTTL = DefaultEmailVerifyTTL
	}
	if c.PasswordResetTTL == 0 {
		c.PasswordResetTTL = DefaultPasswordResetTTL
	}
	if c.EmailChangeTTL == 0 {
		c.EmailChangeTTL = DefaultEmailChangeTTL
	}
	if c.InvitationTTL == 0 {
		c.InvitationTTL = DefaultInvitationTTL
	}
	if c.FreshSessionAge == 0 {
		c.FreshSessionAge = DefaultFreshSessionAge
	}
	c.FreshAgeTOTPDisable = inheritWindow(c.FreshAgeTOTPDisable, c.FreshSessionAge)
	c.FreshAgeEmailChange = inheritWindow(c.FreshAgeEmailChange, c.FreshSessionAge)
	c.FreshAgeDeleteAccount = inheritWindow(c.FreshAgeDeleteAccount, c.FreshSessionAge)
	c.FreshAgeEnrollment = inheritWindow(c.FreshAgeEnrollment, c.FreshSessionAge)
	if c.AdminRole == "" {
		c.AdminRole = DefaultAdminRole
	}
	if c.PATTouchInterval == 0 {
		c.PATTouchInterval = DefaultPATTouchInterval
	}
	if c.PATPrefix == "" {
		c.PATPrefix = pat.DefaultTokenPrefix
	}
	if c.MaxUserPageSize <= 0 {
		c.MaxUserPageSize = MaxUserPageSize
	}
	if c.MaxUserSearchResults <= 0 {
		c.MaxUserSearchResults = MaxUserSearchResults
	}
	if c.AsyncMailTimeout <= 0 {
		c.AsyncMailTimeout = DefaultAsyncMailTimeout
	}
	if c.AsyncMailWorkers <= 0 {
		c.AsyncMailWorkers = DefaultAsyncMailWorkers
	}
	if c.AsyncMailQueue <= 0 {
		c.AsyncMailQueue = DefaultAsyncMailQueue
	}
	if c.EmailComposer == nil {
		c.EmailComposer = DefaultEmailComposer{}
	}
	c.passwordRecheck.setDefaults()
}

// newService wires the ports in d into a Service. Callers go through New,
// which applies the options and validates d first.
func newService(d Deps) *Service {
	cfg := d.Config
	if d.Accounts != nil {
		cfg.AuthExtensions.Accounts = d.Accounts
	}
	if d.Entry != nil {
		cfg.AuthExtensions.Entry = d.Entry
	}
	if d.SessionScope != nil {
		cfg.AuthExtensions.SessionScope = d.SessionScope
	}
	cfg.setDefaults()
	lookup := userLookupFrom(d.Users, cfg.Logger)
	hasher := d.Hasher
	if _, ok := cfg.observer.(PasswordHashObserver); ok {
		hasher = newObservedHasher(d.Hasher, cfg.observer, cfg.Logger)
	}
	authn := auth.NewService(
		d.Store, d.Store, d.Store, d.Store,
		d.Store, d.Store, d.Store,
		d.PermCache, d.PreAuth,
		d.Issuer, hasher, lookup, d.Limiter, d.TOTP,
		d.Store, d.WebAuthn,
		cfg.Auth,
	).WithExtensions(cfg.AuthExtensions)
	app := &Service{
		users:   d.Users,
		authn:   authn,
		roles:   d.Store,
		uroles:  d.Store,
		perms:   d.Store,
		mailer:  d.Mailer,
		compose: cfg.EmailComposer,
		cfg:     cfg,

		accounts:   d.Accounts,
		patScope:   d.PATScope,
		flowLimits: wrapFlowLimits(cfg.flowLimits, cfg.Logger),
		transactor: d.Transactor,
		events:     cfg.events,
	}
	if cfg.AsyncMail {
		app.initMailQueue()
	}
	if cfg.passwordRecheck != nil {
		app.recheck = newAsyncQueue(
			cfg.passwordRecheck.Workers,
			cfg.passwordRecheck.Queue,
			cfg.passwordRecheck.Timeout,
			func(ctx context.Context, op string, err error) {
				app.logger().ErrorContext(ctx, "identity: background job failed",
					slog.String("job", op), slog.Any("error", err))
			},
		)
	}
	return app
}
