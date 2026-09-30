// Package app is the application-service (use-case) layer for the identity
// module. It sequences across user, auth, and email to fulfill complete
// cross-domain flows without embedding any business rules — those live in
// the domain packages.
//
// A consuming app creates one *App per process and calls its coarse methods
// (e.g. Register, Login, ResetPassword) from HTTP handlers. Each method maps
// to exactly one entry in spec §6.
package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/ralvarezdev/email"

	"github.com/ralvarezdev/identity/auth"
	"github.com/ralvarezdev/identity/internal/acl"
	"github.com/ralvarezdev/identity/pat"
	"github.com/ralvarezdev/identity/user"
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
	// MailErrorHook receives errors from asynchronous mail work. op names the
	// flow ("request password reset", "resend verification"). May be nil.
	MailErrorHook func(ctx context.Context, op string, err error)
	// Logger receives best-effort diagnostics (for example a failed revoke of
	// stale one-time tokens). Defaults to slog.Default().
	Logger *slog.Logger
	// PATPrefix is prepended to newly issued PATs so they are recognizable as
	// this app's (e.g. "fpat_"). Defaults to pat.DefaultTokenPrefix. It only
	// affects new tokens: verification hashes the whole raw string, so tokens
	// issued under any earlier prefix keep working.
	PATPrefix        string
	AdminRole        auth.RoleCode
	Auth             auth.Config
	EmailVerifyTTL   time.Duration
	PasswordResetTTL time.Duration
	EmailChangeTTL   time.Duration
	// PATMaxTTL caps how long a personal access token may live. When positive,
	// CreatePAT rejects a nil expiry and any expiry further out than PATMaxTTL
	// with ErrPATTTLExceeded. Zero means unlimited (today's behavior).
	PATMaxTTL time.Duration
	// PATTouchInterval is the minimum time between last_used_at writes for one
	// PAT, so a busy token does not write on every request. Defaults to
	// DefaultPATTouchInterval; a negative value writes on every request.
	PATTouchInterval time.Duration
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

// App orchestrates identity use-cases. All methods are safe for concurrent use.
type App struct {
	users   user.UserService
	authn   auth.Authenticator
	roles   auth.RoleStore
	uroles  auth.UserRoleStore
	perms   auth.PermissionStore
	mailer  email.Mailer
	compose EmailComposer
	// mailSlots bounds concurrent async mail jobs; nil means unbounded.
	mailSlots chan struct{}
	// mailPending bounds running plus queued async mail jobs (workers +
	// queue); acquiring it never blocks.
	mailPending chan struct{}
	cfg         Config
	mailWG      sync.WaitGroup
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
	if c.AdminRole == "" {
		c.AdminRole = DefaultAdminRole
	}
	if c.PATTouchInterval == 0 {
		c.PATTouchInterval = DefaultPATTouchInterval
	}
	if c.PATPrefix == "" {
		c.PATPrefix = pat.DefaultTokenPrefix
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
}

// New wires all identity ports into an App ready for use.
//
// pgStore (from auth/postgres) satisfies AccessTokenStore, RefreshTokenStore,
// OTTStore, BackupCodeStore, RoleStore, UserRoleStore, PermissionStore, and
// CredentialStore — pass the same *auth/postgres.Store pointer for all eight.
func New(
	userSvc user.UserService,
	accessTS auth.AccessTokenStore,
	refreshTS auth.RefreshTokenStore,
	ottStore auth.OTTStore,
	backupCS auth.BackupCodeStore,
	roleStore auth.RoleStore,
	userRoleS auth.UserRoleStore,
	permStore auth.PermissionStore,
	permCache auth.PermCachePort,
	preAuth auth.PreAuthStore,
	issuer auth.TokenIssuer,
	hasher auth.PasswordHasher,
	limiter auth.AttemptLimiter,
	totpPort auth.TOTPPort,
	credStore auth.CredentialStore,
	webauthnPort auth.WebAuthnPort,
	mailer email.Mailer,
	cfg Config,
) *App {
	cfg.setDefaults()
	lookup := acl.UserLookupFrom(userSvc)
	authn := auth.NewService(
		accessTS, refreshTS, ottStore, backupCS,
		roleStore, userRoleS, permStore,
		permCache, preAuth,
		issuer, hasher, lookup, limiter, totpPort,
		credStore, webauthnPort,
		cfg.Auth,
	).WithExtensions(cfg.AuthExtensions)
	app := &App{
		users:   userSvc,
		authn:   authn,
		roles:   roleStore,
		uroles:  userRoleS,
		perms:   permStore,
		mailer:  mailer,
		compose: cfg.EmailComposer,
		cfg:     cfg,
	}
	if cfg.AsyncMail {
		app.initMailQueue()
	}
	return app
}
