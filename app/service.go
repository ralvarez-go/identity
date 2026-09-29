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
	// EmailComposer builds the verification, password-reset, and email-change
	// messages. Supply a LinkEmailComposer (or a custom one) to control the
	// action link, subject, and body. Defaults to DefaultEmailComposer, which
	// mails the raw token — fine for development, not for production UX.
	EmailComposer EmailComposer
	// PATs is the persistence port for personal access tokens. Optional: leave
	// nil when the consuming app does not use PATs, in which case the PAT use
	// cases return ErrPATsNotConfigured. pat/postgres.Store satisfies it.
	PATs      pat.Repository
	AdminRole auth.RoleCode
	// PATPrefix is prepended to newly issued PATs so they are recognizable as
	// this app's (e.g. "fpat_"). Defaults to pat.DefaultTokenPrefix. It only
	// affects new tokens: verification hashes the whole raw string, so tokens
	// issued under any earlier prefix keep working.
	PATPrefix        string
	Auth             auth.Config
	EmailVerifyTTL   time.Duration
	PasswordResetTTL time.Duration
	EmailChangeTTL   time.Duration
	// PATTouchInterval is the minimum time between last_used_at writes for one
	// PAT, so a busy token does not write on every request. Defaults to
	// DefaultPATTouchInterval; a negative value writes on every request.
	PATTouchInterval time.Duration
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
	cfg     Config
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
	)
	return &App{
		users:   userSvc,
		authn:   authn,
		roles:   roleStore,
		uroles:  userRoleS,
		perms:   permStore,
		mailer:  mailer,
		compose: cfg.EmailComposer,
		cfg:     cfg,
	}
}
