// Package app is the application-service (use-case) layer for the identity
// module. It sequences across user, auth, and email to fulfil complete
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
	"github.com/ralvarezdev/identity/user"
)

// Config holds all timing/policy parameters for the application layer and
// embeds the auth-domain config so a single struct can be passed to New.
type Config struct {
	Auth auth.Config

	// Token TTLs for emailed one-time tokens.
	EmailVerifyTTL   time.Duration // default: 24h
	PasswordResetTTL time.Duration // default: 1h
	EmailChangeTTL   time.Duration // default: 24h

	// AdminRole is the role code assigned to the seeded admin user.
	AdminRole string // default: "admin"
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
}

// App orchestrates identity use-cases. All methods are safe for concurrent use.
type App struct {
	users  user.UserService
	authn  auth.Authenticator
	roles  auth.RoleStore
	uroles auth.UserRoleStore
	perms  auth.PermissionStore
	mailer email.Mailer
	cfg    Config
}

// New wires all identity ports into an App ready for use.
//
// pgStore (from auth/postgres) satisfies AccessTokenStore, RefreshTokenStore,
// OTTStore, BackupCodeStore, RoleStore, UserRoleStore, and PermissionStore —
// pass the same *auth/postgres.Store pointer for all seven.
func New(
	userSvc   user.UserService,
	accessTS  auth.AccessTokenStore,
	refreshTS auth.RefreshTokenStore,
	ottStore  auth.OTTStore,
	backupCS  auth.BackupCodeStore,
	roleStore auth.RoleStore,
	userRoleS auth.UserRoleStore,
	permStore auth.PermissionStore,
	permCache auth.PermCachePort,
	preAuth   auth.PreAuthStore,
	issuer    auth.TokenIssuer,
	hasher    auth.PasswordHasher,
	limiter   auth.AttemptLimiter,
	totpPort  auth.TOTPPort,
	mailer    email.Mailer,
	cfg       Config,
) *App {
	cfg.setDefaults()
	lookup := acl.UserLookupFrom(userSvc)
	authn := auth.NewService(
		accessTS, refreshTS, ottStore, backupCS,
		roleStore, userRoleS, permStore,
		permCache, preAuth,
		issuer, hasher, lookup, limiter, totpPort,
		cfg.Auth,
	)
	return &App{
		users:  userSvc,
		authn:  authn,
		roles:  roleStore,
		uroles: userRoleS,
		perms:  permStore,
		mailer: mailer,
		cfg:    cfg,
	}
}
