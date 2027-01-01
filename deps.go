package identity

import (
	"context"
	"errors"
	"fmt"

	"go.ralva.dev/lib/email"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

// ErrMissingDependency is returned by New when a required dependency is nil.
// The error message names the missing field.
var ErrMissingDependency = errors.New("app: missing dependency")

// ErrMultiPoolConfig is returned by New when Config.MultiPool is on but a piece
// that enforces the pool or the application is not strict: New refuses to start
// rather than serve several pools with a fallback to the default one.
var ErrMultiPoolConfig = errors.New("app: multi-pool mode needs a strict pool and application")

// poolRequirer is the capability a store has when it refuses a call whose
// context carries no pool (WithRequiredPool). New requires it in multi-pool
// mode.
type poolRequirer interface {
	RequiresPool() bool
}

// PATScopePolicy decides whether a personal access token may be created with
// the scope the caller asks for. It is satisfied by org.Service.
type PATScopePolicy interface {
	PATScopeAllowed(ctx context.Context, poolID, appID, scope string) (bool, error)
}

// applicationRequirer is the capability an issuer or verifier has when it
// refuses a call whose context carries no application (RequireApplication).
type applicationRequirer interface {
	RequiresApplication() bool
}

// validator is the optional capability an EmailComposer or the auth service has
// when it can report a configuration problem once, at construction, instead of
// on the first request.
type validator interface {
	Validate() error
}

// requiredDep names a required dependency and whether it is missing.
type requiredDep struct {
	name string
	nil  bool
}

// AuthStore groups the eight persistence ports of the auth domain. A single
// *auth/postgres.Store satisfies it, so one value wires all eight.
//
//nolint:interfacebloat // a pure aggregation of the eight store ports a single adapter implements
type AuthStore interface {
	auth.AccessTokenStore
	auth.RefreshTokenStore
	auth.OTTStore
	auth.BackupCodeStore
	auth.RoleStore
	auth.UserRoleStore
	auth.PermissionStore
	auth.CredentialStore
}

// Deps groups every port New needs. All fields except Config are required.
type Deps struct {
	Users user.Accounts
	Store AuthStore
	// Accounts is the optional linked-account store. Leave it nil to use the
	// same Store when it implements auth.AccountStore (the Postgres one does);
	// set Config.DisableAccounts to leave federated sign-in out even then.
	Accounts  auth.AccountStore
	PermCache auth.PermCachePort
	PreAuth   auth.PreAuthStore
	Issuer    auth.TokenIssuer
	Hasher    auth.PasswordHasher
	Limiter   auth.AttemptLimiter
	TOTP      auth.TOTPPort
	WebAuthn  auth.WebAuthnPort
	Mailer    email.Mailer
	// Entry is the optional membership gate (L0-4). When set, every sign-in and
	// every refresh asks it before issuing a credential; org.Service.CanEnter
	// satisfies it. Leave it nil in a deployment whose applications are all open.
	Entry auth.EntryChecker
	// SessionScope is the optional pool session policy (org.Service).
	// Leave it nil to keep every credential application-scoped.
	SessionScope auth.SessionScope
	// PATScope is the optional personal-access-token scope policy. Leave it nil
	// to keep every PAT application-scoped.
	PATScope PATScopePolicy
	// Transactor is the optional transaction port (ADR 0006), satisfied by
	// pgkit.Transactor. A use case that announces an event runs its writes and
	// the append inside one of its transactions. Required by WithEvents.
	Transactor Transactor
	Config     Config
}

// Option customizes the configuration New builds the service with. Options
// run before the ports are wired, so a value they change is the one the auth
// service is constructed with. Nil options are ignored.
type Option func(*Config)

// With returns an Option that applies fn to the configuration. It is the
// escape hatch for a setting that has no dedicated option yet; hooks and other
// named options build on the same mechanism.
func With(fn func(*Config)) Option {
	return fn
}

// WithMultiPool declares that the instance serves several pools. New refuses to
// start unless the auth and user stores require a pool and the issuer requires
// an application; a call that forgets scope.WithPool or scope.WithApplication
// then fails closed instead of acting in the default pool or the
// deployment-wide audience.
func WithMultiPool() Option {
	return func(cfg *Config) {
		cfg.MultiPool = true
	}
}

// New wires the ports in d into a Service and applies opts before wiring.
//
// It returns an error wrapping ErrMissingDependency naming the first nil
// required field, so a misconfigured process fails at startup instead of on
// the first request. The nil check is an interface-nil check: a typed nil
// pointer stored in an interface field (for example a nil *postgres.Store
// assigned to Store) is a non-nil interface and passes validation, then
// panics on first use. Make sure every constructor succeeded before filling
// Deps.
//
// New supersedes the old eighteen-argument constructor, which it replaces.
func New(d Deps, opts ...Option) (*Service, error) {
	for _, opt := range opts {
		if opt != nil {
			opt(&d.Config)
		}
	}
	if d.Config.passwordRecheck != nil && len(d.Config.passwordPolicy) == 0 {
		return nil, ErrPasswordRecheckNeedsPolicy
	}
	if d.Config.events != nil && d.Transactor == nil {
		return nil, ErrEventsNeedTransactor
	}
	if err := d.validate(); err != nil {
		return nil, err
	}
	if err := d.validateMultiPool(d.Config.MultiPool); err != nil {
		return nil, err
	}
	if d.Accounts == nil && !d.Config.DisableAccounts {
		if accounts, ok := d.Store.(auth.AccountStore); ok {
			d.Accounts = accounts
		}
	}
	if v, ok := d.Config.EmailComposer.(validator); ok {
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("app: Deps.Config.EmailComposer: %w", err)
		}
	}
	app := newService(d)
	if err := app.initOAuth(d); err != nil {
		return nil, err
	}
	if err := app.initEmailSignIn(); err != nil {
		return nil, err
	}
	if v, ok := app.authn.(validator); ok {
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("app: Deps.Config.Auth: %w", err)
		}
	}
	return app, nil
}

// validate reports the first nil required dependency.
func (d Deps) validate() error {
	required := []requiredDep{
		{"Users", d.Users == nil},
		{"Store", d.Store == nil},
		{"PermCache", d.PermCache == nil},
		{"PreAuth", d.PreAuth == nil},
		{"Issuer", d.Issuer == nil},
		{"Hasher", d.Hasher == nil},
		{"Limiter", d.Limiter == nil},
		{"TOTP", d.TOTP == nil},
		{"WebAuthn", d.WebAuthn == nil},
		{"Mailer", d.Mailer == nil},
	}
	for _, r := range required {
		if r.nil {
			return fmt.Errorf("%w: Deps.%s", ErrMissingDependency, r.name)
		}
	}
	return nil
}

// validateMultiPool refuses a multi-pool configuration that would fall back to
// the default pool or to the deployment-wide audience. A single-pool instance
// is not checked, so its configuration stays unchanged.
func (d Deps) validateMultiPool(multiPool bool) error {
	if !multiPool {
		return nil
	}
	if r, ok := d.Store.(poolRequirer); !ok || !r.RequiresPool() {
		return fmt.Errorf("%w: Deps.Store needs WithRequiredPool()", ErrMultiPoolConfig)
	}
	if r, ok := d.Users.(poolRequirer); !ok || !r.RequiresPool() {
		return fmt.Errorf("%w: Deps.Users needs WithRequiredPool()", ErrMultiPoolConfig)
	}
	if r, ok := d.Issuer.(applicationRequirer); !ok || !r.RequiresApplication() {
		return fmt.Errorf("%w: Deps.Issuer needs RequireApplication()", ErrMultiPoolConfig)
	}

	return nil
}
