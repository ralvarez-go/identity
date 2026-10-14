package identity

import (
	"errors"
	"fmt"

	"github.com/ralvarezdev/email"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

// ErrMissingDependency is returned by NewFromDeps when a required dependency
// is nil. The error message names the missing field.
var ErrMissingDependency = errors.New("app: missing dependency")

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

// Deps groups every port App needs, for NewFromDeps. All fields except Config
// are required.
type Deps struct {
	Users     user.Accounts
	Store     AuthStore
	PermCache auth.PermCachePort
	PreAuth   auth.PreAuthStore
	Issuer    auth.TokenIssuer
	Hasher    auth.PasswordHasher
	Limiter   auth.AttemptLimiter
	TOTP      auth.TOTPPort
	WebAuthn  auth.WebAuthnPort
	Mailer    email.Mailer
	Config    Config
}

// NewFromDeps wires the ports in d into an App, like New but with named
// fields instead of eighteen positional arguments, and with a nil check: it
// returns an error wrapping ErrMissingDependency naming the first nil required
// field instead of panicking on first use.
//
// The nil check is an interface-nil check: a typed nil pointer stored in an
// interface field (for example a nil *postgres.Store assigned to Store) is a
// non-nil interface and passes validation, then panics on first use. Make sure
// every constructor succeeded before filling Deps.
func NewFromDeps(d Deps) (*Service, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	if v, ok := d.Config.EmailComposer.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("app: Deps.Config.EmailComposer: %w", err)
		}
	}
	app := New(
		d.Users,
		d.Store, d.Store, d.Store, d.Store,
		d.Store, d.Store, d.Store,
		d.PermCache, d.PreAuth,
		d.Issuer, d.Hasher, d.Limiter, d.TOTP,
		d.Store, d.WebAuthn,
		d.Mailer,
		d.Config,
	)
	if v, ok := app.authn.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("app: Deps.Config.Auth: %w", err)
		}
	}
	return app, nil
}

// validate reports the first nil required dependency.
func (d Deps) validate() error {
	required := []struct {
		name string
		nil  bool
	}{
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
