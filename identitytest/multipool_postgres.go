package identitytest

import (
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	authjwt "github.com/ralvarezdev/identity/v2/auth/jwt"
	authmemory "github.com/ralvarezdev/identity/v2/auth/memory"
	"github.com/ralvarezdev/identity/v2/auth/password"
	authpostgres "github.com/ralvarezdev/identity/v2/auth/postgres"
	"github.com/ralvarezdev/identity/v2/auth/totp"
	"github.com/ralvarezdev/identity/v2/auth/webauthn"
	patpostgres "github.com/ralvarezdev/identity/v2/pat/postgres"
	"github.com/ralvarezdev/identity/v2/tenancy"
	tenancypostgres "github.com/ralvarezdev/identity/v2/tenancy/postgres"
	"github.com/ralvarezdev/identity/v2/user"
	userpostgres "github.com/ralvarezdev/identity/v2/user/postgres"
)

// NewMultiPoolPostgres is NewMultiPool over the Postgres adapters, for the
// matrix row that proves the database half. pool must point at a migrated
// database (internal/testhelper.StartPostgres applies the migrations). rls
// turns on the stores' row-level-security setting; the test database does not
// enable the policies, so with or without it the Go-side filters must hold.
//
// Every instance gets a unique code suffix, because application and pool codes
// are unique among live rows across the whole database.
func NewMultiPoolPostgres(tb testing.TB, pool *pgxpool.Pool, rls bool) *MultiPool {
	tb.Helper()

	suffix := "-" + uuid.NewV7().String()
	userStore := userpostgres.NewStore(pool, userpostgres.WithRequiredPool())
	authStore := authpostgres.NewStore(pool, authpostgres.WithRequiredPool())
	patStore := patpostgres.NewStore(pool, patpostgres.WithRequiredPool())
	tenancyStore := tenancypostgres.NewStore(pool, tenancypostgres.WithRequiredPool())
	if rls {
		userStore = userpostgres.NewStore(pool, userpostgres.WithRequiredPool(), userpostgres.WithRowLevelSecurity())
		authStore = authpostgres.NewStore(
			pool, authpostgres.WithRequiredPool(), authpostgres.WithRowLevelSecurity(),
		)
		patStore = patpostgres.NewStore(pool, patpostgres.WithRequiredPool(), patpostgres.WithRowLevelSecurity())
		tenancyStore = tenancypostgres.NewStore(
			pool, tenancypostgres.WithRequiredPool(), tenancypostgres.WithRowLevelSecurity(),
		)
	}

	userService := user.NewService(userStore)
	revoker := identity.NewCredentialRevoker(authStore, patStore)
	tenancyService := tenancy.NewService(
		tenancyStore,
		tenancy.WithMultiPool(),
		tenancy.WithCredentialRevoker(revoker),
	)
	hasher := password.New(bcrypt.DefaultCost)

	issuer, err := authjwt.NewChecked(authjwt.Config{
		Secret:     []byte(signingSecret),
		AccessTTL:  accessTTL,
		RefreshTTL: refreshTTL,
	})
	if err != nil {
		tb.Fatalf("identitytest: build issuer: %v", err)
	}
	issuer.RequireApplication()

	webauthnPort, err := webauthn.New(webauthn.Config{
		RPID:          WebAuthnRPID,
		RPDisplayName: "identitytest",
		RPOrigins:     []string{WebAuthnOrigin},
		ResidentKey:   webauthn.ResidentKeyPreferred,
	})
	if err != nil {
		tb.Fatalf("identitytest: build webauthn: %v", err)
	}

	cfg := identity.Config{PATs: patStore}
	cfg.AuthExtensions.CeremonyStore = authmemory.NewCeremonies()
	cfg.AuthExtensions.TrustedDevices = authmemory.NewTrustedDevices()
	mailer := &Mailer{}
	provider := NewOAuthProvider(testOAuthProvider, auth.OAuthIdentity{
		Subject: "subject-multipool", Email: "oauth@example.test", EmailVerified: true, Name: "OAuth User",
	})

	svc, err := identity.New(identity.Deps{
		Users:        userService,
		Store:        authStore,
		Accounts:     authStore,
		PermCache:    authmemory.NewPermCache(),
		PreAuth:      authmemory.NewPreAuth(),
		Issuer:       issuer,
		Hasher:       hasher,
		Limiter:      authmemory.NewAttemptLimiter(maxLoginAttempts, limiterWindow),
		TOTP:         totp.New(),
		WebAuthn:     webauthnPort,
		Mailer:       mailer,
		Entry:        tenancyService,
		SessionScope: tenancyService,
		PATScope:     tenancyService,
		Config:       cfg,
	}, identity.WithMultiPool(),
		identity.WithOAuth(identity.OAuthConfig{
			RedirectURL: "https://app.example.test/auth/callback/{provider}",
			Providers:   []auth.OAuthProvider{provider},
		}),
		identity.WithEmailSignIn(identity.EmailSignInConfig{MagicLink: true}),
	)
	if err != nil {
		tb.Fatalf("identitytest: wire the Postgres service: %v", err)
	}

	mp := seedMultiPool(tb, svc, tenancyService, userService, hasher, DefaultPassword, suffix)
	mp.Mailer = mailer
	mp.OAuth = provider
	mp.Roles, mp.Permissions, mp.Credentials = authStore, authStore, authStore

	return mp
}
