package identitytest

import (
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"go.ralvarez.dev/pgkit"

	"go.ralvarez.dev/identity/v3"
	"go.ralvarez.dev/identity/v3/auth"
	authjwt "go.ralvarez.dev/identity/v3/auth/jwt"
	authmemory "go.ralvarez.dev/identity/v3/auth/memory"
	"go.ralvarez.dev/identity/v3/auth/password"
	authpostgres "go.ralvarez.dev/identity/v3/auth/postgres"
	"go.ralvarez.dev/identity/v3/auth/totp"
	"go.ralvarez.dev/identity/v3/auth/webauthn"
	"go.ralvarez.dev/identity/v3/org"
	tenancypostgres "go.ralvarez.dev/identity/v3/org/postgres"
	patpostgres "go.ralvarez.dev/identity/v3/pat/postgres"
	"go.ralvarez.dev/identity/v3/user"
	userpostgres "go.ralvarez.dev/identity/v3/user/postgres"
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

	return newMultiPoolPostgres(tb, pool, rls, nil, nil)
}

// NewMultiPoolPostgresWithEvents is NewMultiPoolPostgres with the event catalog
// appended through writer inside the harness's own transaction: what the
// Postgres atomicity tests need to prove that an event exists if and only if
// the state change committed.
func NewMultiPoolPostgresWithEvents(
	tb testing.TB, pool *pgxpool.Pool, writer identity.EventWriter,
) *MultiPool {
	tb.Helper()

	return newMultiPoolPostgres(tb, pool, false, pgkit.NewTransactor(pool), writer)
}

// newMultiPoolPostgres wires the harness over pool, optionally with a
// transactor and an event writer.
func newMultiPoolPostgres(
	tb testing.TB, pool *pgxpool.Pool, rls bool, transactor identity.Transactor, writer identity.EventWriter,
) *MultiPool {
	tb.Helper()

	suffix := "-" + uuid.NewV7().String()
	userStore := userpostgres.NewStore(pool, userpostgres.WithRequiredPool())
	authStore := authpostgres.NewStore(pool, authpostgres.WithRequiredPool())
	patStore := patpostgres.NewStore(pool, patpostgres.WithRequiredPool())
	orgStore := tenancypostgres.NewStore(pool, tenancypostgres.WithRequiredPool())
	if rls {
		userStore = userpostgres.NewStore(pool, userpostgres.WithRequiredPool(), userpostgres.WithRowLevelSecurity())
		authStore = authpostgres.NewStore(
			pool, authpostgres.WithRequiredPool(), authpostgres.WithRowLevelSecurity(),
		)
		patStore = patpostgres.NewStore(pool, patpostgres.WithRequiredPool(), patpostgres.WithRowLevelSecurity())
		orgStore = tenancypostgres.NewStore(
			pool, tenancypostgres.WithRequiredPool(), tenancypostgres.WithRowLevelSecurity(),
		)
	}

	userService := user.NewService(userStore)
	revoker := identity.NewCredentialRevoker(authStore, patStore)
	orgService := org.NewService(
		orgStore,
		org.WithMultiPool(),
		org.WithCredentialRevoker(revoker),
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
		Entry:        orgService,
		SessionScope: orgService,
		PATScope:     orgService,
		Transactor:   transactor,
		Config:       cfg,
	}, postgresOptions(provider, writer)...)
	if err != nil {
		tb.Fatalf("identitytest: wire the Postgres service: %v", err)
	}

	mp := seedMultiPool(tb, svc, orgService, userService, hasher, DefaultPassword, suffix)
	mp.Mailer = mailer
	mp.OAuth = provider
	mp.Roles, mp.Permissions, mp.Credentials = authStore, authStore, authStore

	return mp
}

// postgresOptions is the harness's option list: multi-pool mode, the sign-in
// paths the matrix exercises, and the event writer when one is given.
func postgresOptions(provider *OAuthProvider, writer identity.EventWriter) []identity.Option {
	opts := []identity.Option{
		identity.WithMultiPool(),
		identity.WithOAuth(identity.OAuthConfig{
			RedirectURL: "https://app.example.test/auth/callback/{provider}",
			Providers:   []auth.OAuthProvider{provider},
		}),
		identity.WithEmailSignIn(identity.EmailSignInConfig{MagicLink: true}),
	}
	if writer != nil {
		opts = append(opts, identity.WithEvents(writer))
	}

	return opts
}

// NewMultiPoolPostgresPolicies is NewMultiPoolPostgres with the real row-level-security policies in
// play: the fixture and the platform's work (creating a tenant, setting its ceiling) run on
// platformPool, a role that bypasses the policies, while mp.Org runs on appPool, a role they apply
// to, with the stores' setting on. Both pools come from internal/testhelper (PlatformPool and
// RestrictedPool). Run RunTenantMatrix over it: the policies stay in the database for the rest of
// the package's tests, so a test that uses it does not run in parallel with one that expects them off.
func NewMultiPoolPostgresPolicies(tb testing.TB, appPool, platformPool *pgxpool.Pool) *MultiPool {
	tb.Helper()

	mp := NewMultiPoolPostgres(tb, platformPool, false)
	appStore := tenancypostgres.NewStore(
		appPool, tenancypostgres.WithRequiredPool(), tenancypostgres.WithRowLevelSecurity(),
	)
	mp.platform = mp.Org
	mp.Org = org.NewService(appStore, org.WithMultiPool())
	mp.policyReads = appStore

	return mp
}
