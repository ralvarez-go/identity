package identitytest

import (
	"context"
	"fmt"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	authmemory "github.com/ralvarezdev/identity/v2/auth/memory"
	patmemory "github.com/ralvarezdev/identity/v2/pat/memory"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	tenancymemory "github.com/ralvarezdev/identity/v2/tenancy/memory"
	"github.com/ralvarezdev/identity/v2/user"
)

// testGrantedBy is a valid UUID for the granted_by column; the harness has no
// real administrator account.
const testGrantedBy = "00000000-0000-7000-8000-0000000000ff"

// testOAuthProvider is the id of the fake provider NewMultiPool configures.
const testOAuthProvider = "fake"

// Pool is one pool of a MultiPool instance.
type Pool struct {
	ID   string
	Code string
	Name string
}

// App is one application of a MultiPool instance.
type App struct {
	ID                string
	Code              string
	Name              string
	PoolID            string
	RequireMembership bool
}

// Person is one seeded account of a MultiPool instance.
type Person struct {
	ID    string
	Email string
}

// AuthStore is the auth persistence surface the matrix's store-isolation row
// drives directly, independently of the transport.
//
//nolint:interfacebloat // the auth store is one persistence surface the matrix drives
type AuthStore interface {
	auth.RoleStore
	auth.UserRoleStore
	auth.PermissionStore
	auth.CredentialStore
	auth.BackupCodeStore
	auth.AccessTokenStore
	auth.RefreshTokenStore
	auth.OTTStore
	auth.AccountStore
}

// Driver is the transport-neutral surface the attack matrix drives. A service
// that wants to prove its own transport covers the same rows implements it
// over its handlers; the library's tests implement it over *identity.Service.
//
// Every method takes the request context, which carries the pool and the
// application the call acts for (see MultiPool.Context). That is the only
// tenant input the matrix gives: a row that wants to forge one passes a
// different context.
type Driver interface {
	Login(ctx context.Context, email, password string) (auth.TokenPair, error)
	Refresh(ctx context.Context, raw string) (auth.TokenPair, error)
	ValidateAccess(ctx context.Context, raw string) (auth.Claims, error)
}

// ServiceDriver is the Driver over *identity.Service, the library's own use
// cases.
type ServiceDriver struct {
	Service *identity.Service
}

// userCreator is the slice of the user use cases the harness seeds with. Both
// the memory and the Postgres user service satisfy it.
type userCreator interface {
	Create(ctx context.Context, email user.Email, passwordHash, name string) (user.User, error)
	MarkVerified(ctx context.Context, id string) error
}

// MultiPool is one identity instance serving two pools (P and Q) and three
// applications: X and Y in P, Z in Q. X is invite-only; Y and Z are open. The
// harness exists so every isolation claim is proved against the same shape
// instead of a bespoke fixture per test.
//
// Pools:
//
//	P: applications X (invite-only) and Y
//	Q: application Z
//
// People:
//
//	Alice is in P and is a member of X.
//	Carol is in P and is not a member of X.
//	Bob is in Q.
type MultiPool struct {
	// Driver is the same service behind the neutral interface the matrix uses.
	Driver Driver
	users  userCreator
	hasher auth.PasswordHasher
	*identity.Service
	// Tenancy is the tenancy use cases over the harness's store.
	Tenancy *tenancy.Service
	P       Pool
	Q       Pool
	Alice   Person
	Carol   Person
	Bob     Person
	// Password is the password of every seeded account.
	Password string
	// Mailer records the mail the magic-link and email-code rows send.
	Mailer *Mailer
	// OAuth is the fake external provider the harness configures.
	OAuth *OAuthProvider
	// AuthStore is the auth store the store-isolation row drives.
	AuthStore AuthStore
	// X and Y belong to P; Z belongs to Q.
	X App
	Y App
	Z App
}

// NewMultiPool builds an in-memory instance with pools P and Q, applications X,
// Y and Z, and the three seeded accounts. It fails the test if any fixture step
// fails.
func NewMultiPool(tb testing.TB, opts ...Option) *MultiPool {
	tb.Helper()

	tenancyStore := tenancymemory.NewStore(tenancymemory.WithRequiredPool())
	authStore := authmemory.NewStore(authmemory.WithRequiredPool())
	patStore := patmemory.NewStore(patmemory.WithRequiredPool())
	trusted := authmemory.NewTrustedDevices()
	ceremonies := authmemory.NewCeremonies()
	revoker := identity.NewCredentialRevoker(authStore, trusted, patStore)
	tenancyService := tenancy.NewService(
		tenancyStore,
		tenancy.WithMultiPool(),
		tenancy.WithCredentialRevoker(revoker),
	)
	provider := NewOAuthProvider(testOAuthProvider, auth.OAuthIdentity{
		Subject: "subject-multipool", Email: "oauth@example.test", EmailVerified: true, Name: "OAuth User",
	})
	base := NewTestService(tb, append([]Option{
		WithRequiredPool(),
		WithTenancyStore(tenancyStore),
		WithAuthStore(authStore),
		WithPATStore(patStore),
		WithTrustedDevices(trusted),
		WithCeremonies(ceremonies),
		WithAccounts(),
		WithEntry(tenancyService),
		WithSessionScope(tenancyService),
		WithPATScope(tenancyService),
		WithOptions(
			identity.WithMultiPool(),
			identity.WithOAuth(identity.OAuthConfig{
				RedirectURL: "https://app.example.test/auth/callback/{provider}",
				Providers:   []auth.OAuthProvider{provider},
			}),
			identity.WithEmailSignIn(identity.EmailSignInConfig{MagicLink: true}),
		),
	}, opts...)...)

	mp := seedMultiPool(tb, base.Service, tenancyService, base.users, base.Hasher, base.Password, "")
	mp.Mailer = base.Mailer
	mp.OAuth = provider
	mp.AuthStore = base.Store

	return mp
}

// seedMultiPool builds the fixture over an already wired service. suffix keeps
// application and pool codes unique when several instances share one database
// (the Postgres harness); it is empty over the isolated memory stores.
func seedMultiPool(
	tb testing.TB,
	svc *identity.Service,
	tenancyService *tenancy.Service,
	users userCreator,
	hasher auth.PasswordHasher,
	password, suffix string,
) *MultiPool {
	tb.Helper()

	poolP := mustPool(tb, tenancyService, "p"+suffix, "Pool P")
	poolQ := mustPool(tb, tenancyService, "q"+suffix, "Pool Q")
	appX := mustApp(tb, tenancyService, poolP, "app-x"+suffix, "Application X", true)
	appY := mustApp(tb, tenancyService, poolP, "app-y"+suffix, "Application Y", false)
	appZ := mustApp(tb, tenancyService, poolQ, "app-z"+suffix, "Application Z", false)

	mp := &MultiPool{
		Service:  svc,
		Tenancy:  tenancyService,
		Driver:   ServiceDriver{Service: svc},
		P:        poolP,
		Q:        poolQ,
		X:        appX,
		Y:        appY,
		Z:        appZ,
		Password: password,
		users:    users,
		hasher:   hasher,
	}

	mp.Alice = mp.createPerson(tb, poolP, "alice@example.test")
	mp.Carol = mp.createPerson(tb, poolP, "carol@example.test")
	mp.Bob = mp.createPerson(tb, poolQ, "bob@example.test")
	if _, err := tenancyService.GrantMembership(
		mp.PoolContext(poolP),
		mp.Alice.ID,
		appX.ID,
		testGrantedBy,
	); err != nil {
		tb.Fatalf("identitytest: grant Alice membership of X: %v", err)
	}

	return mp
}

// PoolContext returns a context scoped to pool, with no application: a call
// made in it cannot satisfy a multi-pool application requirement.
func (m *MultiPool) PoolContext(pool Pool) context.Context {
	return scope.WithPool(context.Background(), pool.ID)
}

// Context returns a context scoped to the pool and the application of app.
func (m *MultiPool) Context(app App) context.Context {
	return scope.WithApplicationNamed(
		scope.WithPool(context.Background(), app.PoolID),
		app.ID, app.Code, app.Name,
	)
}

// Login signs person in at app and returns the pair.
func (m *MultiPool) Login(tb testing.TB, app App, person Person) auth.TokenPair {
	tb.Helper()

	pair, err := m.Driver.Login(m.Context(app), person.Email, m.Password)
	if err != nil {
		tb.Fatalf("identitytest: login %s at %s: %v", person.Email, app.Code, err)
	}

	return pair
}

// Refresh rotates raw at app.
func (m *MultiPool) Refresh(tb testing.TB, app App, raw string) auth.TokenPair {
	tb.Helper()

	pair, err := m.Driver.Refresh(m.Context(app), raw)
	if err != nil {
		tb.Fatalf("identitytest: refresh at %s: %v", app.Code, err)
	}

	return pair
}

// ValidateAccess checks the access token at app and returns its claims.
func (m *MultiPool) ValidateAccess(tb testing.TB, app App, raw string) auth.Claims {
	tb.Helper()

	claims, err := m.Driver.ValidateAccess(m.Context(app), raw)
	if err != nil {
		tb.Fatalf("identitytest: validate access at %s: %v", app.Code, err)
	}

	return claims
}

// CreateApp creates an application in pool with code and the invite-only flag.
func (m *MultiPool) CreateApp(
	tb testing.TB, pool Pool, code, name string, requireMembership bool,
) App {
	tb.Helper()

	created, err := m.Tenancy.CreateApplication(m.PoolContext(pool), tenancy.Application{
		PoolID: pool.ID, Code: code, Name: name, RequireMembership: requireMembership,
	})
	if err != nil {
		tb.Fatalf("identitytest: create application %q: %v", code, err)
	}

	return App{
		ID: created.ID, Code: created.Code, Name: created.Name,
		PoolID: created.PoolID, RequireMembership: created.RequireMembership,
	}
}

// AppByCode resolves a live application by code in the pool on ctx.
func (m *MultiPool) AppByCode(ctx context.Context, tb testing.TB, code string) App {
	tb.Helper()

	app, err := m.Tenancy.GetApplicationByCode(ctx, code)
	if err != nil {
		tb.Fatalf("identitytest: get application %q: %v", code, err)
	}

	return App{
		ID: app.ID, Code: app.Code, Name: app.Name,
		PoolID: app.PoolID, RequireMembership: app.RequireMembership,
	}
}

func (m *MultiPool) createPerson(tb testing.TB, pool Pool, emailAddr string) Person {
	tb.Helper()

	addr, err := user.NewEmail(emailAddr)
	if err != nil {
		tb.Fatalf("identitytest: email %q: %v", emailAddr, err)
	}
	hash, err := m.hasher.Hash(m.Password)
	if err != nil {
		tb.Fatalf("identitytest: hash password: %v", err)
	}
	u, err := m.users.Create(m.PoolContext(pool), addr, hash, DefaultName)
	if err != nil {
		tb.Fatalf("identitytest: create user %q: %v", emailAddr, err)
	}
	if err := m.users.MarkVerified(m.PoolContext(pool), u.ID); err != nil {
		tb.Fatalf("identitytest: verify user %q: %v", emailAddr, err)
	}

	return Person{ID: u.ID, Email: u.Email.String()}
}

// Login implements Driver.
func (d ServiceDriver) Login(ctx context.Context, emailAddr, password string) (auth.TokenPair, error) {
	res, err := d.Service.Login(ctx, emailAddr, password, auth.DeviceInfo{})
	if err != nil {
		return auth.TokenPair{}, fmt.Errorf("identitytest: login: %w", err)
	}
	if res.Pair == nil {
		return auth.TokenPair{}, auth.ErrUnsupported
	}

	return *res.Pair, nil
}

// Refresh implements Driver.
func (d ServiceDriver) Refresh(ctx context.Context, raw string) (auth.TokenPair, error) {
	return d.Service.RefreshToken( //nolint:wrapcheck // the driver forwards the use case error
		ctx,
		raw,
		auth.DeviceInfo{},
	)
}

// ValidateAccess implements Driver.
func (d ServiceDriver) ValidateAccess(ctx context.Context, raw string) (auth.Claims, error) {
	return d.Service.ValidateAccessToken(ctx, raw) //nolint:wrapcheck // the driver forwards the use case error
}

// NewMember creates an active, verified account in pool and grants it access
// to app, so a matrix row that needs its own user does not perturb the seeded
// ones.
func (m *MultiPool) NewMember(tb testing.TB, pool Pool, app App, emailAddr string) Person {
	tb.Helper()

	person := m.createPerson(tb, pool, emailAddr)
	if _, err := m.Tenancy.GrantMembership(m.PoolContext(pool), person.ID, app.ID, testGrantedBy); err != nil {
		tb.Fatalf("identitytest: grant %s membership of %s: %v", emailAddr, app.Code, err)
	}

	return person
}

func mustPool(tb testing.TB, svc *tenancy.Service, code, name string) Pool {
	tb.Helper()

	p, err := svc.CreatePool(context.Background(), code, name)
	if err != nil {
		tb.Fatalf("identitytest: create pool %q: %v", code, err)
	}

	return Pool{ID: p.ID, Code: p.Code, Name: p.Name}
}

func mustApp(tb testing.TB, svc *tenancy.Service, pool Pool, code, name string, require bool) App {
	tb.Helper()

	app, err := svc.CreateApplication(context.Background(), tenancy.Application{
		PoolID: pool.ID, Code: code, Name: name, RequireMembership: require,
	})
	if err != nil {
		tb.Fatalf("identitytest: create application %q: %v", code, err)
	}

	return App{
		ID: app.ID, Code: app.Code, Name: app.Name,
		PoolID: app.PoolID, RequireMembership: app.RequireMembership,
	}
}

// PersonFromUser is the seeded person view of a user.
func PersonFromUser(u user.User) Person {
	return Person{ID: u.ID, Email: u.Email.String()}
}
