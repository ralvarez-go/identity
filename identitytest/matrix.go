package identitytest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
	"uuid"

	totpgen "github.com/pquerna/otp/totp"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/org"
	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/scope"
)

// refusedCeiling is a ceiling the application role must not be able to set.
const refusedCeiling = 4

// raceCeiling, raceAttempts and raceRoom size the concurrent pool-creation row:
// the ceiling, how many creations race, and the room left in the ceiling.
const (
	raceCeiling  = 5
	raceAttempts = 12
	raceRoom     = raceCeiling - 2 // the two pools every tenant is born with
)

// RunAttackMatrix runs the attack matrix over mp. It is the suite a service
// runs from its own test over its own Driver, so "we did not skip level 0" is a
// command, not a claim. The ceremony rows (one-time token, remembered device,
// pending second factor, OAuth and WebAuthn) drive the library's use cases
// through MultiPool.Service: a consumer's Driver proves its transport, and
// these rows prove the credential binding every transport shares.
func RunAttackMatrix(t *testing.T, mp *MultiPool) {
	t.Helper()

	t.Run("access token stays in its application", func(t *testing.T) {
		rowAccessTokenStaysInItsApplication(t, mp)
	})
	t.Run("a missing pool or application is refused", func(t *testing.T) {
		rowMissingScopeIsRefused(t, mp)
	})
	t.Run("membership gates sign-in and refresh", func(t *testing.T) {
		rowMembershipGate(t, mp)
	})
	// The one-time token and trusted-device rows run before the pool opens
	// sharing: a shared credential is accepted across applications by design.
	t.Run("a one-time token stays in its application", func(t *testing.T) {
		rowOTTStaysInItsApplication(t, mp)
	})
	t.Run("a trusted device stays in its application", func(t *testing.T) {
		rowTrustedDeviceStaysInItsApplication(t, mp)
	})
	t.Run("a pending second factor stays in its application", func(t *testing.T) {
		rowPreAuthStaysInItsApplication(t, mp)
	})
	t.Run("an oauth ceremony stays in its application", func(t *testing.T) {
		rowOAuthCeremonyStaysInItsApplication(t, mp)
	})
	t.Run("a passkey ceremony stays in its application", func(t *testing.T) {
		rowPasskeyCeremonyStaysInItsApplication(t, mp)
	})
	t.Run("pool session scope shares a session", func(t *testing.T) {
		rowPoolSessionScope(t, mp)
	})
	t.Run("PAT scope follows the pool ceiling", func(t *testing.T) {
		rowPATScope(t, mp)
	})
	t.Run("narrowing a policy revokes the shared credentials", func(t *testing.T) {
		rowPolicyRevocation(t, mp)
	})
	t.Run("a suspended pool is closed and another is not", func(t *testing.T) {
		rowPoolSuspension(t, mp)
	})
	t.Run("the tenant comes from the pool row and a wrong one is refused", func(t *testing.T) {
		rowTenantFollowsThePool(t, mp)
	})
	t.Run("a tenant administrator cannot reach another tenant by id", func(t *testing.T) {
		rowTenantAdministratorCannotReachAnotherTenant(t, mp)
	})
	t.Run("concurrent creations stop at the tenant ceiling", func(t *testing.T) {
		rowConcurrentCreationsStopAtTheCeiling(t, mp)
	})
	t.Run("a tenant cannot use a platform permission or set its ceiling", func(t *testing.T) {
		rowTenantCannotUseAPlatformPermission(t, mp)
	})
	t.Run("the root tenant is protected and the platform acts in it", func(t *testing.T) {
		rowRootTenantIsProtected(t, mp)
	})
	t.Run("the auth store isolates pools without RLS", func(t *testing.T) {
		rowAuthStorePoolIsolation(t, mp)
	})
	// This row deletes X, so it runs last.
	t.Run("repoint is refused and a code is tombstoned", func(t *testing.T) {
		rowRepointAndCodeReuse(t, mp)
	})
}

// RunTenantMatrix runs the tenant rows of the matrix alone. It is for a harness that runs the
// application's stores under the real row-level-security policies
// (NewMultiPoolPostgresPolicies), where the fixture rows of RunAttackMatrix, which act across
// pools with one connection, are not the point.
func RunTenantMatrix(t *testing.T, mp *MultiPool) {
	t.Helper()

	t.Run("a tenant administrator cannot reach another tenant by id", func(t *testing.T) {
		rowTenantAdministratorCannotReachAnotherTenant(t, mp)
	})
	t.Run("concurrent creations stop at the tenant ceiling", func(t *testing.T) {
		rowConcurrentCreationsStopAtTheCeiling(t, mp)
	})
	t.Run("a tenant cannot use a platform permission or set its ceiling", func(t *testing.T) {
		rowTenantCannotUseAPlatformPermission(t, mp)
	})
	t.Run("the root tenant is protected and the platform acts in it", func(t *testing.T) {
		rowRootTenantIsProtected(t, mp)
	})
}

// MatrixPhaseOne lists the attack rows the library does not run yet: they
// belong to phase 2 (the auth store's Go-side filters under RLS off) and phase 3
// (service accounts and the caller). They are not run here because a phase-1
// instance cannot pass them, and a test that skips forever is not a gate.
func MatrixPhaseOne() []string {
	return []string{
		"service token of account S presented with another aud, or after revoke/repoint",
		"C2 caller sends another pool_id, app_id or user_id",
	}
}

func rowAccessTokenStaysInItsApplication(t *testing.T, mp *MultiPool) {
	t.Helper()

	pair := mp.Login(t, mp.X, mp.Alice)
	if _, err := mp.Driver.ValidateAccess(mp.Context(mp.X), pair.Access); err != nil {
		t.Fatalf("validate at the issuing application: %v", err)
	}
	for _, app := range []App{mp.Y, mp.Z} {
		_, err := mp.Driver.ValidateAccess(mp.Context(app), pair.Access)
		if !errors.Is(err, auth.ErrApplicationMismatch) {
			t.Errorf("validate at %s = %v, want auth.ErrApplicationMismatch", app.Code, err)
		}
	}
}

func rowMissingScopeIsRefused(t *testing.T, mp *MultiPool) {
	t.Helper()

	if _, err := mp.Driver.Login(context.Background(), mp.Alice.Email, mp.Password); !errors.Is(
		err, scope.ErrNoPool,
	) {
		t.Errorf("login without a pool = %v, want scope.ErrNoPool", err)
	}

	pair := mp.Login(t, mp.X, mp.Alice)
	noApp := mp.PoolContext(mp.P)
	if _, err := mp.Driver.ValidateAccess(noApp, pair.Access); !errors.Is(
		err, scope.ErrNoApplication,
	) {
		t.Errorf("validate with a pool but no application = %v, want scope.ErrNoApplication", err)
	}
	if _, err := mp.Driver.Refresh(noApp, pair.Refresh); !errors.Is(
		err, scope.ErrNoApplication,
	) {
		t.Errorf("refresh with a pool but no application = %v, want scope.ErrNoApplication", err)
	}

	appOnly := scope.WithApplication(context.Background(), mp.X.ID, mp.X.Code)
	if _, err := mp.Driver.ValidateAccess(appOnly, pair.Access); !errors.Is(
		err, scope.ErrNoPool,
	) {
		t.Errorf("validate with an application but no pool = %v, want scope.ErrNoPool", err)
	}
}

func rowMembershipGate(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	if _, err := mp.Driver.Login(mp.Context(mp.X), mp.Carol.Email, mp.Password); !errors.Is(
		err, auth.ErrNotMember,
	) {
		t.Errorf("non-member login at X = %v, want auth.ErrNotMember", err)
	}
	if _, err := mp.Driver.Login(mp.Context(mp.Y), mp.Carol.Email, mp.Password); err != nil {
		t.Errorf("login at the open application Y: %v", err)
	}
	if _, err := mp.Driver.Login(mp.Context(mp.X), mp.Bob.Email, mp.Password); !errors.Is(
		err, auth.ErrInvalidCredentials,
	) {
		t.Errorf("cross-pool login at X = %v, want auth.ErrInvalidCredentials", err)
	}

	pair := mp.Login(t, mp.X, mp.Alice)
	if err := mp.Org.SuspendMembership(ctxP, mp.Alice.ID, mp.X.ID); err != nil {
		t.Fatalf("suspend membership: %v", err)
	}
	// Suspending cuts the credentials of the application (L0-8), so the old
	// session is revoked, not merely refused by the gate.
	if _, err := mp.Driver.Refresh(mp.Context(mp.X), pair.Refresh); !errors.Is(
		err, auth.ErrTokenRevoked,
	) {
		t.Errorf("refresh after suspension = %v, want auth.ErrTokenRevoked", err)
	}
	if _, err := mp.Org.GrantMembership(ctxP, mp.Alice.ID, mp.X.ID, testGrantedBy); err != nil {
		t.Fatalf("re-grant membership: %v", err)
	}
	// Re-granting lets the user sign in again, but never revives the token the
	// revocation cut.
	if _, err := mp.Driver.Refresh(mp.Context(mp.X), pair.Refresh); !errors.Is(
		err, auth.ErrTokenRevoked,
	) {
		t.Errorf("refresh after re-granting = %v, want the revoked token to stay dead", err)
	}
	if _, err := mp.Driver.Login(mp.Context(mp.X), mp.Alice.Email, mp.Password); err != nil {
		t.Errorf("a fresh login after re-granting: %v", err)
	}
}

// rowPoolSuspension: suspending pool P stops its users from signing in or refreshing and cuts
// the credentials they hold, leaves pool Q alone, and resuming reopens sign-in without reviving
// the revoked session.
func rowPoolSuspension(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	pair := mp.Login(t, mp.Y, mp.Carol)
	otherPool := mp.Login(t, mp.Z, mp.Bob)

	if err := mp.Org.SuspendPool(ctxP, mp.P.ID, "matrix"); err != nil {
		t.Fatalf("suspend pool: %v", err)
	}
	if _, err := mp.Driver.Login(mp.Context(mp.Y), mp.Carol.Email, mp.Password); !errors.Is(
		err, org.ErrPoolSuspended,
	) {
		t.Errorf("login into a suspended pool = %v, want org.ErrPoolSuspended", err)
	}
	if _, err := mp.Driver.Refresh(mp.Context(mp.Y), pair.Refresh); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Errorf("refresh of a suspended pool's session = %v, want auth.ErrTokenRevoked", err)
	}
	if _, err := mp.Driver.ValidateAccess(mp.Context(mp.Y), pair.Access); err == nil {
		t.Error("an access token of a suspended pool still validates")
	}
	// Another pool is untouched.
	if _, err := mp.Driver.Refresh(mp.Context(mp.Z), otherPool.Refresh); err != nil {
		t.Errorf("refresh in an unrelated pool: %v", err)
	}
	if _, err := mp.Driver.Login(mp.Context(mp.Z), mp.Bob.Email, mp.Password); err != nil {
		t.Errorf("login in an unrelated pool: %v", err)
	}

	if err := mp.Org.ResumePool(ctxP, mp.P.ID); err != nil {
		t.Fatalf("resume pool: %v", err)
	}
	if _, err := mp.Driver.Login(mp.Context(mp.Y), mp.Carol.Email, mp.Password); err != nil {
		t.Errorf("login after resuming: %v", err)
	}
	if _, err := mp.Driver.Refresh(mp.Context(mp.Y), pair.Refresh); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Errorf("refresh after resuming = %v, want the revoked session to stay dead", err)
	}
}

// rowTenantFollowsThePool: the tenant is derived from the pool row (ADR 0009), never taken from the
// request. A context that names a different tenant than the pool's is refused, fail closed.
func rowTenantFollowsThePool(t *testing.T, mp *MultiPool) {
	t.Helper()

	for _, pool := range []Pool{mp.P, mp.Q} {
		ctx, err := mp.Org.ScopePool(context.Background(), pool.ID)
		if err != nil {
			t.Fatalf("ScopePool(%s): %v", pool.ID, err)
		}
		if got := scope.Tenant(ctx); got != org.DefaultTenantID {
			t.Errorf("the tenant of %s = %q, want the default tenant of a pool created without one", pool.ID, got)
		}
		wrong := scope.WithTenant(context.Background(), org.RootTenantID)
		if _, err = mp.Org.ScopePool(wrong, pool.ID); !errors.Is(err, org.ErrTenantMismatch) {
			t.Errorf("ScopePool with another tenant on the context = %v, want org.ErrTenantMismatch", err)
		}
	}
}

func rowRepointAndCodeReuse(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	if err := mp.Org.RepointApplication(ctxP, mp.Y.ID, mp.Q.ID); !errors.Is(
		err, org.ErrRepointNotAllowed,
	) {
		t.Errorf("repoint in multi-pool mode = %v, want org.ErrRepointNotAllowed", err)
	}

	pair := mp.Login(t, mp.X, mp.Alice)
	if err := mp.Org.DeleteApplication(ctxP, mp.X.ID, testGrantedBy); err != nil {
		t.Fatalf("delete application X: %v", err)
	}
	reused := mp.CreateApp(t, mp.Q, mp.X.Code, "Application X (reused)", false)
	if reused.Code != mp.X.Code || reused.ID == mp.X.ID {
		t.Fatalf("reused application = %+v, want a new id with code %q", reused, mp.X.Code)
	}
	if _, err := mp.Driver.ValidateAccess(mp.Context(reused), pair.Access); !errors.Is(
		err, auth.ErrApplicationMismatch,
	) {
		t.Errorf("old token at the reused code = %v, want auth.ErrApplicationMismatch", err)
	}
}

func rowPoolSessionScope(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	if err := mp.Org.SetPoolAllowShared(ctxP, mp.P.ID, true); err != nil {
		t.Fatalf("allow sharing in the pool: %v", err)
	}
	result, err := mp.Org.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, org.PoolSettings{
		SessionScope: org.ScopePool, PATScopeMax: org.ScopeApplication,
	})
	if err != nil || !result.Applied {
		t.Fatalf("open the pool session scope = %+v, %v", result, err)
	}
	pair := mp.Login(t, mp.X, mp.Alice)

	// The session started at X is accepted at Y, and the new access token is
	// minted for Y, not for X.
	atY, err := mp.Driver.Refresh(mp.Context(mp.Y), pair.Refresh)
	if err != nil {
		t.Fatalf("refresh at the sibling application: %v", err)
	}
	if _, err := mp.Driver.ValidateAccess(mp.Context(mp.Y), atY.Access); err != nil {
		t.Errorf("validate the rotated token at Y: %v", err)
	}
	if _, err := mp.Driver.ValidateAccess(mp.Context(mp.X), atY.Access); !errors.Is(
		err, auth.ErrApplicationMismatch,
	) {
		t.Errorf("the token minted for Y at X = %v, want auth.ErrApplicationMismatch", err)
	}
	if _, err := mp.Driver.Refresh(mp.Context(mp.Z), atY.Refresh); !errors.Is(
		err, auth.ErrTokenInvalid,
	) {
		t.Errorf("the same session at another pool = %v, want auth.ErrTokenInvalid", err)
	}

	// An isolated application closes the sharing for itself, even after the
	// session was accepted there.
	if _, err := mp.Org.SetApplicationIsolated(mp.Context(mp.Y), mp.Y.ID, testGrantedBy, true); err != nil {
		t.Fatalf("isolate Y: %v", err)
	}
	if _, err := mp.Driver.Refresh(mp.Context(mp.Y), atY.Refresh); !errors.Is(
		err, auth.ErrTokenInvalid,
	) && !errors.Is(err, auth.ErrTokenRevoked) {
		t.Errorf("refresh at an isolated application = %v, want a refusal (invalid or revoked)", err)
	}
}

func rowPATScope(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	if _, err := mp.Org.SetApplicationIsolated(mp.Context(mp.Y), mp.Y.ID, testGrantedBy, false); err != nil {
		t.Fatalf("clear Y's isolation: %v", err)
	}
	if _, err := mp.Org.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, org.PoolSettings{
		SessionScope: org.ScopePool, PATScopeMax: org.ScopePool,
	}); err != nil {
		t.Fatalf("open the PAT scope: %v", err)
	}
	poolPAT, err := mp.CreatePATWithScope(mp.Context(mp.X), mp.Alice.ID, "pool", nil, pat.ScopePool)
	if err != nil {
		t.Fatalf("create a pool-scoped PAT: %v", err)
	}
	if _, err := mp.AuthenticatePAT(mp.Context(mp.Y), poolPAT.Raw); err != nil {
		t.Errorf("the pool-scoped PAT at the sibling application: %v", err)
	}
	if _, err := mp.AuthenticatePAT(mp.Context(mp.Z), poolPAT.Raw); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("the pool-scoped PAT at another pool = %v, want pat.ErrNotFound", err)
	}

	appPAT, err := mp.CreatePATWithScope(mp.Context(mp.X), mp.Alice.ID, "app", nil, pat.ScopeApplication)
	if err != nil {
		t.Fatalf("create an application PAT: %v", err)
	}
	if _, err := mp.AuthenticatePAT(mp.Context(mp.Y), appPAT.Raw); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("an application PAT at Y = %v, want pat.ErrNotFound", err)
	}
	if _, err := mp.Org.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, org.PoolSettings{
		SessionScope: org.ScopePool, PATScopeMax: org.ScopeApplication,
	}); err != nil {
		t.Fatalf("close the PAT scope: %v", err)
	}
	if _, err := mp.CreatePATWithScope(mp.Context(mp.X), mp.Alice.ID, "late", nil, pat.ScopePool); !errors.Is(
		err, pat.ErrScopeDenied,
	) {
		t.Errorf("a pool PAT under an application ceiling = %v, want pat.ErrScopeDenied", err)
	}
}

// enableTOTP turns the second factor on for a person in app, using a code the
// real TOTP port accepts.
func enableTOTP(t *testing.T, mp *MultiPool, app App, person Person) {
	t.Helper()

	setup, err := mp.GenerateTOTP(mp.Context(app), person.ID)
	if err != nil {
		t.Fatalf("generate TOTP for %s: %v", person.Email, err)
	}
	code, err := totpgen.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate a TOTP code for %s: %v", person.Email, err)
	}
	if err = mp.EnableTOTP(mp.Context(app), person.ID, code); err != nil {
		t.Fatalf("enable TOTP for %s: %v", person.Email, err)
	}
}

// rowOTTStaysInItsApplication requests a magic link at X and consumes it at Y:
// the one-time token is bound to the application that issued it, so Y answers
// ErrTokenInvalid and the token is still available at X.
func rowOTTStaysInItsApplication(t *testing.T, mp *MultiPool) {
	t.Helper()

	if mp.Mailer == nil {
		t.Fatal("the harness records no mail: NewMultiPool must expose its Mailer")
	}
	mp.Mailer.Reset()
	if err := mp.RequestMagicLink(mp.Context(mp.X), mp.Alice.Email); err != nil {
		t.Fatalf("request a magic link at X: %v", err)
	}
	token, ok := mp.Mailer.LastToken()
	if !ok || token == "" {
		t.Fatal("the magic link carried no token")
	}

	if _, err := mp.FinishMagicLink(mp.Context(mp.Y), token, auth.DeviceInfo{}); !errors.Is(
		err, auth.ErrTokenInvalid,
	) {
		t.Errorf("the magic link of X at Y = %v, want auth.ErrTokenInvalid", err)
	}
	// The refusal did not spend the token: the application that issued it can
	// still sign the user in.
	if _, err := mp.FinishMagicLink(mp.Context(mp.X), token, auth.DeviceInfo{}); err != nil {
		t.Errorf("the magic link at its own application: %v", err)
	}
}

// rowTrustedDeviceStaysInItsApplication remembers a device at X and offers it at
// Y (with a second factor begun at Y, so the pre-auth token is not the reason
// for the refusal): a device issued by X is not found at Y.
func rowTrustedDeviceStaysInItsApplication(t *testing.T, mp *MultiPool) {
	t.Helper()

	person := mp.NewMember(t, mp.P, mp.X, "trusted@example.test")
	enableTOTP(t, mp, mp.X, person)
	svc := mp.Service

	raw, err := mp.TrustDevice(mp.Context(mp.X), person.ID, auth.DeviceInfo{})
	if err != nil {
		t.Fatalf("remember a device at X: %v", err)
	}
	res, err := svc.Login(mp.Context(mp.Y), person.Email, mp.Password, auth.DeviceInfo{})
	if err != nil || !res.NeedsTwoFA || res.PreAuthToken == "" {
		t.Fatalf("login at Y = %+v, %v; want a pending second factor", res, err)
	}

	if _, err = mp.TrustedDeviceLogin(
		mp.Context(mp.Y), res.PreAuthToken, raw, auth.DeviceInfo{},
	); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("the trusted device of X at Y = %v, want auth.ErrTokenInvalid", err)
	}
}

// rowPreAuthStaysInItsApplication starts a password sign-in that needs a second
// factor at X and completes it at Y: the pending factor is bound to X.
func rowPreAuthStaysInItsApplication(t *testing.T, mp *MultiPool) {
	t.Helper()

	person := mp.NewMember(t, mp.P, mp.X, "preauth@example.test")
	enableTOTP(t, mp, mp.X, person)
	svc := mp.Service

	res, err := svc.Login(mp.Context(mp.X), person.Email, mp.Password, auth.DeviceInfo{})
	if err != nil || !res.NeedsTwoFA || res.PreAuthToken == "" {
		t.Fatalf("login at X = %+v, %v; want a pending second factor", res, err)
	}
	if _, err = mp.CompleteTwoFA(
		mp.Context(mp.Y), res.PreAuthToken, "000000", auth.DeviceInfo{},
	); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("the pending factor of X completed at Y = %v, want auth.ErrTokenInvalid", err)
	}
}

// rowOAuthCeremonyStaysInItsApplication begins a flow at X and finishes the
// callback at Y: the ceremony names its tenant, so Y refuses it.
func rowOAuthCeremonyStaysInItsApplication(t *testing.T, mp *MultiPool) {
	t.Helper()

	if mp.OAuth == nil {
		t.Skip("the harness has no OAuth provider")
	}
	begin, err := mp.BeginOAuth(mp.Context(mp.X), mp.OAuth.ID(), "/")
	if err != nil {
		t.Fatalf("begin OAuth at X: %v", err)
	}
	if _, err = mp.FinishOAuth(
		mp.Context(mp.Y), mp.OAuth.ID(), FakeOAuthCode, begin.State, begin.Binding, auth.DeviceInfo{},
	); !errors.Is(err, auth.ErrOAuthStateInvalid) {
		t.Errorf("the OAuth ceremony of X at Y = %v, want auth.ErrOAuthStateInvalid", err)
	}
}

// rowPasskeyCeremonyStaysInItsApplication registers a passkey at X, begins a
// login there and finishes the assertion at Y: the ceremony's tenant refuses
// the move before the assertion is verified.
func rowPasskeyCeremonyStaysInItsApplication(t *testing.T, mp *MultiPool) {
	t.Helper()

	person := mp.NewMember(t, mp.P, mp.X, "passkey@example.test")
	passkey := NewPasskey(t)

	options, registration, err := mp.BeginWebAuthnRegistration(mp.Context(mp.X), person.ID)
	if err != nil {
		t.Fatalf("begin passkey registration at X: %v", err)
	}
	attestation, err := passkey.Register(options)
	if err != nil {
		t.Fatalf("answer the registration: %v", err)
	}
	if err = mp.FinishWebAuthnRegistrationFor(
		mp.Context(mp.X), person.ID, registration, attestation,
	); err != nil {
		t.Fatalf("finish passkey registration at X: %v", err)
	}

	options, login, err := mp.BeginWebAuthnLogin(mp.Context(mp.X), person.Email)
	if err != nil {
		t.Fatalf("begin passkey login at X: %v", err)
	}
	assertion, err := passkey.Assert(options)
	if err != nil {
		t.Fatalf("answer the assertion: %v", err)
	}
	_, err = mp.FinishWebAuthnLoginFor(
		mp.Context(mp.Y), person.ID, login, assertion, auth.DeviceInfo{},
	)
	if !errors.Is(err, auth.ErrApplicationMismatch) || !errors.Is(err, auth.ErrWebAuthnVerificationFailed) {
		t.Errorf("the passkey ceremony of X at Y = %v, want ErrApplicationMismatch joined with %v",
			err, auth.ErrWebAuthnVerificationFailed)
	}
}

// rowPolicyRevocation proves L0-8: narrowing the session scope, narrowing the
// PAT ceiling or isolating an application cuts the shared credentials it issued.
func rowPolicyRevocation(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	if err := mp.Org.SetPoolAllowShared(ctxP, mp.P.ID, true); err != nil {
		t.Fatalf("allow sharing: %v", err)
	}
	open := func() {
		t.Helper()
		if _, err := mp.Org.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, org.PoolSettings{
			SessionScope: org.ScopePool, PATScopeMax: org.ScopePool,
		}); err != nil {
			t.Fatalf("open the pool: %v", err)
		}
	}
	open()

	first := mp.Login(t, mp.X, mp.Alice)
	firstPAT, err := mp.CreatePATWithScope(mp.Context(mp.X), mp.Alice.ID, "narrow", nil, pat.ScopePool)
	if err != nil {
		t.Fatalf("create a pool PAT: %v", err)
	}
	// Narrowing the session scope revokes every shared credential of the pool,
	// including the PAT created under the wider ceiling.
	if _, err = mp.Org.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, org.PoolSettings{
		SessionScope: org.ScopeApplication, PATScopeMax: org.ScopePool,
	}); err != nil {
		t.Fatalf("narrow the session scope: %v", err)
	}
	if _, err = mp.Driver.Refresh(mp.Context(mp.X), first.Refresh); !errors.Is(
		err, auth.ErrTokenRevoked,
	) {
		t.Errorf("refresh after the pool stopped sharing = %v, want auth.ErrTokenRevoked", err)
	}
	if _, err = mp.AuthenticatePAT(mp.Context(mp.X), firstPAT.Raw); !errors.Is(err, pat.ErrRevoked) {
		t.Errorf("the pool PAT after the pool stopped sharing = %v, want pat.ErrRevoked", err)
	}

	// Isolating the application that issued a shared session cuts it the same
	// way, whether the pool still allows sharing or not.
	open()
	second := mp.Login(t, mp.X, mp.Alice)
	secondPAT, err := mp.CreatePATWithScope(mp.Context(mp.X), mp.Alice.ID, "isolated", nil, pat.ScopePool)
	if err != nil {
		t.Fatalf("create a second pool PAT: %v", err)
	}
	if _, err = mp.Org.SetApplicationIsolated(mp.Context(mp.X), mp.X.ID, testGrantedBy, true); err != nil {
		t.Fatalf("isolate X: %v", err)
	}
	if _, err = mp.Driver.Refresh(mp.Context(mp.X), second.Refresh); !errors.Is(
		err, auth.ErrTokenRevoked,
	) {
		t.Errorf("refresh after X was isolated = %v, want auth.ErrTokenRevoked", err)
	}
	if _, err = mp.AuthenticatePAT(mp.Context(mp.X), secondPAT.Raw); !errors.Is(err, pat.ErrRevoked) {
		t.Errorf("the pool PAT after X was isolated = %v, want pat.ErrRevoked", err)
	}
	if _, err = mp.Org.SetApplicationIsolated(mp.Context(mp.X), mp.X.ID, testGrantedBy, false); err != nil {
		t.Fatalf("clear X's isolation: %v", err)
	}
}

// rowAuthStorePoolIsolation drives the auth store directly: a role, a permission
// and a credential created in P/X are not found from Q/Z. It runs with the RLS
// setting on and off, so the SQL and memory filters must hold on their own.
func rowAuthStorePoolIsolation(t *testing.T, mp *MultiPool) {
	t.Helper()

	role, err := mp.Roles.CreateRole(mp.Context(mp.X), auth.Role{
		ID: uuid.New().String(), Code: "matrix-" + uuid.New().String()[:8], Name: "Matrix",
	})
	if err != nil {
		t.Fatalf("CreateRole at X: %v", err)
	}
	perm, err := mp.Permissions.CreatePermission(mp.Context(mp.X), auth.Permission{
		ID: uuid.New().String(), Code: "matrix:" + uuid.New().String()[:8],
	})
	if err != nil {
		t.Fatalf("CreatePermission at X: %v", err)
	}
	cred := auth.Credential{
		ID: "matrix-" + uuid.New().String(), UserID: mp.Alice.ID, PublicKey: []byte{1},
	}
	if err = mp.Credentials.SaveCredential(mp.Context(mp.X), cred); err != nil {
		t.Fatalf("SaveCredential at X: %v", err)
	}

	if _, err = mp.Roles.GetRoleByID(mp.Context(mp.Z), role.ID); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("GetRoleByID at Z = %v, want auth.ErrRoleNotFound", err)
	}
	if _, err = mp.Permissions.GetPermissionByID(mp.Context(mp.Z), perm.ID); !errors.Is(
		err, auth.ErrPermissionNotFound,
	) {
		t.Errorf("GetPermissionByID at Z = %v, want auth.ErrPermissionNotFound", err)
	}
	if creds, credErr := mp.Credentials.FindCredentialsByUserID(mp.Context(mp.Z), mp.Alice.ID); credErr != nil ||
		len(creds) != 0 {
		t.Errorf("FindCredentialsByUserID at Z = %v, %v; want none", creds, credErr)
	}
}

// matrixTenant creates a tenant of its own for a tenant-layer row. Its code carries the harness's
// unique suffix when the harness added one.
func matrixTenant(t *testing.T, mp *MultiPool, prefix string) org.Tenant {
	t.Helper()

	tenant, err := mp.platformOrg().CreateTenant(context.Background(), org.Tenant{
		Code: "t-" + prefix + "-" + uuid.NewV7().String(), Name: "Tenant " + prefix,
	})
	if err != nil {
		t.Fatalf("create tenant %s: %v", prefix, err)
	}

	return tenant
}

// rowTenantAdministratorCannotReachAnotherTenant: a call scoped to tenant A does not see a pool or
// an application of tenant B by id, and the edge refuses the mismatch.
func rowTenantAdministratorCannotReachAnotherTenant(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctx := context.Background()
	mine, theirs := matrixTenant(t, mp, "a"), matrixTenant(t, mp, "b")
	// The application role acts inside one tenant: under the policies a call without one cannot
	// even see the tenant that owns the pool.
	appB, err := mp.Org.CreateApplication(
		scope.WithTenant(scope.WithPool(ctx, theirs.AdminPoolID), theirs.ID),
		org.Application{
			Code: "app-b-" + uuid.NewV7().String(), Name: "Application B", PoolID: theirs.AdminPoolID,
		},
	)
	if err != nil {
		t.Fatalf("create an application in tenant B: %v", err)
	}

	inA := scope.WithTenant(scope.WithPool(ctx, mine.AdminPoolID), mine.ID)
	if _, err = mp.Org.GetPool(inA, theirs.AdminPoolID); !errors.Is(err, org.ErrPoolNotFound) {
		t.Errorf("GetPool of another tenant's pool = %v, want org.ErrPoolNotFound", err)
	}
	if mp.policyReads != nil {
		// Under the real policies the store itself, with no Go-side filter, finds nothing.
		if _, err = mp.policyReads.GetPool(inA, theirs.AdminPoolID); !errors.Is(err, org.ErrPoolNotFound) {
			t.Errorf("the store read of another tenant's pool = %v, want org.ErrPoolNotFound from the policy", err)
		}
	}
	if _, err = mp.Org.GetApplication(inA, appB.ID); !errors.Is(err, org.ErrApplicationNotFound) {
		t.Errorf("GetApplication of another tenant's application = %v, want org.ErrApplicationNotFound", err)
	}
	if _, err = mp.Org.ScopePool(scope.WithTenant(ctx, mine.ID), theirs.AdminPoolID); !errors.Is(
		err, org.ErrTenantMismatch,
	) {
		t.Errorf("ScopePool with another tenant on the context = %v, want org.ErrTenantMismatch", err)
	}
}

// rowConcurrentCreationsStopAtTheCeiling: however many creations race, exactly the room left in the
// tenant's ceiling succeeds (ADR 0009, quota checked under the tenant row lock).
func rowConcurrentCreationsStopAtTheCeiling(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctx := context.Background()
	tenant := matrixTenant(t, mp, "race")
	if err := mp.platformOrg().SetTenantQuotas(ctx, tenant.ID, raceCeiling, org.DefaultMaxApplications); err != nil {
		t.Fatalf("set the tenant ceiling: %v", err)
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		created  int
		refusals int
	)
	scoped := scope.WithTenant(ctx, tenant.ID)
	for range raceAttempts {
		wg.Go(func() {
			_, err := mp.Org.CreatePool(scoped, "race-"+uuid.NewV7().String(), "Racing pool")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				created++
			case errors.Is(err, org.ErrTenantQuotaExceeded):
				refusals++
			default:
				t.Errorf("CreatePool at the ceiling = %v, want nil or the quota sentinel", err)
			}
		})
	}
	wg.Wait()

	if created != raceRoom || refusals != raceAttempts-raceRoom {
		t.Errorf("created %d pools and refused %d, want %d and %d", created, refusals, raceRoom, raceAttempts-raceRoom)
	}
}

// rowTenantCannotUseAPlatformPermission: a call scoped to a tenant cannot create, delete, suspend or
// set the ceiling of a tenant, and the catalog classifies the system codes as the root tenant's.
func rowTenantCannotUseAPlatformPermission(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctx := context.Background()
	tenant := matrixTenant(t, mp, "plat")
	scoped := scope.WithTenant(ctx, tenant.ID)

	if _, err := mp.Org.CreateTenant(scoped, org.Tenant{Code: "nope-" + uuid.NewV7().String(), Name: "No"}); !errors.Is(
		err, org.ErrPlatformOnly,
	) {
		t.Errorf("CreateTenant from a tenant context = %v, want org.ErrPlatformOnly", err)
	}
	if err := mp.Org.SetTenantQuotas(scoped, tenant.ID, 3, 3); !errors.Is(err, org.ErrPlatformOnly) {
		t.Errorf("SetTenantQuotas from a tenant context = %v, want org.ErrPlatformOnly", err)
	}
	if org.IsTenantPermission(org.PermissionSystemTenantQuota.String()) {
		t.Error("the tenant catalog accepts system:tenant:quota")
	}
	if !org.IsSystemPermission(org.PermissionSystemTenantQuota.String()) {
		t.Error("the catalog does not classify system:tenant:quota as a system permission")
	}
	if err := mp.Org.SuspendTenant(scoped, tenant.ID, "self"); !errors.Is(err, org.ErrPlatformOnly) {
		t.Errorf("SuspendTenant from the tenant itself = %v, want org.ErrPlatformOnly", err)
	}

	// The root tenant on the context is the operator's, so the same call is allowed on the
	// platform's connection...
	if err := mp.platformOrg().SetTenantQuotas(
		scope.WithTenant(ctx, org.RootTenantID), tenant.ID, 3, 3,
	); err != nil {
		t.Errorf("SetTenantQuotas from the root tenant: %v", err)
	}
	// ...and refused on the application's: the policies hide the tenant from a call scoped to
	// the root tenant (decision 13: no tenant's connection reaches another's row, not even the
	// root's), so the ceiling cannot move from there.
	if mp.platform != nil {
		if err := mp.Org.SetTenantQuotas(
			scope.WithTenant(ctx, org.RootTenantID),
			tenant.ID,
			refusedCeiling,
			refusedCeiling,
		); err == nil {
			t.Error("SetTenantQuotas on the application role succeeded, want a refusal")
		}
	}
}

// rowRootTenantIsProtected: the seeded root tenant cannot be deleted, and a tenant context cannot
// suspend it. The quota exemption is the store suite's row (it would mutate the shared root row).
func rowRootTenantIsProtected(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctx := context.Background()
	if err := mp.platformOrg().DeleteTenant(ctx, org.RootTenantID, ""); !errors.Is(err, org.ErrRootTenantProtected) {
		t.Errorf("DeleteTenant(root) = %v, want org.ErrRootTenantProtected", err)
	}
	tenant := matrixTenant(t, mp, "op")
	if err := mp.Org.SuspendTenant(
		scope.WithTenant(ctx, tenant.ID), org.RootTenantID, "not an operator",
	); !errors.Is(err, org.ErrPlatformOnly) {
		t.Errorf("SuspendTenant(root) from a tenant = %v, want org.ErrPlatformOnly", err)
	}
}
