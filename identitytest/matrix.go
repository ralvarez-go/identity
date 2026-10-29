package identitytest

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/pat"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

// RunAttackMatrix runs the phase-0 rows of the multi-pool attack matrix over
// mp. It is the suite a service runs from its own test over its own Driver, so
// "we did not skip level 0" is a command, not a claim. Rows that need
// application-bound credential rows (refresh, PAT, one-time tokens, trusted
// devices, ceremonies, session scope) are phase 1 and are listed in
// matrixPhaseOne.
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
	t.Run("pool session scope shares a session", func(t *testing.T) {
		rowPoolSessionScope(t, mp)
	})
	t.Run("PAT scope follows the pool ceiling", func(t *testing.T) {
		rowPATScope(t, mp)
	})
	// This row deletes X, so it runs last.
	t.Run("repoint is refused and a code is tombstoned", func(t *testing.T) {
		rowRepointAndCodeReuse(t, mp)
	})
}

// MatrixPhaseOne lists the attack rows that need the credential-binding
// migration (app_id and shared on five tables) and the ceremonies bound to
// (pool, app). They are not run here: a phase-0 instance cannot pass them, and
// a test that skips forever is not a gate.
func MatrixPhaseOne() []string {
	return []string{
		"refresh token of X at Y / Z",
		"PAT, magic link, email code, one-time token, trusted-device cookie of X at Y / Z",
		"pre-auth, OAuth state and passkey ceremony begun at X completed at Y",
		"application deleted, code reused in another pool, old token presented (client_id)",
		"pool with session_scope = application: session of X refreshed at Y",
		"pool with session_scope = pool: session of X refreshed at Y / refused at Z",
		"pool switched from pool to application, then back",
		"pool-wide PAT created where pat_scope_max = application",
		"service token of account S presented with another aud, or after revoke/repoint",
		"C2 caller sends another pool_id, app_id or user_id",
		"auth store method called under pool B with a pool A id, with RLS off",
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
	if err := mp.Tenancy.SuspendMembership(ctxP, mp.Alice.ID, mp.X.ID); err != nil {
		t.Fatalf("suspend membership: %v", err)
	}
	if _, err := mp.Driver.Refresh(mp.Context(mp.X), pair.Refresh); !errors.Is(
		err, auth.ErrNotMember,
	) {
		t.Errorf("refresh after suspension = %v, want auth.ErrNotMember", err)
	}
	if _, err := mp.Tenancy.GrantMembership(ctxP, mp.Alice.ID, mp.X.ID, testGrantedBy); err != nil {
		t.Fatalf("re-grant membership: %v", err)
	}
	if _, err := mp.Driver.Refresh(mp.Context(mp.X), pair.Refresh); err != nil {
		t.Errorf("refresh after re-granting = %v, want the session to still rotate", err)
	}
}

func rowRepointAndCodeReuse(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	if err := mp.Tenancy.RepointApplication(ctxP, mp.Y.ID, mp.Q.ID); !errors.Is(
		err, tenancy.ErrRepointNotAllowed,
	) {
		t.Errorf("repoint in multi-pool mode = %v, want tenancy.ErrRepointNotAllowed", err)
	}

	pair := mp.Login(t, mp.X, mp.Alice)
	if err := mp.Tenancy.DeleteApplication(ctxP, mp.X.ID, testGrantedBy); err != nil {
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
	if err := mp.Tenancy.SetPoolAllowShared(ctxP, mp.P.ID, true); err != nil {
		t.Fatalf("allow sharing in the pool: %v", err)
	}
	result, err := mp.Tenancy.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, tenancy.PoolSettings{
		SessionScope: tenancy.ScopePool, PATScopeMax: tenancy.ScopeApplication,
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
	if _, err := mp.Tenancy.SetApplicationIsolated(mp.Context(mp.Y), mp.Y.ID, testGrantedBy, true); err != nil {
		t.Fatalf("isolate Y: %v", err)
	}
	if _, err := mp.Driver.Refresh(mp.Context(mp.Y), atY.Refresh); !errors.Is(
		err, auth.ErrTokenInvalid,
	) {
		t.Errorf("refresh at an isolated application = %v, want auth.ErrTokenInvalid", err)
	}
}

func rowPATScope(t *testing.T, mp *MultiPool) {
	t.Helper()

	ctxP := mp.PoolContext(mp.P)
	if _, err := mp.Tenancy.SetApplicationIsolated(mp.Context(mp.Y), mp.Y.ID, testGrantedBy, false); err != nil {
		t.Fatalf("clear Y's isolation: %v", err)
	}
	if _, err := mp.Tenancy.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, tenancy.PoolSettings{
		SessionScope: tenancy.ScopePool, PATScopeMax: tenancy.ScopePool,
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
	if _, err := mp.Tenancy.UpdatePoolSettings(ctxP, mp.P.ID, testGrantedBy, tenancy.PoolSettings{
		SessionScope: tenancy.ScopePool, PATScopeMax: tenancy.ScopeApplication,
	}); err != nil {
		t.Fatalf("close the PAT scope: %v", err)
	}
	if _, err := mp.CreatePATWithScope(mp.Context(mp.X), mp.Alice.ID, "late", nil, pat.ScopePool); !errors.Is(
		err, pat.ErrScopeDenied,
	) {
		t.Errorf("a pool PAT under an application ceiling = %v, want pat.ErrScopeDenied", err)
	}
}
