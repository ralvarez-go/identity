package identity_test

import (
	"errors"
	"slices"
	"testing"

	"go.ralvarez.dev/identity/v3"
	"go.ralvarez.dev/identity/v3/identitytest"
	"go.ralvarez.dev/identity/v3/pat"
)

// scopedPATKit is a service with an account holding orders:read but not
// orders:write.
type scopedPATKit struct {
	*identitytest.Service
	userID string
}

func newScopedPATKit(t *testing.T, opts ...identitytest.Option) *scopedPATKit {
	t.Helper()

	ctx := t.Context()
	svc := identitytest.NewTestService(t, opts...)
	u := svc.CreateUser(t, "scoped-pat@example.test")
	err := svc.EnsurePermissions(ctx, []identity.PermissionDef{
		{Code: "orders:read"}, {Code: "orders:write"},
	})
	if err != nil {
		t.Fatalf("seed permissions: %v", err)
	}
	role, err := svc.EnsureRole(ctx, "reader", "Reader", nil, "orders:read")
	if err != nil {
		t.Fatalf("ensure role: %v", err)
	}
	if err := svc.AssignRoleToUser(ctx, u.ID, role.ID, ""); err != nil {
		t.Fatalf("assign role: %v", err)
	}

	return &scopedPATKit{Service: svc, userID: u.ID}
}

func TestCreatePATWithPermissionsNarrowsToTheHeldCodes(t *testing.T) {
	t.Parallel()

	k := newScopedPATKit(t)
	ctx := t.Context()
	created, err := k.CreatePATWithPermissions(
		ctx, k.userID, "scoped", nil, pat.ScopeApplication, []string{"orders:read", "orders:read"},
	)
	if err != nil {
		t.Fatalf("create PAT: %v", err)
	}
	if !slices.Equal(created.Token.Permissions, []string{"orders:read"}) {
		t.Fatalf("stored = %v, want the deduplicated code", created.Token.Permissions)
	}

	claims, err := k.AuthenticatePAT(ctx, created.Raw)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if claims.Scopes == nil || !slices.Equal(claims.Scopes.Codes, []string{"orders:read"}) {
		t.Errorf("claims scopes = %v, want orders:read", claims.Scopes)
	}
}

func TestCreatePATWithPermissionsRefusesWhatTheOwnerDoesNotHold(t *testing.T) {
	t.Parallel()

	k := newScopedPATKit(t)
	_, err := k.CreatePATWithPermissions(
		t.Context(), k.userID, "too-wide", nil, pat.ScopeApplication, []string{"orders:write"},
	)
	if !errors.Is(err, pat.ErrPermissionDenied) {
		t.Fatalf("CreatePATWithPermissions = %v, want ErrPermissionDenied", err)
	}
}

func TestCreatePATWithPermissionsRefusesAMalformedCode(t *testing.T) {
	t.Parallel()

	k := newScopedPATKit(t)
	for _, code := range []string{"orders", "orders:", ":read", "orders :read", "orders:re@d"} {
		_, err := k.CreatePATWithPermissions(
			t.Context(), k.userID, "bad", nil, pat.ScopeApplication, []string{code},
		)
		if !errors.Is(err, pat.ErrInvalidPermission) {
			t.Errorf("%q: CreatePATWithPermissions = %v, want ErrInvalidPermission", code, err)
		}
	}
}

func TestAnUnscopedPATCariesNoScopes(t *testing.T) {
	t.Parallel()

	k := newScopedPATKit(t)
	created, err := k.CreatePAT(t.Context(), k.userID, "unscoped", nil)
	if err != nil {
		t.Fatalf("create PAT: %v", err)
	}
	if len(created.Token.Permissions) != 0 {
		t.Errorf("stored scopes = %v, want none", created.Token.Permissions)
	}
	claims, err := k.AuthenticatePAT(t.Context(), created.Raw)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if claims.Scopes != nil {
		t.Errorf("claims scopes = %v, want none", claims.Scopes)
	}
}

func TestNormalizePermissions(t *testing.T) {
	t.Parallel()

	got, err := pat.NormalizePermissions([]string{" b:y ", "a:x", "", "a:x"})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if !slices.Equal(got, []string{"a:x", "b:y"}) {
		t.Errorf("normalize = %v, want the trimmed, deduplicated, sorted codes", got)
	}
}
