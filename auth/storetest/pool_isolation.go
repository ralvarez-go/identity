package storetest

import (
	"context"
	"slices"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// nextSignCount is the value the credential isolation case tries to write from
// the other pool.
const nextSignCount = 9

// otherPoolIsolation proves every store method scoped by an id, hash or user id
// refuses a row of another pool even when row-level security is off. The
// Postgres adapter must filter in SQL and the memory adapter must model the pool;
// neither may rely on the policy.
func otherPoolIsolation(t *testing.T, h Harness) {
	t.Helper()

	if h.NewApplicationInPool == nil {
		t.Skip("harness cannot create an application in a named pool")
	}
	ctx := context.Background()
	poolA, poolB := h.NewPool(), h.NewPool()
	appA, appB := h.NewApplicationInPool(poolA), h.NewApplicationInPool(poolB)
	userA := h.NewUserInPool(poolA)
	// The pool B user is only needed for the trusted-device suite; here the
	// cross-pool calls act on userA.
	_ = h.NewUserInPool(poolB)
	a := scope.WithApplication(scope.WithPool(ctx, poolA), appA, "a")
	b := scope.WithApplication(scope.WithPool(ctx, poolB), appB, "b")

	t.Run("rbac", func(t *testing.T) { rbacPoolIsolation(a, b, t, h, userA) })
	t.Run("credentials", func(t *testing.T) { credentialPoolIsolation(a, b, t, h, userA) })
	t.Run("backup codes", func(t *testing.T) { backupCodePoolIsolation(a, b, t, h, userA) })
	t.Run("tokens", func(t *testing.T) { tokenPoolIsolation(a, b, t, h, userA) })
	t.Run("accounts", func(t *testing.T) { accountPoolIsolation(a, b, t, h, userA) })
}

func rbacPoolIsolation(a, b context.Context, t *testing.T, h Harness, userA string) {
	t.Helper()

	role, err := h.Store.CreateRole(a, auth.Role{ID: uuid.New().String(), Code: code("iso"), Name: "Isolated"})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	perm, err := h.Store.CreatePermission(a, auth.Permission{ID: uuid.New().String(), Code: code("iso")})
	if err != nil {
		t.Fatalf("CreatePermission: %v", err)
	}
	if err = h.Store.SetRolePermission(a, role.ID, perm.ID); err != nil {
		t.Fatalf("SetRolePermission: %v", err)
	}
	if err = h.Store.AssignRoleToUser(a, userA, role.ID, userA); err != nil {
		t.Fatalf("AssignRoleToUser: %v", err)
	}

	wantErr(t, "GetRoleByID from another pool", errOf(h.Store.GetRoleByID(b, role.ID)), auth.ErrRoleNotFound)
	wantErr(t, "GetRoleByCode from another pool", errOf(h.Store.GetRoleByCode(b, role.Code)), auth.ErrRoleNotFound)
	roles, err := h.Store.ListRoles(b)
	if err != nil {
		t.Fatalf("ListRoles from another pool: %v", err)
	}
	if slices.ContainsFunc(roles, func(r auth.Role) bool { return r.ID == role.ID }) {
		t.Error("ListRoles from another pool returned the role")
	}
	changed := role
	changed.Name = "Changed"
	wantErr(t, "UpdateRole from another pool", errOf(h.Store.UpdateRole(b, changed)), auth.ErrRoleNotFound)
	wantErr(t, "DeleteRole from another pool",
		h.Store.DeleteRole(b, role.ID, userA), auth.ErrRoleNotFound)

	wantErr(t, "GetPermissionByID from another pool",
		errOf(h.Store.GetPermissionByID(b, perm.ID)), auth.ErrPermissionNotFound)
	wantErr(t, "GetPermissionByCode from another pool",
		errOf(h.Store.GetPermissionByCode(b, perm.Code)), auth.ErrPermissionNotFound)
	perms, err := h.Store.ListPermissions(b)
	if err != nil {
		t.Fatalf("ListPermissions from another pool: %v", err)
	}
	if slices.ContainsFunc(perms, func(p auth.Permission) bool { return p.ID == perm.ID }) {
		t.Error("ListPermissions from another pool returned the permission")
	}
	wantErr(t, "ListPermissionsForRole from another pool",
		errOf(h.Store.ListPermissionsForRole(b, role.ID)), auth.ErrRoleNotFound)
	wantErr(t, "SetRolePermission from another pool",
		h.Store.SetRolePermission(b, role.ID, perm.ID), auth.ErrRoleNotFound)
	wantErr(t, "RemoveRolePermission from another pool",
		h.Store.RemoveRolePermission(b, role.ID, perm.ID), auth.ErrRoleNotFound)
	wantErr(t, "AssignRoleToUser from another pool",
		h.Store.AssignRoleToUser(b, userA, role.ID, userA), auth.ErrRoleNotFound)
	wantErr(t, "RemoveRoleFromUser from another pool",
		h.Store.RemoveRoleFromUser(b, userA, role.ID), auth.ErrRoleNotFound)

	gotRoles, err := h.Store.ListRolesForUser(b, userA)
	if err != nil || len(gotRoles) != 0 {
		t.Errorf("ListRolesForUser from another pool = %v, %v; want none", gotRoles, err)
	}
	codes, err := h.Store.GetPermissionsForUser(b, userA)
	if err != nil || len(codes) != 0 {
		t.Errorf("GetPermissionsForUser from another pool = %v, %v; want none", codes, err)
	}
	// The owning pool still sees everything.
	if got, err := h.Store.ListRolesForUser(a, userA); err != nil || len(got) != 1 {
		t.Errorf("ListRolesForUser in its pool = %v, %v; want the role", got, err)
	}
	if codes, err := h.Store.GetPermissionsForUser(a, userA); err != nil ||
		!slices.Contains(codes, perm.Code) {
		t.Errorf("GetPermissionsForUser in its pool = %v, %v; want %s", codes, err, perm.Code)
	}
}

func credentialPoolIsolation(a, b context.Context, t *testing.T, h Harness, userA string) {
	t.Helper()

	cred := auth.Credential{
		ID: "cred-" + uuid.New().String(), UserID: userA, PublicKey: []byte{1},
	}
	if err := h.Store.SaveCredential(a, cred); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	if got, err := h.Store.FindCredentialsByUserID(b, userA); err != nil || len(got) != 0 {
		t.Errorf("FindCredentialsByUserID from another pool = %v, %v; want none", got, err)
	}
	if err := h.Store.UpdateCredentialSignCount(b, cred.ID, nextSignCount); err != nil {
		t.Errorf("UpdateCredentialSignCount from another pool = %v, want nil", err)
	}
	if got, _ := h.Store.FindCredentialsByUserID(a, userA); len(got) != 1 || got[0].SignCount != 0 {
		t.Errorf("another pool moved the sign count: %+v", got)
	}
	if err := h.Store.DeleteCredential(b, userA, cred.ID); err != nil {
		t.Errorf("DeleteCredential from another pool = %v, want nil", err)
	}
	if got, _ := h.Store.FindCredentialsByUserID(a, userA); len(got) != 1 {
		t.Error("another pool deleted the credential")
	}
}

func backupCodePoolIsolation(a, b context.Context, t *testing.T, h Harness, userA string) {
	t.Helper()

	legacy := "h2:" + hash()
	if err := h.Store.SaveBackupCodes(a, userA, []string{legacy}); err != nil {
		t.Fatalf("SaveBackupCodes: %v", err)
	}
	code, err := h.Store.FindBackupCodeByHash(a, userA, legacy)
	if err != nil {
		t.Fatalf("FindBackupCodeByHash in its pool: %v", err)
	}
	wantErr(t, "FindBackupCodeByHash from another pool",
		errOf(h.Store.FindBackupCodeByHash(b, userA, legacy)), auth.ErrNotFound)
	wantErr(t, "MarkBackupCodeUsed from another pool",
		h.Store.MarkBackupCodeUsed(b, code.ID), auth.ErrBackupCodeInvalid)
	if err = h.Store.DeleteAllBackupCodes(b, userA); err != nil {
		t.Errorf("DeleteAllBackupCodes from another pool = %v, want nil", err)
	}
	if _, err = h.Store.FindBackupCodeByHash(a, userA, legacy); err != nil {
		t.Errorf("another pool deleted the backup code: %v", err)
	}
	n, err := h.Store.CountLegacyBackupCodes(b)
	if err != nil || n != 0 {
		t.Errorf("CountLegacyBackupCodes from another pool = %d, %v; want 0", n, err)
	}
	if n, err = h.Store.CountLegacyBackupCodes(a); err != nil || n != 1 {
		t.Errorf("CountLegacyBackupCodes in its pool = %d, %v; want 1", n, err)
	}
}

func tokenPoolIsolation(a, b context.Context, t *testing.T, h Harness, userA string) {
	t.Helper()

	access := accessToken(userA)
	if err := h.Store.SaveAccessToken(a, access); err != nil {
		t.Fatalf("SaveAccessToken: %v", err)
	}
	if ok, err := h.Store.IsAccessTokenActive(b, access.ID); err != nil || ok {
		t.Errorf("IsAccessTokenActive from another pool = %v, %v; want false", ok, err)
	}
	if err := h.Store.RevokeAccessToken(b, access.ID); err != nil {
		t.Errorf("RevokeAccessToken from another pool = %v, want nil", err)
	}
	if ok, _ := h.Store.IsAccessTokenActive(a, access.ID); !ok {
		t.Error("another pool revoked the access token")
	}
	if err := h.Store.RevokeAllAccessTokens(b, userA); err != nil {
		t.Errorf("RevokeAllAccessTokens from another pool = %v, want nil", err)
	}
	if ok, _ := h.Store.IsAccessTokenActive(a, access.ID); !ok {
		t.Error("another pool revoked every access token")
	}
	if finder, ok := h.Store.(auth.AccessTokenOwnerFinder); ok {
		wantErr(t, "FindAccessTokenOwner from another pool",
			errOf(finder.FindAccessTokenOwner(b, access.ID)), auth.ErrNotFound)
	}

	refresh := refreshToken(userA, now())
	if err := h.Store.SaveRefreshToken(a, refresh); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	wantErr(t, "FindRefreshTokenByHash from another pool",
		errOf(h.Store.FindRefreshTokenByHash(b, refresh.Hash)), auth.ErrNotFound)
	if err := h.Store.RevokeRefreshToken(b, refresh.ID); err != nil {
		t.Errorf("RevokeRefreshToken from another pool = %v, want nil", err)
	}
	if got, _ := h.Store.FindRefreshTokenByHash(a, refresh.Hash); got.RevokedAt != nil {
		t.Error("another pool revoked the refresh token")
	}
	if err := h.Store.RevokeAllRefreshTokens(b, userA); err != nil {
		t.Errorf("RevokeAllRefreshTokens from another pool = %v, want nil", err)
	}
	if got, _ := h.Store.FindRefreshTokenByHash(a, refresh.Hash); got.RevokedAt != nil {
		t.Error("another pool revoked every refresh token")
	}

	ott := auth.OneTimeToken{
		ID: uuid.New().String(), UserID: userA, Kind: auth.OTTPasswordReset,
		Hash: hash(), ExpiresAt: now().Add(ttl),
	}
	if err := h.Store.SaveOTT(a, ott); err != nil {
		t.Fatalf("SaveOTT: %v", err)
	}
	wantErr(t, "FindOTTByHash from another pool",
		errOf(h.Store.FindOTTByHash(b, ott.Hash, ott.Kind)), auth.ErrNotFound)
	wantErr(t, "MarkOTTUsed from another pool",
		h.Store.MarkOTTUsed(b, ott.ID), auth.ErrTokenUsed)
	if got, _ := h.Store.FindOTTByHash(a, ott.Hash, ott.Kind); got.UsedAt != nil {
		t.Error("another pool used the one-time token")
	}
	if revoker, ok := h.Store.(auth.OTTRevoker); ok {
		if err := revoker.RevokeOTTsByUser(b, userA, ott.Kind); err != nil {
			t.Errorf("RevokeOTTsByUser from another pool = %v, want nil", err)
		}
		if got, _ := h.Store.FindOTTByHash(a, ott.Hash, ott.Kind); got.UsedAt != nil {
			t.Error("another pool revoked the one-time token")
		}
	}
}

func accountPoolIsolation(a, b context.Context, t *testing.T, h Harness, userA string) {
	t.Helper()

	account, err := h.Store.SaveAccount(a, newAccount(userA))
	if err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	wantErr(t, "FindAccountBySubject from another pool",
		errOf(h.Store.FindAccountBySubject(b, account.Provider, account.Subject)), auth.ErrAccountNotFound)
	if got, err := h.Store.ListAccountsByUser(b, userA); err != nil || len(got) != 0 {
		t.Errorf("ListAccountsByUser from another pool = %v, %v; want none", got, err)
	}
	wantErr(t, "DeleteAccount from another pool",
		h.Store.DeleteAccount(b, userA, account.ID), auth.ErrAccountNotFound)
	if err := h.Store.TouchAccountLastUsed(b, account.ID); err != nil {
		t.Errorf("TouchAccountLastUsed from another pool = %v, want nil", err)
	}
	got, err := h.Store.FindAccountBySubject(a, account.Provider, account.Subject)
	if err != nil || got.LastUsedAt != nil {
		t.Errorf("another pool touched the account: %+v, %v", got, err)
	}
}

// errOf drops a value and returns its error, so a call can be read as a single
// expression in wantErr.
func errOf[T any](_ T, err error) error {
	return err
}
