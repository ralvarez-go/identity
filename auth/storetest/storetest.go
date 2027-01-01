// Package storetest is the behavioral suite every auth store must pass. The
// in-memory and Postgres adapters run it, so the store consumers test against
// cannot drift from the one they deploy. A third-party adapter can run it too.
package storetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/scope"
)

// ttl and skew size the expiry cases.
const (
	ttl  = time.Hour
	skew = time.Minute
	// signCountFirst and signCountStale drive the credential counter case: a
	// lower count must never overwrite a higher one.
	signCountFirst = 10
	signCountStale = 5
)

// Store is the full surface the suite exercises.
//
//nolint:interfacebloat // a pure aggregation of the eight store ports one adapter implements
type Store interface {
	auth.AccessTokenStore
	auth.RefreshTokenStore
	auth.OTTStore
	auth.BackupCodeStore
	auth.RoleStore
	auth.UserRoleStore
	auth.PermissionStore
	auth.CredentialStore
	auth.AccountStore
	auth.LegacyBackupCodeCounter
}

// Harness is one isolated store for one test. A write that violates a
// constraint can abort the transaction a Postgres harness runs in, so a test
// makes such a write its last step.
type Harness struct {
	// Store starts empty as far as the test can see.
	Store Store
	// NewUser creates the user row a store with foreign keys needs and
	// returns its id, in the default pool. The store does not check users
	// itself.
	NewUser func() string
	// NewUserInPool creates the user row in pool, for the counts scoped to one.
	NewUserInPool func(pool string) string
	// NewApplication creates an application and returns its id, for the
	// RBAC scoping cases, which act in it through scope.WithApplication.
	NewApplication func() string
	// NewApplicationInPool creates an application in pool and returns its id,
	// for the cross-pool isolation case.
	NewApplicationInPool func(pool string) string
	// NewPool creates a user pool and returns its id, for the account
	// pool-scoping cases.
	NewPool func() string
}

// suiteCase is one named test function in the store suite.
type suiteCase struct {
	fn   func(t *testing.T, h Harness)
	name string
}

// checkCase is one named store call expected to succeed on unknown rows.
type checkCase struct {
	err  error
	name string
}

// Run executes the suite. newHarness is called once per test and must return
// an isolated store: a fresh instance, or one inside a rolled-back
// transaction.
func Run(t *testing.T, newHarness func(t *testing.T) Harness) {
	t.Helper()

	cases := []suiteCase{
		{accessTokens, "AccessTokens"},
		{refreshRoundTripAndRotation, "RefreshRoundTripAndRotation"},
		{refreshRevocation, "RefreshRevocation"},
		{sessions, "Sessions"},
		{oneTimeTokens, "OneTimeTokens"},
		{ottRevokeByUser, "OTTRevokeByUser"},
		{backupCodes, "BackupCodes"},
		{legacyBackupCodeCount, "LegacyBackupCodeCount"},
		{roles, "Roles"},
		{roleCodeUniqueOnCreate, "RoleCodeUniqueOnCreate"},
		{roleCodeUniqueOnUpdate, "RoleCodeUniqueOnUpdate"},
		{deletedRoleCodeIsReusable, "DeletedRoleCodeIsReusable"},
		{userRoles, "UserRoles"},
		{permissions, "Permissions"},
		{permissionCodeUniqueOnCreate, "PermissionCodeUniqueOnCreate"},
		{credentials, "Credentials"},
		{linkedAccounts, "LinkedAccounts"},
		{accountSubjectUnique, "AccountSubjectUnique"},
		{accountsArePoolScoped, "AccountsArePoolScoped"},
		{otherPoolIsolation, "OtherPoolIsolation"},
		{accountLastUsed, "AccountLastUsed"},
		{unknownAccount, "UnknownAccount"},
		{unknownRows, "UnknownRows"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.fn(t, newHarness(t))
		})
	}
}

func now() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond)
}

// hash returns a unique token hash for a row.
func hash() string {
	return "hash-" + uuid.New().String()
}

// code returns a unique code for a role or permission.
func code(prefix string) string {
	return prefix + "-" + uuid.New().String()[:8]
}

// appCtx scopes ctx to appID, as a consumer's request does.
func appCtx(appID string) context.Context {
	return scope.WithApplication(context.Background(), appID, "test")
}

func wantErr(t *testing.T, op string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s = %v, want %v", op, got, want)
	}
}

func mustSaveAccess(t *testing.T, h Harness, tok auth.AccessToken) {
	t.Helper()
	if err := h.Store.SaveAccessToken(context.Background(), tok); err != nil {
		t.Fatalf("SaveAccessToken: %v", err)
	}
}

func accessToken(userID string) auth.AccessToken {
	return auth.AccessToken{
		ID: uuid.New().String(), UserID: userID, Hash: hash(),
		ExpiresAt: now().Add(ttl),
	}
}

func refreshToken(userID string, createdAt time.Time) auth.RefreshToken {
	return auth.RefreshToken{
		ID: uuid.New().String(), UserID: userID, Hash: hash(), UserAgent: "ua", IP: "127.0.0.1",
		CreatedAt: createdAt, ExpiresAt: createdAt.Add(ttl),
	}
}

func accessTokens(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()

	live := accessToken(user)
	mustSaveAccess(t, h, live)
	if ok, err := h.Store.IsAccessTokenActive(ctx, live.ID); err != nil || !ok {
		t.Fatalf("active token = %v, %v; want true", ok, err)
	}

	if err := h.Store.RevokeAccessToken(ctx, live.ID); err != nil {
		t.Fatalf("RevokeAccessToken: %v", err)
	}
	if ok, _ := h.Store.IsAccessTokenActive(ctx, live.ID); ok {
		t.Error("a revoked token is active")
	}
	if ok, _ := h.Store.IsAccessTokenActive(ctx, uuid.New().String()); ok {
		t.Error("an unknown token is active")
	}
	if err := h.Store.RevokeAccessToken(ctx, live.ID); err != nil {
		t.Errorf("revoking twice = %v, want nil", err)
	}

	kept, revoked := accessToken(user), accessToken(other)
	mustSaveAccess(t, h, kept)
	mustSaveAccess(t, h, revoked)
	if err := h.Store.RevokeAllAccessTokens(ctx, user); err != nil {
		t.Fatalf("RevokeAllAccessTokens: %v", err)
	}
	if ok, _ := h.Store.IsAccessTokenActive(ctx, kept.ID); ok {
		t.Error("RevokeAllAccessTokens left a user token active")
	}
	if ok, _ := h.Store.IsAccessTokenActive(ctx, revoked.ID); !ok {
		t.Error("RevokeAllAccessTokens revoked another user's token")
	}
}

func refreshRoundTripAndRotation(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user := h.NewUser()
	created := now()
	first := refreshToken(user, created)
	if err := h.Store.SaveRefreshToken(ctx, first); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}

	got, err := h.Store.FindRefreshTokenByHash(ctx, first.Hash)
	if err != nil {
		t.Fatalf("FindRefreshTokenByHash: %v", err)
	}
	if got.ID != first.ID || got.UserID != user || got.RevokedAt != nil || got.Rotated {
		t.Errorf("fresh token = %+v", got)
	}
	if !got.SessionStartedAt.Equal(created) {
		t.Errorf("SessionStartedAt = %v, want the creation time %v", got.SessionStartedAt, created)
	}

	second := refreshToken(user, created.Add(skew))
	second.RotatedFromID = &first.ID
	second.SessionStartedAt = created
	if err = h.Store.RotateRefreshToken(ctx, first.Hash, second); err != nil {
		t.Fatalf("RotateRefreshToken: %v", err)
	}

	old, err := h.Store.FindRefreshTokenByHash(ctx, first.Hash)
	if err != nil {
		t.Fatalf("Find rotated token: %v", err)
	}
	if old.RevokedAt == nil || !old.Rotated {
		t.Errorf("rotated token = %+v; want revoked and marked rotated", old)
	}
	next, err := h.Store.FindRefreshTokenByHash(ctx, second.Hash)
	if err != nil || next.RotatedFromID == nil || *next.RotatedFromID != first.ID {
		t.Errorf("successor = %+v, %v; want RotatedFromID %s", next, err, first.ID)
	}

	wantErr(t, "rotate a spent token",
		h.Store.RotateRefreshToken(ctx, first.Hash, refreshToken(user, now())), auth.ErrTokenReuse)
	wantErr(t, "rotate an unknown token",
		h.Store.RotateRefreshToken(ctx, hash(), refreshToken(user, now())), auth.ErrTokenReuse)
}

func refreshRevocation(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	created := now()
	one := refreshToken(user, created)
	two := refreshToken(user, created.Add(time.Second))
	foreign := refreshToken(other, created)

	for _, tok := range []auth.RefreshToken{one, two, foreign} {
		if err := h.Store.SaveRefreshToken(ctx, tok); err != nil {
			t.Fatalf("SaveRefreshToken: %v", err)
		}
	}
	if err := h.Store.RevokeRefreshToken(ctx, one.ID); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	if got, _ := h.Store.FindRefreshTokenByHash(ctx, one.Hash); got.RevokedAt == nil {
		t.Error("RevokeRefreshToken left the token live")
	}
	if got, _ := h.Store.FindRefreshTokenByHash(ctx, two.Hash); got.RevokedAt != nil {
		t.Error("RevokeRefreshToken revoked another token")
	}

	if err := h.Store.RevokeAllRefreshTokens(ctx, user); err != nil {
		t.Fatalf("RevokeAllRefreshTokens: %v", err)
	}
	if got, _ := h.Store.FindRefreshTokenByHash(ctx, two.Hash); got.RevokedAt == nil {
		t.Error("RevokeAllRefreshTokens left a user token live")
	}
	if got, _ := h.Store.FindRefreshTokenByHash(ctx, foreign.Hash); got.RevokedAt != nil {
		t.Error("RevokeAllRefreshTokens revoked another user's token")
	}
}

func sessions(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	base := now().Add(-10 * time.Minute)
	old, recent, foreign := refreshToken(user, base), refreshToken(user, base.Add(skew)), refreshToken(other, base)
	expired := refreshToken(user, base.Add(2*skew))
	expired.ExpiresAt = now().Add(-skew)

	for _, tok := range []auth.RefreshToken{old, recent, expired, foreign} {
		if err := h.Store.SaveRefreshToken(ctx, tok); err != nil {
			t.Fatalf("SaveRefreshToken: %v", err)
		}
	}

	got, err := h.Store.ListSessionsByUser(ctx, user)
	if err != nil {
		t.Fatalf("ListSessionsByUser: %v", err)
	}
	if ids := sessionIDs(got); !slices.Equal(ids, []string{recent.ID, old.ID}) {
		t.Fatalf("sessions = %v, want [%s %s] (newest first, expired and foreign excluded)",
			ids, recent.ID, old.ID)
	}
	if !got[1].LastUsedAt.Equal(old.CreatedAt) {
		t.Errorf("LastUsedAt = %v, want the creation time %v", got[1].LastUsedAt, old.CreatedAt)
	}

	// A rotation stamps last-used and retires the old session.
	successor := refreshToken(user, now())
	successor.RotatedFromID = &old.ID
	if err = h.Store.RotateRefreshToken(ctx, old.Hash, successor); err != nil {
		t.Fatalf("RotateRefreshToken: %v", err)
	}
	if err = h.Store.RevokeRefreshToken(ctx, recent.ID); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	got, err = h.Store.ListSessionsByUser(ctx, user)
	if err != nil || len(got) != 1 || got[0].ID != successor.ID {
		t.Fatalf("after rotation = %v, %v; want only %s", sessionIDs(got), err, successor.ID)
	}
	if got[0].LastUsedAt.IsZero() {
		t.Error("a rotated session reports no last-used time")
	}
}

func sessionIDs(sessions []auth.Session) []string {
	ids := make([]string, len(sessions))
	for i, s := range sessions {
		ids[i] = s.ID
	}

	return ids
}

func oneTimeTokens(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user := h.NewUser()
	tok := auth.OneTimeToken{
		ID: uuid.New().String(), UserID: user, Kind: auth.OTTPasswordReset,
		Hash: hash(), ExpiresAt: now().Add(ttl),
	}
	if err := h.Store.SaveOTT(ctx, tok); err != nil {
		t.Fatalf("SaveOTT: %v", err)
	}
	got, err := h.Store.FindOTTByHash(ctx, tok.Hash, tok.Kind)
	if err != nil || got.ID != tok.ID || got.UsedAt != nil {
		t.Fatalf("FindOTTByHash = %+v, %v", got, err)
	}
	if _, err = h.Store.FindOTTByHash(ctx, tok.Hash, auth.OTTEmailChange); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("wrong kind = %v, want auth.ErrNotFound", err)
	}

	if err = h.Store.MarkOTTUsed(ctx, tok.ID); err != nil {
		t.Fatalf("MarkOTTUsed: %v", err)
	}
	if got, _ = h.Store.FindOTTByHash(ctx, tok.Hash, tok.Kind); got.UsedAt == nil {
		t.Error("MarkOTTUsed left UsedAt nil")
	}
	wantErr(t, "mark a spent token", h.Store.MarkOTTUsed(ctx, tok.ID), auth.ErrTokenUsed)
	wantErr(t, "mark an unknown token", h.Store.MarkOTTUsed(ctx, uuid.New().String()), auth.ErrTokenUsed)
}

func ottRevokeByUser(t *testing.T, h Harness) {
	t.Helper()

	revoker, ok := h.Store.(auth.OTTRevoker)
	if !ok {
		t.Skip("store does not implement auth.OTTRevoker")
	}

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	// The hash column is unique regardless of kind, so each token needs its own.
	reset := auth.OneTimeToken{
		ID: uuid.New().String(), UserID: user, Kind: auth.OTTPasswordReset,
		Hash: hash(), ExpiresAt: now().Add(ttl),
	}
	change := auth.OneTimeToken{
		ID: uuid.New().String(), UserID: user, Kind: auth.OTTEmailChange,
		Hash: hash(), ExpiresAt: now().Add(ttl),
	}
	foreign := auth.OneTimeToken{
		ID: uuid.New().String(), UserID: other, Kind: auth.OTTPasswordReset,
		Hash: hash(), ExpiresAt: now().Add(ttl),
	}
	for _, tok := range []auth.OneTimeToken{reset, change, foreign} {
		if err := h.Store.SaveOTT(ctx, tok); err != nil {
			t.Fatalf("SaveOTT: %v", err)
		}
	}

	if err := revoker.RevokeOTTsByUser(ctx, user, auth.OTTPasswordReset); err != nil {
		t.Fatalf("RevokeOTTsByUser: %v", err)
	}
	if got, _ := h.Store.FindOTTByHash(ctx, reset.Hash, reset.Kind); got.UsedAt == nil {
		t.Error("the matching token was not revoked")
	}
	if got, _ := h.Store.FindOTTByHash(ctx, change.Hash, change.Kind); got.UsedAt != nil {
		t.Error("a token of another kind was revoked")
	}
	if got, _ := h.Store.FindOTTByHash(ctx, foreign.Hash, foreign.Kind); got.UsedAt != nil {
		t.Error("another user's token was revoked")
	}
	if err := revoker.RevokeOTTsByUser(ctx, user, auth.OTTPasswordReset); err != nil {
		t.Errorf("RevokeOTTsByUser is not idempotent: %v", err)
	}
}

func legacyBackupCodeCount(t *testing.T, h Harness) {
	t.Helper()

	// A pool of its own: the count is pool-wide, and another test may have
	// committed legacy codes in the default one.
	pool := h.NewPool()
	ctx := scope.WithPool(context.Background(), pool)
	user := h.NewUserInPool(pool)
	if err := h.Store.SaveBackupCodes(ctx, user, []string{
		"h3:v1:" + hash(), // the keyring form, not counted
		"h2:" + hash(),    // the unversioned pepper
		hash(),            // bare SHA-256
	}); err != nil {
		t.Fatalf("SaveBackupCodes: %v", err)
	}
	n, err := h.Store.CountLegacyBackupCodes(ctx)
	if err != nil || n != 2 {
		t.Fatalf("CountLegacyBackupCodes = %d, %v; want 2", n, err)
	}
}

func backupCodes(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	first, second := hash(), hash()
	if err := h.Store.SaveBackupCodes(ctx, user, []string{first, second}); err != nil {
		t.Fatalf("SaveBackupCodes: %v", err)
	}

	got, err := h.Store.FindBackupCodeByHash(ctx, user, first)
	if err != nil || got.ID == "" || got.UserID != user || got.UsedAt != nil {
		t.Fatalf("FindBackupCodeByHash = %+v, %v", got, err)
	}
	if _, err = h.Store.FindBackupCodeByHash(ctx, other, first); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("another user's code = %v, want auth.ErrNotFound", err)
	}

	if err = h.Store.MarkBackupCodeUsed(ctx, got.ID); err != nil {
		t.Fatalf("MarkBackupCodeUsed: %v", err)
	}
	wantErr(t, "reuse a code", h.Store.MarkBackupCodeUsed(ctx, got.ID), auth.ErrBackupCodeInvalid)
	wantErr(t, "mark an unknown code", h.Store.MarkBackupCodeUsed(ctx, uuid.New().String()), auth.ErrBackupCodeInvalid)

	// Saving a new set replaces the old one, rather than accumulating.
	third := hash()
	if err = h.Store.SaveBackupCodes(ctx, user, []string{third}); err != nil {
		t.Fatalf("SaveBackupCodes replacing: %v", err)
	}
	if _, err = h.Store.FindBackupCodeByHash(ctx, user, second); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("old code survived replacement: %v", err)
	}
	if _, err = h.Store.FindBackupCodeByHash(ctx, user, third); err != nil {
		t.Errorf("new code missing: %v", err)
	}

	if err = h.Store.DeleteAllBackupCodes(ctx, user); err != nil {
		t.Fatalf("DeleteAllBackupCodes: %v", err)
	}
	if _, err = h.Store.FindBackupCodeByHash(ctx, user, third); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("code survived deletion: %v", err)
	}
}

// newRole creates a role in ctx with a unique code.
func newRole(ctx context.Context, t *testing.T, h Harness, name string) auth.Role {
	t.Helper()

	r, err := h.Store.CreateRole(ctx, auth.Role{ID: uuid.New().String(), Code: code("role"), Name: name})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	return r
}

func roles(t *testing.T, h Harness) {
	t.Helper()

	c := appCtx(h.NewApplication())
	editor := newRole(c, t, h, "Editor")
	viewer := newRole(c, t, h, "Viewer")

	got, err := h.Store.GetRoleByID(c, editor.ID)
	if err != nil || got.Code != editor.Code || got.Name != "Editor" {
		t.Fatalf("GetRoleByID = %+v, %v", got, err)
	}
	got, err = h.Store.GetRoleByCode(c, viewer.Code)
	if err != nil || got.ID != viewer.ID {
		t.Fatalf("GetRoleByCode = %+v, %v", got, err)
	}
	all, err := h.Store.ListRoles(c)
	if err != nil || len(all) != 2 || all[0].Name != "Editor" || all[1].Name != "Viewer" {
		t.Fatalf("ListRoles = %+v, %v; want Editor then Viewer", all, err)
	}

	editor.Name = "Administrator"
	if _, err = h.Store.UpdateRole(c, editor); err != nil {
		t.Fatalf("UpdateRole: %v", err)
	}
	if got, _ = h.Store.GetRoleByID(c, editor.ID); got.Name != "Administrator" {
		t.Errorf("after UpdateRole Name = %q", got.Name)
	}
	if _, err = h.Store.UpdateRole(c, auth.Role{ID: uuid.New().String(), Code: code("role"), Name: "x"}); !errors.Is(
		err, auth.ErrRoleNotFound,
	) {
		t.Errorf("update an unknown role = %v, want auth.ErrRoleNotFound", err)
	}

	if err = h.Store.DeleteRole(c, viewer.ID, h.NewUser()); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}
	if _, err = h.Store.GetRoleByID(c, viewer.ID); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("deleted role still readable: %v", err)
	}
	if all, _ = h.Store.ListRoles(c); len(all) != 1 {
		t.Errorf("ListRoles after delete = %+v", all)
	}
	if err = h.Store.DeleteRole(c, viewer.ID, h.NewUser()); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("second delete = %v, want auth.ErrRoleNotFound", err)
	}

	// Roles belong to the application on the context.
	if _, err = h.Store.GetRoleByID(context.Background(), editor.ID); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("another application sees the role: %v", err)
	}
	if _, err = h.Store.GetRoleByCode(context.Background(), editor.Code); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("another application resolves the code: %v", err)
	}
}

func roleCodeUniqueOnCreate(t *testing.T, h Harness) {
	t.Helper()

	c := appCtx(h.NewApplication())
	existing := newRole(c, t, h, "Existing")

	// Last step: a constraint violation aborts a Postgres transaction.
	_, err := h.Store.CreateRole(c, auth.Role{ID: uuid.New().String(), Code: existing.Code, Name: "Clone"})
	wantErr(t, "duplicate role code", err, auth.ErrRoleCodeTaken)
}

func roleCodeUniqueOnUpdate(t *testing.T, h Harness) {
	t.Helper()

	c := appCtx(h.NewApplication())
	first := newRole(c, t, h, "First")
	second := newRole(c, t, h, "Second")
	second.Code = first.Code

	// Last step: a constraint violation aborts a Postgres transaction.
	_, err := h.Store.UpdateRole(c, second)
	wantErr(t, "update onto a taken role code", err, auth.ErrRoleCodeTaken)
}

func deletedRoleCodeIsReusable(t *testing.T, h Harness) {
	t.Helper()

	c := appCtx(h.NewApplication())
	role := newRole(c, t, h, "Temporary")
	if err := h.Store.DeleteRole(c, role.ID, h.NewUser()); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}
	reused, err := h.Store.CreateRole(c, auth.Role{ID: uuid.New().String(), Code: role.Code, Name: "Reused"})
	if err != nil {
		t.Fatalf("a deleted role's code must be reusable: %v", err)
	}
	if reused.ID == role.ID {
		t.Error("CreateRole returned the deleted role")
	}
}

func userRoles(t *testing.T, h Harness) {
	t.Helper()

	c := appCtx(h.NewApplication())
	user := h.NewUser()
	role := newRole(c, t, h, "Member")

	if err := h.Store.AssignRoleToUser(c, user, role.ID, user); err != nil {
		t.Fatalf("AssignRoleToUser: %v", err)
	}
	if err := h.Store.AssignRoleToUser(c, user, role.ID, user); err != nil {
		t.Errorf("repeated AssignRoleToUser = %v, want nil", err)
	}
	if got, err := h.Store.ListRolesForUser(c, user); err != nil || len(got) != 1 || got[0].ID != role.ID {
		t.Fatalf("ListRolesForUser = %+v, %v", got, err)
	}
	if err := h.Store.AssignRoleToUser(c, user, uuid.New().String(), user); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("unknown role = %v, want auth.ErrRoleNotFound", err)
	}

	if err := h.Store.RemoveRoleFromUser(c, user, role.ID); err != nil {
		t.Fatalf("RemoveRoleFromUser: %v", err)
	}
	if got, _ := h.Store.ListRolesForUser(c, user); len(got) != 0 {
		t.Errorf("after removal = %+v", got)
	}
	if err := h.Store.RemoveRoleFromUser(c, user, role.ID); err != nil {
		t.Errorf("repeated RemoveRoleFromUser = %v, want nil", err)
	}
	if err := h.Store.RemoveRoleFromUser(c, user, uuid.New().String()); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("remove an unknown role = %v, want auth.ErrRoleNotFound", err)
	}

	// A user who was never granted anything has no roles, though roles exist.
	if got, err := h.Store.ListRolesForUser(c, h.NewUser()); err != nil || len(got) != 0 {
		t.Errorf("a user with no grants has roles %+v, %v", got, err)
	}

	// A role from another application cannot be granted.
	other := appCtx(h.NewApplication())
	foreign := newRole(other, t, h, "Foreign")
	if err := h.Store.AssignRoleToUser(c, user, foreign.ID, user); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("cross-application grant = %v, want auth.ErrRoleNotFound", err)
	}
}

// newPermission creates a permission in ctx with a unique code.
func newPermission(ctx context.Context, t *testing.T, h Harness, name string) auth.Permission {
	t.Helper()

	p, err := h.Store.CreatePermission(ctx, auth.Permission{ID: uuid.New().String(), Code: code(name)})
	if err != nil {
		t.Fatalf("CreatePermission: %v", err)
	}

	return p
}

func permissions(t *testing.T, h Harness) {
	t.Helper()

	c := appCtx(h.NewApplication())
	user := h.NewUser()
	read, write := newPermission(c, t, h, "read"), newPermission(c, t, h, "write")
	role := newRole(c, t, h, "Member")

	got, err := h.Store.GetPermissionByID(c, read.ID)
	if err != nil || got.Code != read.Code {
		t.Fatalf("GetPermissionByID = %+v, %v", got, err)
	}
	if got, err = h.Store.GetPermissionByCode(c, write.Code); err != nil || got.ID != write.ID {
		t.Fatalf("GetPermissionByCode = %+v, %v", got, err)
	}
	if all, err := h.Store.ListPermissions(c); err != nil || len(all) != 2 ||
		!slices.ContainsFunc(all, func(p auth.Permission) bool { return p.ID == read.ID }) ||
		!slices.ContainsFunc(all, func(p auth.Permission) bool { return p.ID == write.ID }) {
		t.Fatalf("ListPermissions = %+v, %v; want %s and %s", all, err, read.ID, write.ID)
	}

	if err = h.Store.SetRolePermission(c, role.ID, read.ID); err != nil {
		t.Fatalf("SetRolePermission: %v", err)
	}
	if err = h.Store.SetRolePermission(c, role.ID, read.ID); err != nil {
		t.Errorf("repeated SetRolePermission = %v, want nil", err)
	}
	if err = h.Store.SetRolePermission(c, role.ID, write.ID); err != nil {
		t.Fatalf("SetRolePermission: %v", err)
	}
	if err = h.Store.AssignRoleToUser(c, user, role.ID, user); err != nil {
		t.Fatalf("AssignRoleToUser: %v", err)
	}
	codes, err := h.Store.GetPermissionsForUser(c, user)
	if err != nil {
		t.Fatalf("GetPermissionsForUser: %v", err)
	}
	if want := []string{read.Code, write.Code}; !slices.Equal(codes, sorted(want)) {
		t.Errorf("permission codes = %v, want %v (ordered)", codes, sorted(want))
	}
	if perms, _ := h.Store.ListPermissionsForRole(c, role.ID); len(perms) != 2 {
		t.Errorf("ListPermissionsForRole = %+v, want 2", perms)
	}

	if err = h.Store.RemoveRolePermission(c, role.ID, write.ID); err != nil {
		t.Fatalf("RemoveRolePermission: %v", err)
	}
	if codes, _ = h.Store.GetPermissionsForUser(c, user); !slices.Equal(codes, []string{read.Code}) {
		t.Errorf("after removal = %v, want [%s]", codes, read.Code)
	}
	if err = h.Store.SetRolePermission(c, uuid.New().String(), read.ID); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("unknown role = %v, want auth.ErrRoleNotFound", err)
	}
	if err = h.Store.SetRolePermission(c, role.ID, uuid.New().String()); !errors.Is(
		err, auth.ErrPermissionNotFound,
	) {
		t.Errorf("unknown permission = %v, want auth.ErrPermissionNotFound", err)
	}
	if _, err = h.Store.ListPermissionsForRole(c, uuid.New().String()); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("permissions of an unknown role = %v, want auth.ErrRoleNotFound", err)
	}

	// A permission from another application cannot be granted.
	other := appCtx(h.NewApplication())
	foreign := newPermission(other, t, h, "foreign")
	if err = h.Store.SetRolePermission(c, role.ID, foreign.ID); !errors.Is(err, auth.ErrPermissionNotFound) {
		t.Errorf("cross-application grant = %v, want auth.ErrPermissionNotFound", err)
	}
	if _, err = h.Store.GetPermissionByID(c, foreign.ID); !errors.Is(err, auth.ErrPermissionNotFound) {
		t.Errorf("cross-application get = %v, want auth.ErrPermissionNotFound", err)
	}
}

func sorted(codes []string) []string {
	out := slices.Clone(codes)
	slices.Sort(out)

	return out
}

func permissionCodeUniqueOnCreate(t *testing.T, h Harness) {
	t.Helper()

	c := appCtx(h.NewApplication())
	existing := newPermission(c, t, h, "taken")

	// Last step: a constraint violation aborts a Postgres transaction.
	_, err := h.Store.CreatePermission(c, auth.Permission{ID: uuid.New().String(), Code: existing.Code})
	wantErr(t, "duplicate permission code", err, auth.ErrPermissionCodeTaken)
}

func credentials(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	first := auth.Credential{
		ID: "cred-" + uuid.New().String(), UserID: user, PublicKey: []byte{1, 2, 3},
		AttestationType: "none", Transports: []string{"usb", "nfc"},
	}
	if err := h.Store.SaveCredential(ctx, first); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	second := auth.Credential{ID: "cred-" + uuid.New().String(), UserID: user, PublicKey: []byte{4}}
	if err := h.Store.SaveCredential(ctx, second); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	foreign := auth.Credential{ID: "cred-" + uuid.New().String(), UserID: other, PublicKey: []byte{5}}
	if err := h.Store.SaveCredential(ctx, foreign); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}

	got, err := h.Store.FindCredentialsByUserID(ctx, user)
	if err != nil || len(got) != 2 {
		t.Fatalf("FindCredentialsByUserID = %+v, %v; want 2", got, err)
	}
	if !slices.ContainsFunc(got, func(c auth.Credential) bool {
		return c.ID == first.ID && !c.CreatedAt.IsZero() && slices.Equal(c.Transports, first.Transports) &&
			slices.Equal(c.PublicKey, first.PublicKey) && c.AttestationType == first.AttestationType
	}) {
		t.Errorf("stored credential = %+v; want %+v", got, first)
	}
	if got, _ = h.Store.FindCredentialsByUserID(ctx, h.NewUser()); len(got) != 0 {
		t.Errorf("a user without credentials = %+v", got)
	}

	if err = h.Store.UpdateCredentialSignCount(ctx, first.ID, signCountFirst); err != nil {
		t.Fatalf("UpdateCredentialSignCount: %v", err)
	}
	if count := signCount(t, h, first.ID, user); count != signCountFirst {
		t.Errorf("sign count = %d, want %d", count, signCountFirst)
	}
	if err = h.Store.UpdateCredentialSignCount(ctx, first.ID, signCountStale); err != nil {
		t.Errorf("stale count = %v, want nil", err)
	}
	if count := signCount(t, h, first.ID, user); count != signCountFirst {
		t.Errorf("a stale count moved the sign count back to %d", count)
	}
	if err = h.Store.UpdateCredentialSignCount(ctx, uuid.New().String(), signCountFirst); err != nil {
		t.Errorf("unknown credential = %v, want nil", err)
	}

	// Deleting is scoped to the owner.
	if err = h.Store.DeleteCredential(ctx, other, first.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if count := len(credentialsOf(t, h, user)); count != 2 {
		t.Errorf("another user deleted the credential: %d left", count)
	}
	if err = h.Store.DeleteCredential(ctx, user, first.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if count := len(credentialsOf(t, h, user)); count != 1 {
		t.Errorf("after delete = %d credentials, want 1", count)
	}
}

func credentialsOf(t *testing.T, h Harness, userID string) []auth.Credential {
	t.Helper()

	got, err := h.Store.FindCredentialsByUserID(context.Background(), userID)
	if err != nil {
		t.Fatalf("FindCredentialsByUserID: %v", err)
	}

	return got
}

func signCount(t *testing.T, h Harness, credentialID, userID string) uint32 {
	t.Helper()

	for _, c := range credentialsOf(t, h, userID) {
		if c.ID == credentialID {
			return c.SignCount
		}
	}
	t.Fatalf("credential %s not found", credentialID)

	return 0
}

func newAccount(userID string) auth.Account {
	return auth.Account{
		ID: uuid.New().String(), UserID: userID, Provider: "github",
		Subject: "subject-" + uuid.New().String(), Email: "linked@example.com", EmailVerified: true,
	}
}

func linkedAccounts(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	github, err := h.Store.SaveAccount(ctx, newAccount(user))
	if err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	if github.ID == "" || github.CreatedAt.IsZero() || github.PoolID == "" {
		t.Fatalf("SaveAccount returned an incomplete account: %+v", github)
	}
	if !github.EmailVerified || github.LastUsedAt != nil {
		t.Errorf("saved account = %+v; want verified and no last use", github)
	}

	got, err := h.Store.FindAccountBySubject(ctx, github.Provider, github.Subject)
	if err != nil || got.ID != github.ID || got.UserID != user || got.Email != github.Email {
		t.Fatalf("FindAccountBySubject = %+v, %v", got, err)
	}

	google := newAccount(user)
	google.Provider = "google"
	if _, err = h.Store.SaveAccount(ctx, google); err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	foreign := newAccount(other)
	if _, err = h.Store.SaveAccount(ctx, foreign); err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	list, err := h.Store.ListAccountsByUser(ctx, user)
	if err != nil || len(list) != 2 || list[0].Provider != "github" || list[1].Provider != "google" {
		t.Fatalf("ListAccountsByUser = %+v, %v; want github then google", list, err)
	}

	// Deleting is scoped to the owner.
	wantErr(t, "delete another user's account",
		h.Store.DeleteAccount(ctx, other, github.ID), auth.ErrAccountNotFound)
	if _, err = h.Store.FindAccountBySubject(ctx, github.Provider, github.Subject); err != nil {
		t.Fatalf("a foreign delete removed the account: %v", err)
	}
	if err = h.Store.DeleteAccount(ctx, user, github.ID); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	_, err = h.Store.FindAccountBySubject(ctx, github.Provider, github.Subject)
	wantErr(t, "find after delete", err, auth.ErrAccountNotFound)
	wantErr(t, "delete twice", h.Store.DeleteAccount(ctx, user, github.ID), auth.ErrAccountNotFound)
}

func accountSubjectUnique(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	first, err := h.Store.SaveAccount(ctx, newAccount(h.NewUser()))
	if err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	clone := newAccount(h.NewUser())
	clone.Provider, clone.Subject = first.Provider, first.Subject

	// Last step: a unique violation aborts a Postgres transaction.
	_, err = h.Store.SaveAccount(ctx, clone)
	wantErr(t, "a provider subject linked twice in one pool", err, auth.ErrAccountAlreadyLinked)
}

func accountsArePoolScoped(t *testing.T, h Harness) {
	t.Helper()

	poolA, poolB := h.NewPool(), h.NewPool()
	ctxA := scope.WithPool(context.Background(), poolA)
	ctxB := scope.WithPool(context.Background(), poolB)
	userA, userB := h.NewUser(), h.NewUser()
	inA := newAccount(userA)
	if _, err := h.Store.SaveAccount(ctxA, inA); err != nil {
		t.Fatalf("SaveAccount in pool A: %v", err)
	}

	if _, err := h.Store.FindAccountBySubject(ctxB, inA.Provider, inA.Subject); !errors.Is(
		err, auth.ErrAccountNotFound,
	) {
		t.Errorf("pool B sees pool A's account by subject: %v", err)
	}
	if list, _ := h.Store.ListAccountsByUser(ctxB, userA); len(list) != 0 {
		t.Errorf("pool B lists pool A's accounts: %+v", list)
	}
	wantErr(t, "delete from another pool",
		h.Store.DeleteAccount(ctxB, userA, inA.ID), auth.ErrAccountNotFound)

	// The same provider subject may link to another user in another pool.
	inB := newAccount(userB)
	inB.Provider, inB.Subject = inA.Provider, inA.Subject
	if _, err := h.Store.SaveAccount(ctxB, inB); err != nil {
		t.Fatalf("SaveAccount in pool B: %v", err)
	}
	if got, _ := h.Store.FindAccountBySubject(ctxA, inA.Provider, inA.Subject); got.UserID != userA {
		t.Errorf("pool A's account = %+v, want user %s", got, userA)
	}
	if got, _ := h.Store.FindAccountBySubject(ctxB, inB.Provider, inB.Subject); got.UserID != userB {
		t.Errorf("pool B's account = %+v, want user %s", got, userB)
	}
}

func accountLastUsed(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	account, err := h.Store.SaveAccount(ctx, newAccount(h.NewUser()))
	if err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	if err = h.Store.TouchAccountLastUsed(ctx, account.ID); err != nil {
		t.Fatalf("TouchAccountLastUsed: %v", err)
	}
	got, err := h.Store.FindAccountBySubject(ctx, account.Provider, account.Subject)
	if err != nil || got.LastUsedAt == nil {
		t.Fatalf("LastUsedAt = %v, %v; want a time", got.LastUsedAt, err)
	}
	if err = h.Store.TouchAccountLastUsed(ctx, uuid.New().String()); err != nil {
		t.Errorf("TouchAccountLastUsed on an unknown id = %v, want nil", err)
	}
}

func unknownAccount(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	_, err := h.Store.FindAccountBySubject(ctx, "github", uuid.New().String())
	wantErr(t, "find an unknown account", err, auth.ErrAccountNotFound)
	wantErr(t, "delete an unknown account",
		h.Store.DeleteAccount(ctx, h.NewUser(), uuid.New().String()), auth.ErrAccountNotFound)
}

func unknownRows(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user := h.NewUser()

	if _, err := h.Store.FindRefreshTokenByHash(ctx, hash()); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown refresh token = %v, want auth.ErrNotFound", err)
	}
	checks := []checkCase{
		{name: "RevokeAccessToken", err: h.Store.RevokeAccessToken(ctx, uuid.New().String())},
		{name: "RevokeRefreshToken", err: h.Store.RevokeRefreshToken(ctx, uuid.New().String())},
		{name: "RevokeAllAccessTokens", err: h.Store.RevokeAllAccessTokens(ctx, user)},
		{name: "RevokeAllRefreshTokens", err: h.Store.RevokeAllRefreshTokens(ctx, user)},
		{name: "DeleteAllBackupCodes", err: h.Store.DeleteAllBackupCodes(ctx, user)},
		{name: "DeleteCredential", err: h.Store.DeleteCredential(ctx, user, uuid.New().String())},
		{name: "UpdateCredentialSignCount", err: h.Store.UpdateCredentialSignCount(ctx, uuid.New().String(), 1)},
		{name: "SaveBackupCodes", err: h.Store.SaveBackupCodes(ctx, user, nil)},
	}
	for _, c := range checks {
		if c.err != nil {
			t.Errorf("%s on unknown rows = %v, want nil", c.name, c.err)
		}
	}
}
