package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// setPoolScopeSQL sets a pool's session scope and the platform ceiling, so the
// Save* queries stamp the shared bit the test needs.
const setPoolScopeSQL = `UPDATE user_pools SET session_scope = $2, allow_shared = $3 WHERE id = $1`

// revocableRows is one set of credentials saved for a user at an application.
type revocableRows struct {
	accessID    string
	refreshHash string
	ottHash     string
	deviceHash  string
}

// setPoolScope runs setPoolScopeSQL.
func setPoolScope(t *testing.T, tx pgx.Tx, pool, scopeValue string, allow bool) {
	t.Helper()

	if _, err := tx.Exec(context.Background(), setPoolScopeSQL, pool, scopeValue, allow); err != nil {
		t.Fatalf("set pool scope: %v", err)
	}
}

// scoped returns the context of a pool and an application.
func scoped(pool, app string) context.Context {
	return scope.WithApplication(scope.WithPool(context.Background(), pool), app, "app")
}

// saveRows stores an access token, refresh token, OTT and trusted device in ctx.
func saveRows(ctx context.Context, t *testing.T, store *Store, user string) revocableRows {
	t.Helper()

	accessID := uuid.New().String()
	now := time.Now().UTC().Truncate(time.Microsecond)
	appID := scope.ApplicationID(ctx)
	if err := store.SaveAccessToken(ctx, auth.AccessToken{
		ID: accessID, UserID: user, Hash: "hash-" + accessID, AppID: appID, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveAccessToken: %v", err)
	}
	refreshHash := "hash-" + uuid.New().String()
	if err := store.SaveRefreshToken(ctx, auth.RefreshToken{
		ID: uuid.New().String(), UserID: user, Hash: refreshHash, AppID: appID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	ottHash := "hash-" + uuid.New().String()
	if err := store.SaveOTT(ctx, auth.OneTimeToken{
		ID: uuid.New().String(), UserID: user, Kind: auth.OTTPasswordReset, AppID: appID,
		Hash: ottHash, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveOTT: %v", err)
	}
	deviceHash := "td-" + uuid.New().String()
	if err := store.Save(ctx, auth.TrustedDevice{
		ID: uuid.New().String(), UserID: user, TokenHash: deviceHash, AppID: appID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Save trusted device: %v", err)
	}

	return revocableRows{accessID: accessID, refreshHash: refreshHash, ottHash: ottHash, deviceHash: deviceHash}
}

// revoked reports which credentials of rows are no longer usable in ctx.
func revoked(ctx context.Context, t *testing.T, store *Store, rows revocableRows) (access, refresh, ott, device bool) {
	t.Helper()

	active, err := store.IsAccessTokenActive(ctx, rows.accessID)
	if err != nil {
		t.Fatalf("IsAccessTokenActive: %v", err)
	}
	tok, err := store.FindRefreshTokenByHash(ctx, rows.refreshHash)
	if err != nil {
		t.Fatalf("FindRefreshTokenByHash: %v", err)
	}
	oneTime, err := store.FindOTTByHash(ctx, rows.ottHash, auth.OTTPasswordReset)
	if err != nil {
		t.Fatalf("FindOTTByHash: %v", err)
	}
	_, deviceErr := store.FindByTokenHash(ctx, rows.deviceHash)

	return !active, tok.RevokedAt != nil, oneTime.UsedAt != nil, errors.Is(deviceErr, auth.ErrNotFound)
}

func TestStore_RevokeSharedByPool(t *testing.T) {
	t.Parallel()

	store, tx := newTestStore(t)
	poolA, poolB := insertTestPool(t, tx), insertTestPool(t, tx)
	user := insertTestUserInPool(t, tx, poolA)
	other := insertTestUserInPool(t, tx, poolB)
	appA, appB := newAppInPool(t, tx, poolA, "shared-a"), newAppInPool(t, tx, poolB, "shared-b")

	// Application-scoped rows first, then turn sharing on for the shared ones.
	setPoolScope(t, tx, poolA, "application", false)
	setPoolScope(t, tx, poolB, "application", false)
	private := saveRows(scoped(poolA, appA), t, store, user)
	setPoolScope(t, tx, poolA, "pool", true)
	shared := saveRows(scoped(poolA, appA), t, store, user)
	foreign := saveRows(scoped(poolB, appB), t, store, other)

	if err := store.RevokeSharedByPool(scoped(poolA, appA), poolA); err != nil {
		t.Fatalf("RevokeSharedByPool: %v", err)
	}
	if a, r, o, d := revoked(scoped(poolA, appA), t, store, shared); !a || !r || !o || !d {
		t.Errorf("shared credentials still live: access=%v refresh=%v ott=%v device=%v", !a, !r, !o, !d)
	}
	if a, r, o, d := revoked(scoped(poolA, appA), t, store, private); a || r || o || d {
		t.Errorf("an application credential was revoked: access=%v refresh=%v ott=%v device=%v", a, r, o, d)
	}
	if a, r, o, d := revoked(scoped(poolB, appB), t, store, foreign); a || r || o || d {
		t.Errorf("another pool's credentials were revoked: access=%v refresh=%v ott=%v device=%v", a, r, o, d)
	}
}

func TestStore_RevokeUserApplication(t *testing.T) {
	t.Parallel()

	store, tx := newTestStore(t)
	pool := insertTestPool(t, tx)
	user := insertTestUserInPool(t, tx, pool)
	other := insertTestUserInPool(t, tx, pool)
	appX, appY := newAppInPool(t, tx, pool, "user-x"), newAppInPool(t, tx, pool, "user-y")

	setPoolScope(t, tx, pool, "application", false)
	atX := saveRows(scoped(pool, appX), t, store, user)
	atY := saveRows(scoped(pool, appY), t, store, user)
	otherAtX := saveRows(scoped(pool, appX), t, store, other)
	setPoolScope(t, tx, pool, "pool", true)
	shared := saveRows(scoped(pool, appX), t, store, user)

	if err := store.RevokeUserApplication(scoped(pool, appX), pool, user, appX); err != nil {
		t.Fatalf("RevokeUserApplication: %v", err)
	}
	if a, r, o, d := revoked(scoped(pool, appX), t, store, atX); !a || !r || !o || !d {
		t.Errorf("the user's credentials of X still live: access=%v refresh=%v ott=%v device=%v", !a, !r, !o, !d)
	}
	if a, r, o, d := revoked(scoped(pool, appX), t, store, shared); !a || !r || !o || !d {
		t.Errorf("the user's shared credentials still live: access=%v refresh=%v ott=%v device=%v", !a, !r, !o, !d)
	}
	if a, r, o, d := revoked(scoped(pool, appY), t, store, atY); a || r || o || d {
		t.Errorf("the user's credentials of Y were revoked: access=%v refresh=%v ott=%v device=%v", a, r, o, d)
	}
	if a, r, o, d := revoked(scoped(pool, appX), t, store, otherAtX); a || r || o || d {
		t.Errorf("another user's credentials of X were revoked: access=%v refresh=%v ott=%v device=%v", a, r, o, d)
	}
}

// TestStore_RevokeAllByPool: a suspended pool loses every credential it holds, shared or not,
// and another pool loses none.
func TestStore_RevokeAllByPool(t *testing.T) {
	t.Parallel()

	store, tx := newTestStore(t)
	poolA, poolB := insertTestPool(t, tx), insertTestPool(t, tx)
	user, other := insertTestUserInPool(t, tx, poolA), insertTestUserInPool(t, tx, poolB)
	appA, appB := newAppInPool(t, tx, poolA, "all-a"), newAppInPool(t, tx, poolB, "all-b")

	setPoolScope(t, tx, poolA, "application", false)
	setPoolScope(t, tx, poolB, "application", false)
	private := saveRows(scoped(poolA, appA), t, store, user)
	setPoolScope(t, tx, poolA, "pool", true)
	shared := saveRows(scoped(poolA, appA), t, store, user)
	foreign := saveRows(scoped(poolB, appB), t, store, other)

	if err := store.RevokeAllByPool(scoped(poolA, appA), poolA); err != nil {
		t.Fatalf("RevokeAllByPool: %v", err)
	}
	for name, rows := range map[string]revocableRows{"shared": shared, "application": private} {
		if a, r, o, d := revoked(scoped(poolA, appA), t, store, rows); !a || !r || !o || !d {
			t.Errorf("%s credentials still live: access=%v refresh=%v ott=%v device=%v", name, !a, !r, !o, !d)
		}
	}
	if a, r, o, d := revoked(scoped(poolB, appB), t, store, foreign); a || r || o || d {
		t.Errorf("another pool's credentials were revoked: access=%v refresh=%v ott=%v device=%v", a, r, o, d)
	}
}
