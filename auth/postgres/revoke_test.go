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

// revocableRows is one set of credentials saved for a user at an application.
type revocableRows struct {
	accessID    string
	refreshHash string
	ottHash     string
	deviceHash  string
}

// seedApp creates a live application in pool and returns its id.
func seedApp(t *testing.T, tx pgx.Tx, pool, code string) string {
	t.Helper()

	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(),
		`INSERT INTO applications (id, code, name, pool_id) VALUES ($1, $2, $2, $3)`,
		id, code+"-"+id[:8], pool); err != nil {
		t.Fatalf("seed application: %v", err)
	}

	return id
}

// setPoolScope sets a pool's session scope and the platform ceiling, so the
// Save* queries stamp the shared bit the test needs.
func setPoolScope(t *testing.T, tx pgx.Tx, pool, scopeValue string, allow bool) {
	t.Helper()

	if _, err := tx.Exec(context.Background(),
		`UPDATE user_pools SET session_scope = $2, allow_shared = $3 WHERE id = $1`,
		pool, scopeValue, allow); err != nil {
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

	ctx := context.Background()
	store, tx := newTestStore(t)
	poolA, poolB := uuid.New().String(), uuid.New().String()
	if _, err := tx.Exec(ctx, `INSERT INTO user_pools (id, code, name) VALUES ($1, $2, $2)`,
		poolA, "ra-"+poolA[:8]); err != nil {
		t.Fatalf("seed pool A: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_pools (id, code, name) VALUES ($1, $2, $2)`,
		poolB, "rb-"+poolB[:8]); err != nil {
		t.Fatalf("seed pool B: %v", err)
	}
	user := insertTestUserInPool(t, tx, poolA)
	other := insertTestUserInPool(t, tx, poolB)
	appA, appB := seedApp(t, tx, poolA, "shared-a"), seedApp(t, tx, poolB, "shared-b")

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

	ctx := context.Background()
	store, tx := newTestStore(t)
	pool := uuid.New().String()
	if _, err := tx.Exec(ctx, `INSERT INTO user_pools (id, code, name) VALUES ($1, $2, $2)`,
		pool, "ru-"+pool[:8]); err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	user := insertTestUserInPool(t, tx, pool)
	other := insertTestUserInPool(t, tx, pool)
	appX, appY := seedApp(t, tx, pool, "user-x"), seedApp(t, tx, pool, "user-y")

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
