package memory_test

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/memory"
	"github.com/ralvarezdev/identity/v2/scope"
)

// revokeCtx scopes a call to a pool and an application, as a request does.
func revokeCtx(poolID, appID string) context.Context {
	return scope.WithApplication(scope.WithPool(context.Background(), poolID), appID, "app")
}

// seedRevocableRows stores one access token, refresh token, OTT and trusted
// device for user in pool/app, with the given shared bit.
func seedRevocableRows(
	t *testing.T,
	store *memory.Store,
	trusted *memory.TrustedDevices,
	poolID, appID, userID string,
	shared bool,
) [3]string {
	t.Helper()

	ctx := revokeCtx(poolID, appID)
	accessID := uuid.New().String()
	if err := store.SaveAccessToken(ctx, auth.AccessToken{
		ID: accessID, UserID: userID, Hash: "hash-" + accessID,
		ExpiresAt: time.Now().Add(time.Hour), Shared: shared,
	}); err != nil {
		t.Fatalf("SaveAccessToken: %v", err)
	}
	refreshHash := "hash-" + uuid.New().String()
	if err := store.SaveRefreshToken(ctx, auth.RefreshToken{
		ID: uuid.New().String(), UserID: userID, Hash: refreshHash,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Shared: shared,
	}); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	ottHash := "hash-" + uuid.New().String()
	if err := store.SaveOTT(ctx, auth.OneTimeToken{
		ID: uuid.New().String(), UserID: userID, Kind: auth.OTTPasswordReset,
		Hash: ottHash, ExpiresAt: time.Now().Add(time.Hour), Shared: shared,
	}); err != nil {
		t.Fatalf("SaveOTT: %v", err)
	}
	if err := trusted.Save(ctx, auth.TrustedDevice{
		ID: uuid.New().String(), UserID: userID, TokenHash: "td-" + accessID,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Shared: shared,
	}); err != nil {
		t.Fatalf("TrustedDevices.Save: %v", err)
	}

	return [3]string{accessID, refreshHash, ottHash}
}

// active reports whether the access token, refresh token and OTT are still
// usable in ctx.
func active(
	ctx context.Context, t *testing.T, store *memory.Store, accessID, refreshHash, ottHash string,
) (accessOK, refreshOK, ottOK bool) {
	t.Helper()

	okAccess, err := store.IsAccessTokenActive(ctx, accessID)
	if err != nil {
		t.Fatalf("IsAccessTokenActive: %v", err)
	}
	refresh, err := store.FindRefreshTokenByHash(ctx, refreshHash)
	if err != nil {
		t.Fatalf("FindRefreshTokenByHash: %v", err)
	}
	ott, err := store.FindOTTByHash(ctx, ottHash, auth.OTTPasswordReset)
	if err != nil {
		t.Fatalf("FindOTTByHash: %v", err)
	}

	return okAccess, refresh.RevokedAt == nil, ott.UsedAt == nil
}

func TestStore_RevokeSharedByPool(t *testing.T) {
	t.Parallel()

	const (
		poolA = "00000000-0000-7000-8000-00000000000a"
		poolB = "00000000-0000-7000-8000-00000000000b"
	)
	appA, appB := uuid.New().String(), uuid.New().String()
	user := uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())
	trusted := memory.NewTrustedDevices()

	sharedA := seedRevocableRows(t, store, trusted, poolA, appA, user, true)
	privateA := seedRevocableRows(t, store, trusted, poolA, appA, user, false)
	sharedB := seedRevocableRows(t, store, trusted, poolB, appB, user, true)

	if err := store.RevokeSharedByPool(revokeCtx(poolA, appA), poolA); err != nil {
		t.Fatalf("RevokeSharedByPool: %v", err)
	}
	if access, refresh, ott := active(
		revokeCtx(poolA, appA), t, store, sharedA[0], sharedA[1], sharedA[2],
	); access || refresh || ott {
		t.Errorf("shared credentials of pool A still active: access=%v refresh=%v ott=%v", access, refresh, ott)
	}
	if access, refresh, ott := active(
		revokeCtx(poolA, appA), t, store, privateA[0], privateA[1], privateA[2],
	); !access || !refresh || !ott {
		t.Errorf("an application credential of pool A was revoked: access=%v refresh=%v ott=%v", access, refresh, ott)
	}
	if access, refresh, ott := active(
		revokeCtx(poolB, appB), t, store, sharedB[0], sharedB[1], sharedB[2],
	); !access || !refresh || !ott {
		t.Errorf("shared credentials of another pool were revoked: access=%v refresh=%v ott=%v", access, refresh, ott)
	}
}

func TestStore_RevokeUserApplication(t *testing.T) {
	t.Parallel()

	const pool = "00000000-0000-7000-8000-00000000000c"
	appX, appY := uuid.New().String(), uuid.New().String()
	user, other := uuid.New().String(), uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())
	trusted := memory.NewTrustedDevices()

	atX := seedRevocableRows(t, store, trusted, pool, appX, user, false)
	shared := seedRevocableRows(t, store, trusted, pool, appX, user, true)
	atY := seedRevocableRows(t, store, trusted, pool, appY, user, false)
	otherAtX := seedRevocableRows(t, store, trusted, pool, appX, other, false)

	if err := store.RevokeUserApplication(revokeCtx(pool, appX), pool, user, appX); err != nil {
		t.Fatalf("RevokeUserApplication: %v", err)
	}
	if access, refresh, ott := active(
		revokeCtx(pool, appX), t, store, atX[0], atX[1], atX[2],
	); access || refresh || ott {
		t.Errorf("the user's credentials of X still active: access=%v refresh=%v ott=%v", access, refresh, ott)
	}
	if access, refresh, ott := active(
		revokeCtx(pool, appX), t, store, shared[0], shared[1], shared[2],
	); access || refresh || ott {
		t.Errorf("the user's shared credentials still active: access=%v refresh=%v ott=%v", access, refresh, ott)
	}
	if access, refresh, ott := active(
		revokeCtx(pool, appY), t, store, atY[0], atY[1], atY[2],
	); !access || !refresh || !ott {
		t.Errorf("the user's credentials of Y were revoked: access=%v refresh=%v ott=%v", access, refresh, ott)
	}
	if access, refresh, ott := active(
		revokeCtx(pool, appX), t, store, otherAtX[0], otherAtX[1], otherAtX[2],
	); !access || !refresh || !ott {
		t.Errorf("another user's credentials of X were revoked: access=%v refresh=%v ott=%v", access, refresh, ott)
	}
}

func TestStore_RevokeSharedIsIdempotent(t *testing.T) {
	t.Parallel()

	const pool = "00000000-0000-7000-8000-00000000000d"
	app := uuid.New().String()
	user := uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())
	trusted := memory.NewTrustedDevices()
	seedRevocableRows(t, store, trusted, pool, app, user, true)

	for range 2 {
		if err := store.RevokeSharedByPool(revokeCtx(pool, app), pool); err != nil {
			t.Fatalf("RevokeSharedByPool: %v", err)
		}
	}
}

// TestStore_RevokeAllByPool: a suspended pool loses every credential it holds, shared or not,
// and another pool loses none.
func TestStore_RevokeAllByPool(t *testing.T) {
	t.Parallel()

	const (
		poolA = "00000000-0000-7000-8000-0000000000a1"
		poolB = "00000000-0000-7000-8000-0000000000b1"
	)
	appA, appB := uuid.New().String(), uuid.New().String()
	user := uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())
	trusted := memory.NewTrustedDevices()

	sharedA := seedRevocableRows(t, store, trusted, poolA, appA, user, true)
	privateA := seedRevocableRows(t, store, trusted, poolA, appA, user, false)
	privateB := seedRevocableRows(t, store, trusted, poolB, appB, user, false)

	if err := store.RevokeAllByPool(revokeCtx(poolA, appA), poolA); err != nil {
		t.Fatalf("RevokeAllByPool: %v", err)
	}
	if err := trusted.RevokeAllByPool(revokeCtx(poolA, appA), poolA); err != nil {
		t.Fatalf("TrustedDevices.RevokeAllByPool: %v", err)
	}
	for name, rows := range map[string][3]string{"shared": sharedA, "application": privateA} {
		if a, r, o := active(revokeCtx(poolA, appA), t, store, rows[0], rows[1], rows[2]); a || r || o {
			t.Errorf("%s credentials of pool A still active: access=%v refresh=%v ott=%v", name, a, r, o)
		}
	}
	if a, r, o := active(revokeCtx(poolB, appB), t, store, privateB[0], privateB[1], privateB[2]); !a || !r || !o {
		t.Errorf("another pool's credentials were revoked: access=%v refresh=%v ott=%v", a, r, o)
	}
}
