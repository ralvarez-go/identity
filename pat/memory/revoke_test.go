package memory_test

import (
	"context"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/pat"
	"github.com/ralvarezdev/identity/v2/pat/memory"
	"github.com/ralvarezdev/identity/v2/scope"
)

// patCtx scopes a call to a pool and an application.
func patCtx(poolID, appID string) context.Context {
	return scope.WithApplication(scope.WithPool(context.Background(), poolID), appID, "app")
}

// insertPAT stores one token for user in pool/app with scope.
func insertPAT(t *testing.T, store *memory.Store, poolID, appID, userID string, pscope pat.Scope) string {
	t.Helper()

	id := uuid.New().String()
	if _, err := store.Insert(patCtx(poolID, appID), pat.InsertParams{
		ID: id, UserID: userID, AppID: appID, Name: "token",
		TokenHash: "hash-" + id, TokenPrefix: "pat_", Scope: pscope,
	}); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	return "hash-" + id
}

func patFound(ctx context.Context, t *testing.T, store *memory.Store, hash string) bool {
	t.Helper()

	_, err := store.GetByHash(ctx, hash)

	return err == nil
}

func TestStore_RevokeSharedByPool(t *testing.T) {
	t.Parallel()

	const (
		poolA = "00000000-0000-7000-8000-000000000011"
		poolB = "00000000-0000-7000-8000-000000000012"
	)
	appA, appB := uuid.New().String(), uuid.New().String()
	user := uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())

	sharedA := insertPAT(t, store, poolA, appA, user, pat.ScopePool)
	privateA := insertPAT(t, store, poolA, appA, user, pat.ScopeApplication)
	sharedB := insertPAT(t, store, poolB, appB, user, pat.ScopePool)

	if err := store.RevokeSharedByPool(patCtx(poolA, appA), poolA); err != nil {
		t.Fatalf("RevokeSharedByPool: %v", err)
	}
	if patFound(patCtx(poolA, appA), t, store, sharedA) {
		t.Error("a shared PAT of pool A is still found")
	}
	if !patFound(patCtx(poolA, appA), t, store, privateA) {
		t.Error("an application PAT of pool A was revoked")
	}
	if !patFound(patCtx(poolB, appB), t, store, sharedB) {
		t.Error("a shared PAT of another pool was revoked")
	}
}

func TestStore_RevokeUserApplication(t *testing.T) {
	t.Parallel()

	const pool = "00000000-0000-7000-8000-000000000013"
	appX, appY := uuid.New().String(), uuid.New().String()
	user, other := uuid.New().String(), uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())

	atX := insertPAT(t, store, pool, appX, user, pat.ScopeApplication)
	shared := insertPAT(t, store, pool, appX, user, pat.ScopePool)
	atY := insertPAT(t, store, pool, appY, user, pat.ScopeApplication)
	otherAtX := insertPAT(t, store, pool, appX, other, pat.ScopeApplication)

	if err := store.RevokeUserApplication(patCtx(pool, appX), pool, user, appX); err != nil {
		t.Fatalf("RevokeUserApplication: %v", err)
	}
	if patFound(patCtx(pool, appX), t, store, atX) {
		t.Error("the user's PAT of X is still found")
	}
	if patFound(patCtx(pool, appX), t, store, shared) {
		t.Error("the user's shared PAT is still found")
	}
	if !patFound(patCtx(pool, appY), t, store, atY) {
		t.Error("the user's PAT of Y was revoked")
	}
	if !patFound(patCtx(pool, appX), t, store, otherAtX) {
		t.Error("another user's PAT of X was revoked")
	}
}

// TestStore_RevokeSharedIsIdempotent keeps the retry contract: a sweep run twice
// reports no error the second time.
func TestStore_RevokeSharedIsIdempotent(t *testing.T) {
	t.Parallel()

	const pool = "00000000-0000-7000-8000-000000000014"
	app := uuid.New().String()
	user := uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())
	insertPAT(t, store, pool, app, user, pat.ScopePool)

	for range 2 {
		if err := store.RevokeSharedByPool(patCtx(pool, app), pool); err != nil {
			t.Fatalf("RevokeSharedByPool: %v", err)
		}
	}
}

// TestStore_RevokeAllByPool: every token of the pool is revoked, shared or not, and no other pool's.
func TestStore_RevokeAllByPool(t *testing.T) {
	t.Parallel()

	const (
		poolA = "00000000-0000-7000-8000-0000000000a2"
		poolB = "00000000-0000-7000-8000-0000000000b2"
	)
	appA, appB := uuid.New().String(), uuid.New().String()
	user := uuid.New().String()
	store := memory.NewStore(memory.WithRequiredPool())

	private := insertPAT(t, store, poolA, appA, user, pat.ScopeApplication)
	shared := insertPAT(t, store, poolA, appA, user, pat.ScopePool)
	foreign := insertPAT(t, store, poolB, appB, user, pat.ScopeApplication)

	if err := store.RevokeAllByPool(patCtx(poolA, appA), poolA); err != nil {
		t.Fatalf("RevokeAllByPool: %v", err)
	}
	if patFound(patCtx(poolA, appA), t, store, private) || patFound(patCtx(poolA, appA), t, store, shared) {
		t.Error("a PAT of the suspended pool still authenticates")
	}
	if !patFound(patCtx(poolB, appB), t, store, foreign) {
		t.Error("another pool's PAT was revoked")
	}
}
