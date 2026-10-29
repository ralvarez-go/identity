package postgres

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/pat"
	"github.com/ralvarezdev/identity/v2/scope"
)

// seedRevokePool inserts a pool and returns it.
func seedRevokePool(t *testing.T, tx pgx.Tx) string {
	t.Helper()

	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(),
		`INSERT INTO user_pools (id, code, name) VALUES ($1, $2, $2)`, id, "rp-"+id[:8]); err != nil {
		t.Fatalf("seed pool: %v", err)
	}

	return id
}

// seedRevokeApp inserts an application in pool and returns it.
func seedRevokeApp(t *testing.T, tx pgx.Tx, pool string) string {
	t.Helper()

	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(),
		`INSERT INTO applications (id, code, name, pool_id) VALUES ($1, $2, $2, $3)`,
		id, "app-"+id[:8], pool); err != nil {
		t.Fatalf("seed application: %v", err)
	}

	return id
}

// setRevokeScope sets the pool's sharing policy so Insert stamps the bit.
func setRevokeScope(t *testing.T, tx pgx.Tx, pool string, sharing bool) {
	t.Helper()

	value := "application"
	if sharing {
		value = "pool"
	}
	if _, err := tx.Exec(context.Background(),
		`UPDATE user_pools SET session_scope = $2, allow_shared = $3 WHERE id = $1`,
		pool, value, sharing); err != nil {
		t.Fatalf("set pool scope: %v", err)
	}
}

// insertScopedPAT stores a PAT for user in pool/app with pscope.
func insertScopedPAT(t *testing.T, store *Store, pool, app, user string, pscope pat.Scope) string {
	t.Helper()

	raw, hash, err := pat.GenerateToken("")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if _, err = store.Insert(
		scope.WithApplication(scope.WithPool(context.Background(), pool), app, "app"),
		pat.InsertParams{
			ID: uuid.New().String(), UserID: user, AppID: app, Name: "revoke",
			TokenHash: hash, TokenPrefix: pat.DisplayPrefix(raw), Scope: pscope,
		},
	); err != nil {
		t.Fatalf("insert pat: %v", err)
	}

	return hash
}

// patUsable reports whether the token still authenticates at app.
func patUsable(t *testing.T, store *Store, pool, app, hash string) bool {
	t.Helper()

	_, err := store.GetByHash(
		scope.WithApplication(scope.WithPool(context.Background(), pool), app, "app"),
		hash,
	)

	return !errors.Is(err, pat.ErrRevoked) && !errors.Is(err, pat.ErrNotFound)
}

func TestStore_RevokeSharedByPool(t *testing.T) {
	t.Parallel()

	store, tx := newTestStore(t)
	poolA, poolB := seedRevokePool(t, tx), seedRevokePool(t, tx)
	userA, userB := insertTestUser(t, tx, poolA), insertTestUser(t, tx, poolB)
	appA, appB := seedRevokeApp(t, tx, poolA), seedRevokeApp(t, tx, poolB)

	setRevokeScope(t, tx, poolA, false)
	private := insertScopedPAT(t, store, poolA, appA, userA, pat.ScopeApplication)
	setRevokeScope(t, tx, poolA, true)
	setRevokeScope(t, tx, poolB, true)
	shared := insertScopedPAT(t, store, poolA, appA, userA, pat.ScopePool)
	foreign := insertScopedPAT(t, store, poolB, appB, userB, pat.ScopePool)

	if err := store.RevokeSharedByPool(
		scope.WithPool(context.Background(), poolA), poolA,
	); err != nil {
		t.Fatalf("RevokeSharedByPool: %v", err)
	}
	if patUsable(t, store, poolA, appA, shared) {
		t.Error("a shared PAT of pool A still authenticates")
	}
	if !patUsable(t, store, poolA, appA, private) {
		t.Error("an application PAT of pool A was revoked")
	}
	if !patUsable(t, store, poolB, appB, foreign) {
		t.Error("a shared PAT of another pool was revoked")
	}
}

func TestStore_RevokeUserApplication(t *testing.T) {
	t.Parallel()

	store, tx := newTestStore(t)
	pool := seedRevokePool(t, tx)
	user, other := insertTestUser(t, tx, pool), insertTestUser(t, tx, pool)
	appX, appY := seedRevokeApp(t, tx, pool), seedRevokeApp(t, tx, pool)

	setRevokeScope(t, tx, pool, false)
	atX := insertScopedPAT(t, store, pool, appX, user, pat.ScopeApplication)
	atY := insertScopedPAT(t, store, pool, appY, user, pat.ScopeApplication)
	otherAtX := insertScopedPAT(t, store, pool, appX, other, pat.ScopeApplication)
	setRevokeScope(t, tx, pool, true)
	shared := insertScopedPAT(t, store, pool, appX, user, pat.ScopePool)

	if err := store.RevokeUserApplication(
		scope.WithApplication(scope.WithPool(context.Background(), pool), appX, "app"),
		pool, user, appX,
	); err != nil {
		t.Fatalf("RevokeUserApplication: %v", err)
	}
	if patUsable(t, store, pool, appX, atX) {
		t.Error("the user's PAT of X still authenticates")
	}
	if patUsable(t, store, pool, appX, shared) {
		t.Error("the user's shared PAT still authenticates")
	}
	if !patUsable(t, store, pool, appY, atY) {
		t.Error("the user's PAT of Y was revoked")
	}
	if !patUsable(t, store, pool, appX, otherAtX) {
		t.Error("another user's PAT of X was revoked")
	}
}
