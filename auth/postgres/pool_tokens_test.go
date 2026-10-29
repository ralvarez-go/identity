package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// txLookup is the pool-scoped UserLookup of the root package, reduced to the one query the token flows use: a user
// of another pool than the scoped one is not found.
type txLookup struct {
	auth.UserLookup

	tx pgx.Tx
}

func (l txLookup) FindByID(ctx context.Context, id string) (auth.UserIdentity, error) {
	var pool string
	err := l.tx.QueryRow(ctx, `SELECT pool_id FROM users WHERE id = $1`, id).Scan(&pool)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && pool != scope.Pool(ctx)) {
		return auth.UserIdentity{}, auth.ErrNotFound
	}
	if err != nil {
		return auth.UserIdentity{}, fmt.Errorf("find user pool: %w", err)
	}

	return auth.UserIdentity{ID: id}, nil
}

func TestFindAccessTokenOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	owner := insertTestUser(t, tx)
	id := uuid.New().String()
	if err := store.SaveAccessToken(ctx, auth.AccessToken{
		ID: id, UserID: owner, Hash: "h-" + id, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if got, err := store.FindAccessTokenOwner(ctx, id); err != nil || got != owner {
		t.Errorf("owner = %q, %v; want %q", got, err, owner)
	}
	if _, err := store.FindAccessTokenOwner(ctx, uuid.New().String()); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown id = %v, want ErrNotFound", err)
	}
}

// TestTokenFlowsStayInsideThePool drives Logout and ConsumeOTT through the real Store with two pools: a token of
// pool A used from a call scoped to pool B is answered like an unknown one and leaves the token untouched.
func TestTokenFlowsStayInsideThePool(t *testing.T) {
	t.Parallel()
	store, tx := newTestStore(t)
	poolA, poolB := uuid.New().String(), uuid.New().String()
	ann := seedPoolUser(t, tx, poolA, "ann@example.com")
	ctxA := scope.WithPool(context.Background(), poolA)
	ctxB := scope.WithPool(context.Background(), poolB)

	svc := auth.NewService(
		store, store, store, nil, nil, nil, nil, nil, nil, nil, nil,
		txLookup{tx: tx}, nil, nil, nil, nil, auth.Config{},
	)

	now := time.Now().UTC().Truncate(time.Microsecond)
	const rawRefresh = "ann-refresh-token"
	if err := store.SaveRefreshToken(ctxA, auth.RefreshToken{
		ID: uuid.New().String(), UserID: ann, Hash: tokenhash.Sum(rawRefresh),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	accessID := uuid.New().String()
	if err := store.SaveAccessToken(ctxA, auth.AccessToken{
		ID: accessID, UserID: ann, Hash: "h-" + accessID, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	rawOTT, err := svc.IssueOTT(ctxA, ann, auth.OTTPasswordReset, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Pool B's caller holds all three secrets.
	if err := svc.Logout(ctxB, accessID, rawRefresh); err != nil {
		t.Fatalf("cross-pool Logout = %v, want nil", err)
	}
	if err := svc.Logout(ctxB, uuid.New().String(), "never-issued"); err != nil {
		t.Fatalf("unknown Logout = %v, want nil", err)
	}
	if _, err := svc.ConsumeOTT(ctxB, rawOTT, auth.OTTPasswordReset); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Fatalf("cross-pool ConsumeOTT = %v, want ErrTokenInvalid", err)
	}
	if _, err := svc.ConsumeOTT(ctxB, "never-issued", auth.OTTPasswordReset); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Fatalf("unknown ConsumeOTT = %v, want ErrTokenInvalid", err)
	}

	if active, _ := store.IsAccessTokenActive(ctxA, accessID); !active {
		t.Error("another pool's Logout revoked the access token")
	}
	rt, err := store.FindRefreshTokenByHash(ctxA, tokenhash.Sum(rawRefresh))
	if err != nil || rt.RevokedAt != nil {
		t.Errorf("refresh token = %+v, %v; want live", rt, err)
	}

	// The owning pool still gets every one of them.
	if uid, err := svc.ConsumeOTT(ctxA, rawOTT, auth.OTTPasswordReset); err != nil || uid != ann {
		t.Errorf("ConsumeOTT in the owning pool = %q, %v", uid, err)
	}
	if err := svc.Logout(ctxA, accessID, rawRefresh); err != nil {
		t.Fatal(err)
	}
	if active, _ := store.IsAccessTokenActive(ctxA, accessID); active {
		t.Error("the owning pool's Logout left the access token live")
	}
	rt, _ = store.FindRefreshTokenByHash(ctxA, tokenhash.Sum(rawRefresh))
	if rt.RevokedAt == nil {
		t.Error("the owning pool's Logout left the refresh token live")
	}
}

// TestIsAccessTokenActiveIsPoolScoped is the Go filter of L0-2's step 4: the
// active check names the pool, so a token of another pool is not active even
// with the policies off.
func TestIsAccessTokenActiveIsPoolScoped(t *testing.T) {
	t.Parallel()
	store, tx := newTestStore(t)
	poolA, poolB := uuid.New().String(), uuid.New().String()
	owner := seedPoolUser(t, tx, poolA, "scoped@example.com")
	ctxA := scope.WithPool(context.Background(), poolA)
	ctxB := scope.WithPool(context.Background(), poolB)

	id := uuid.New().String()
	if err := store.SaveAccessToken(ctxA, auth.AccessToken{
		ID: id, UserID: owner, Hash: "h-" + id, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if active, err := store.IsAccessTokenActive(ctxA, id); err != nil || !active {
		t.Errorf("active in its pool = %v, %v; want true", active, err)
	}
	if active, err := store.IsAccessTokenActive(ctxB, id); err != nil || active {
		t.Errorf("active in another pool = %v, %v; want false, nil", active, err)
	}
}

// TestRequiredPoolRefusesACallWithoutOne is the store-level fail-closed guard:
// WithRequiredPool refuses before any query runs.
func TestRequiredPoolRefusesACallWithoutOne(t *testing.T) {
	t.Parallel()
	store := NewStore(testPool, WithRequiredPool())
	if !store.RequiresPool() {
		t.Fatal("RequiresPool = false after WithRequiredPool")
	}
	if _, err := store.IsAccessTokenActive(context.Background(), uuid.New().String()); !errors.Is(
		err, scope.ErrNoPool,
	) {
		t.Errorf("IsAccessTokenActive without a pool = %v, want scope.ErrNoPool", err)
	}
}
