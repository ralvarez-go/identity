package postgres

import (
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/pat"
	"github.com/ralvarezdev/identity/v2/scope"
)

//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_PATsStayInTheirPool(t *testing.T) {
	ctx := t.Context()
	pool := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
	userA := testhelper.NewUser(t, testPool, poolA)
	appA := testhelper.NewApplication(t, testPool, poolA)
	a, b := scope.WithPool(ctx, poolA), scope.WithPool(ctx, poolB)
	store := NewStore(pool, WithRowLevelSecurity())
	params := func(user string) pat.InsertParams {
		id := uuid.New().String()

		return pat.InsertParams{
			ID: id, UserID: user, AppID: appA, Name: "n", TokenHash: "h-" + id, TokenPrefix: "p",
		}
	}

	own := params(userA)
	created, err := store.Insert(a, own)
	if err != nil {
		t.Fatalf("Insert in the owning pool under row-level security: %v", err)
	}
	if _, err = store.GetByHash(a, own.TokenHash); err != nil {
		t.Errorf("GetByHash in the owning pool: %v", err)
	}
	if _, err = store.GetByHash(b, own.TokenHash); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("GetByHash from another pool = %v, want pat.ErrNotFound", err)
	}
	if got, _ := store.ListByUser(b, userA); len(got) != 0 {
		t.Errorf("ListByUser from another pool = %d tokens, want 0", len(got))
	}
	if err = store.Revoke(b, created.ID, userA); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("Revoke from another pool = %v, want pat.ErrNotFound", err)
	}
	if got, err := store.GetByHash(a, own.TokenHash); err != nil || got.RevokedAt != nil {
		t.Errorf("the token was revoked from another pool: %+v, %v", got, err)
	}
	if _, err = store.Insert(b, params(userA)); err == nil {
		t.Error("a token for another pool's user was inserted, want the policy to refuse it")
	}
	if _, err = NewStore(pool).Insert(a, params(userA)); err == nil {
		t.Error("a store that sets no pool inserted a token under row-level security, want the policy to refuse it")
	}
}
