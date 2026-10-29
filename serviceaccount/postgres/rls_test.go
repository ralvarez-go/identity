package postgres

import (
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
)

//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_ServiceAccountsStayInTheirPool(t *testing.T) {
	ctx := t.Context()
	pool := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
	appA := testhelper.NewApplication(t, testPool, poolA)
	a, b := scope.WithPool(ctx, poolA), scope.WithPool(ctx, poolB)
	store := NewStore(pool, WithRowLevelSecurity())
	record := func() serviceaccount.Record {
		id := uuid.New().String()

		return serviceaccount.Record{
			SecretHash: "s",
			ID:         id, ClientID: "c-" + id, Name: "n", AppID: appA,
		}
	}

	own := record()
	if _, err := store.Insert(a, own); err != nil {
		t.Fatalf("Insert in the owning pool under row-level security: %v", err)
	}
	if _, err := store.GetByClientID(a, own.ClientID); err != nil {
		t.Errorf("GetByClientID in the owning pool: %v", err)
	}
	if _, err := store.GetByClientID(b, own.ClientID); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("GetByClientID from another pool = %v, want serviceaccount.ErrNotFound", err)
	}
	if got, _ := store.List(b, appA, serviceaccount.Page{Limit: 10}); len(got) != 0 {
		t.Errorf("List from another pool = %d accounts, want 0", len(got))
	}
	if err := store.Revoke(b, own.ID); err == nil {
		t.Error("Revoke from another pool succeeded, want an error")
	}
	if got, err := store.GetByClientID(a, own.ClientID); err != nil || got.RevokedAt != nil {
		t.Errorf("the account was revoked from another pool: %+v, %v", got.Account, err)
	}
	if _, err := store.Insert(b, record()); err == nil {
		t.Error("an account was inserted into another pool's application, want the policy to refuse it")
	}
	if _, err := NewStore(pool).Insert(a, record()); err == nil {
		t.Error("a store that sets no pool inserted an account under row-level security, want the policy to refuse it")
	}
}
