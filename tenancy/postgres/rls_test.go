package postgres

import (
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_TenantsSeeOnlyTheirOwnPool(t *testing.T) {
	ctx := t.Context()
	pool := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
	appA, appB := testhelper.NewApplication(t, testPool, poolA), testhelper.NewApplication(t, testPool, poolB)
	userA, userB := testhelper.NewUser(t, testPool, poolA), testhelper.NewUser(t, testPool, poolB)
	a := scope.WithPool(ctx, poolA)
	store := NewStore(pool, WithRowLevelSecurity())
	page := tenancy.Page{Limit: 50}

	if _, err := store.GetPool(a, poolA); err != nil {
		t.Errorf("GetPool of the own pool: %v", err)
	}
	if _, err := store.GetPool(a, poolB); !errors.Is(err, tenancy.ErrPoolNotFound) {
		t.Errorf("GetPool of another pool = %v, want tenancy.ErrPoolNotFound", err)
	}
	if got, err := store.ListPools(a, page); err != nil || len(got) != 1 || got[0].ID != poolA {
		t.Errorf("ListPools = %+v, %v; want only the own pool", got, err)
	}
	if _, err := store.GetApplication(a, appA); err != nil {
		t.Errorf("GetApplication of the own pool: %v", err)
	}
	if _, err := store.GetApplication(a, appB); !errors.Is(err, tenancy.ErrApplicationNotFound) {
		t.Errorf("GetApplication of another pool = %v, want tenancy.ErrApplicationNotFound", err)
	}
	if got, err := store.ListApplications(a, page); err != nil || len(got) != 1 || got[0].ID != appA {
		t.Errorf("ListApplications = %+v, %v; want only the own pool's", got, err)
	}

	// Administration across pools is a platform operation; the application role cannot do it.
	id := uuid.New().String()
	if _, err := store.CreateApplication(
		a,
		tenancy.Application{ID: id, Code: id, Name: id, PoolID: poolB},
	); err == nil {
		t.Error("an application was created in another pool, want the policy to refuse it")
	}
	if _, err := store.CreatePool(a, tenancy.Pool{ID: id, Code: id, Name: id}); err == nil {
		t.Error("a pool was created by the application role, want the policy to refuse it")
	}
	if err := store.RepointApplication(a, appA, poolB); err == nil {
		t.Error("an application was moved to another pool, want the policy to refuse it")
	}
	if got, err := store.GetApplication(a, appA); err != nil || got.PoolID != poolA {
		t.Errorf("the application left its pool: %+v, %v", got, err)
	}

	// A membership needs a user and an application the pool can both see.
	if _, err := store.Grant(a, userA, appA, userA); err != nil {
		t.Errorf("Grant inside the pool: %v", err)
	}
	if _, err := store.Grant(a, userB, appA, userA); err == nil {
		t.Error("another pool's user was given a membership, want the policy to refuse it")
	}
	if _, err := NewStore(pool).GetPool(a, poolA); !errors.Is(err, tenancy.ErrPoolNotFound) {
		t.Errorf("a store that sets no pool read a pool = %v, want tenancy.ErrPoolNotFound (fail closed)", err)
	}
}
