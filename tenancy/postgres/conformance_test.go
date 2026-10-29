package postgres

import (
	"testing"

	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/tenancy/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, tx := newTestStore(t)

		return storetest.Harness{
			Store:         store,
			NewUser:       func() string { return seedUser(t, tx, tenancy.DefaultPoolID) },
			NewUserInPool: func(pool string) string { return seedUser(t, tx, pool) },
		}
	})
}
