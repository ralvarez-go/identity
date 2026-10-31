package postgres

import (
	"testing"

	"go.ralvarez.dev/identity/v3/pat/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, tx := newTestStore(t)

		return storetest.Harness{
			Store:         store,
			NewUser:       func() string { return insertTestUser(t, tx, "") },
			NewUserInPool: func(pool string) string { return insertTestUser(t, tx, pool) },
			NewPool:       func() string { return insertTestPool(t, tx) },
		}
	})
}
