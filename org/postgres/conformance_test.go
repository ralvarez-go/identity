package postgres

import (
	"testing"

	"go.ralvarez.dev/identity/v3/org/storetest"
	"go.ralvarez.dev/identity/v3/scope"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, tx := newTestStore(t)

		return storetest.Harness{
			Store:         store,
			NewUser:       func() string { return seedUser(t, tx, scope.DefaultPoolID) },
			NewUserInPool: func(pool string) string { return seedUser(t, tx, pool) },
		}
	})
}
