package postgres

import (
	"testing"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/org/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, tx := newTestStore(t)

		return storetest.Harness{
			Store:         store,
			NewUser:       func() string { return seedUser(t, tx, org.DefaultPoolID) },
			NewUserInPool: func(pool string) string { return seedUser(t, tx, pool) },
		}
	})
}
