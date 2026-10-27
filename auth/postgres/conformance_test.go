package postgres

import (
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, tx := newTestStore(t)

		return storetest.Harness{
			Store:          store,
			NewUser:        func() string { return insertTestUser(t, tx) },
			NewApplication: func() string { return newApp(t, tx, "conf-"+uuid.New().String()[:8]) },
		}
	})
}
