package postgres

import (
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/user/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, tx := newTestStore(t)

		return storetest.Harness{
			Store:   store,
			NewPool: func() string { return newPool(t, tx, "conf-"+uuid.New().String()[:8]) },
		}
	})
}
