package postgres

import (
	"context"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/auth/storetest"
)

// insertPoolSQL seeds a user pool.
const insertPoolSQL = `INSERT INTO user_pools (id, code, name) VALUES ($1, $2, $2)`

// insertTestPool seeds a user pool, for the account pool-scoping cases.
func insertTestPool(t *testing.T, tx pgx.Tx) string {
	t.Helper()

	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(), insertPoolSQL, id, "conf-"+id[:8]); err != nil {
		t.Fatalf("seed pool: %v", err)
	}

	return id
}

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, tx := newTestStore(t)

		return storetest.Harness{
			Store:          store,
			NewUser:        func() string { return insertTestUser(t, tx) },
			NewUserInPool:  func(pool string) string { return insertTestUserInPool(t, tx, pool) },
			NewApplication: func() string { return newApp(t, tx, "conf-"+uuid.New().String()[:8]) },
			NewApplicationInPool: func(pool string) string {
				return newAppInPool(t, tx, pool, "conf-"+uuid.New().String()[:8])
			},
			NewPool: func() string { return insertTestPool(t, tx) },
		}
	})
}
