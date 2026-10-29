package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
	sdb "github.com/ralvarezdev/identity/v2/serviceaccount/postgres/db"
)

// seedPoolApp inserts a pool and an application over it inside tx and returns
// both ids.
func seedPoolApp(t *testing.T, tx pgx.Tx, code string) (poolID, appID string) {
	t.Helper()

	ctx := context.Background()
	poolID, appID = uuid.New().String(), uuid.New().String()
	if _, err := tx.Exec(
		ctx,
		`INSERT INTO user_pools (id, code, name) VALUES ($1, $2, $2)`,
		poolID,
		"p-"+code,
	); err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	if _, err := tx.Exec(
		ctx,
		`INSERT INTO applications (id, code, name, pool_id) VALUES ($1, $2, $2, $3)`,
		appID,
		"a-"+code,
		poolID,
	); err != nil {
		t.Fatalf("seed application: %v", err)
	}

	return poolID, appID
}

// TestStore_ScopesToThePool proves a call acts only on the service accounts of
// its pool: another pool reads nothing, changes nothing, and cannot create an
// account for a foreign application.
func TestStore_ScopesToThePool(t *testing.T) {
	t.Parallel()

	s, tx := newTestStore(t)
	ctx := context.Background()
	poolA, appA := seedPoolApp(t, tx, "sa-scope-a-"+uuid.New().String()[:8])
	poolB := func() string {
		p, _ := seedPoolApp(t, tx, "sa-scope-b-"+uuid.New().String()[:8])

		return p
	}()
	a, b := scope.WithPool(ctx, poolA), scope.WithPool(ctx, poolB)

	rec := serviceaccount.Record{
		ID: uuid.New().String(), ClientID: "sa-scoped", Name: "svc", AppID: appA, SecretHash: "hash",
	}
	created, err := s.Insert(a, rec)
	if err != nil {
		t.Fatalf("Insert in the owning pool: %v", err)
	}

	// Reads from the other pool see nothing.
	if _, err = s.GetByClientID(b, rec.ClientID); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("GetByClientID from another pool = %v, want ErrNotFound", err)
	}
	if got, _ := s.List(b, appA, serviceaccount.Page{Limit: 10}); len(got) != 0 {
		t.Errorf("List from another pool = %d accounts, want 0", len(got))
	}

	// Writes by id from the other pool do nothing.
	if err = s.SetSecretHash(b, created.ID, "hijacked"); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("SetSecretHash from another pool = %v, want ErrNotFound", err)
	}
	if err = s.Revoke(b, created.ID); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("Revoke from another pool = %v, want ErrNotFound", err)
	}
	if err = s.TouchLastUsed(b, created.ID, time.Now()); err != nil {
		t.Errorf("TouchLastUsed from another pool = %v, want nil", err)
	}
	got, err := s.GetByClientID(a, rec.ClientID)
	if err != nil {
		t.Fatalf("GetByClientID in the owning pool: %v", err)
	}
	if got.SecretHash != "hash" || got.RevokedAt != nil || got.LastUsedAt != nil {
		t.Errorf("the account changed from another pool: %+v", got)
	}

	// Last: the composite foreign key refuses an account for a foreign application.
	if _, err = s.Insert(b, serviceaccount.Record{
		ID: uuid.New().String(), ClientID: "sa-foreign", Name: "svc", AppID: appA, SecretHash: "hash",
	}); !errors.Is(err, serviceaccount.ErrUnknownApplication) {
		t.Errorf("Insert for another pool's application = %v, want ErrUnknownApplication", err)
	}
}

// TestStore_RequiresThePoolWhenAsked proves the option turns a missing pool into
// scope.ErrNoPool instead of acting in the default one.
func TestStore_RequiresThePoolWhenAsked(t *testing.T) {
	t.Parallel()

	_, tx := newTestStore(t)
	s := &Store{q: sdb.New(tx), required: true}

	_, err := s.GetByClientID(context.Background(), "sa-any")
	if !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("GetByClientID without a pool = %v, want scope.ErrNoPool", err)
	}
}
