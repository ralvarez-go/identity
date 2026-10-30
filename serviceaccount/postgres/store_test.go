package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
	sdb "github.com/ralvarezdev/identity/v2/serviceaccount/postgres/db"
	"github.com/ralvarezdev/identity/v2/serviceaccount/storetest"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

// newTestStore returns a Store bound to a per-test transaction that is rolled
// back on cleanup.
func newTestStore(t *testing.T) (store *Store, tx pgx.Tx) { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	tx = testhelper.BeginTx(t, testPool)

	return &Store{q: sdb.New(tx)}, tx
}

func record(clientID string) serviceaccount.Record {
	return serviceaccount.Record{
		SecretHash: "hash-" + clientID,
		ID:         uuid.New().String(),
		ClientID:   clientID,
		Name:       "svc",
		AppID:      tenancy.DefaultApplicationID,
	}
}

func TestInsertGetRotateRevoke(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()

	rec := record("sa_one")
	created, err := s.Insert(ctx, rec)
	if err != nil || created.ClientID != "sa_one" {
		t.Fatalf("insert: %+v, %v", created, err)
	}

	got, err := s.GetByClientID(ctx, "sa_one")
	if err != nil || got.SecretHash != "hash-sa_one" || got.RevokedAt != nil {
		t.Fatalf("get: %+v, %v", got, err)
	}

	if err := s.SetSecretHash(ctx, rec.ID, "new-hash"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	got, _ = s.GetByClientID(ctx, "sa_one")
	if got.SecretHash != "new-hash" {
		t.Fatalf("secret hash = %q", got.SecretHash)
	}

	if err := s.TouchLastUsed(ctx, rec.ID, time.Now()); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := s.Revoke(ctx, rec.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := s.Revoke(ctx, rec.ID); err != nil {
		t.Fatalf("revoking twice is not an error: %v", err)
	}
	got, _ = s.GetByClientID(ctx, "sa_one")
	if got.RevokedAt == nil || got.LastUsedAt == nil {
		t.Fatalf("revoked/last-used not recorded: %+v", got)
	}
	if err := s.SetSecretHash(ctx, rec.ID, "again"); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Fatalf("a revoked account cannot be rotated: got %v", err)
	}

	list, err := s.List(ctx, tenancy.DefaultApplicationID, serviceaccount.Page{Limit: 10})
	if err != nil || len(list) != 0 {
		t.Fatalf("a revoked account is not listed: %+v, %v", list, err)
	}
}

func TestInsertForAnUnknownApplication(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)

	rec := record("sa_orphan")
	rec.AppID = uuid.New().String()
	if _, err := s.Insert(context.Background(), rec); !errors.Is(err, serviceaccount.ErrUnknownApplication) {
		t.Fatalf("want ErrUnknownApplication, got %v", err)
	}
}

func TestUnknownClientIDIsNotFound(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)

	if _, err := s.GetByClientID(context.Background(), "sa_missing"); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestStore_Conformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()
		store, _ := newTestStore(t)

		return storetest.Harness{
			Store:   store,
			NewApp:  func(pool string) string { return testhelper.NewApplication(t, testPool, pool) },
			NewPool: func() string { return testhelper.NewPool(t, testPool) },
		}
	})
}
