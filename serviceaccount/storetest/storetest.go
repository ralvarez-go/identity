// Package storetest is the behavioral suite every service-account repository must pass.
// The in-memory and Postgres adapters run it, so the repository consumers test against
// cannot drift from the one they deploy.
package storetest

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/serviceaccount"
)

const pageBudget = 50

// Harness is one isolated repository for one test. A write that violates a constraint
// can abort the transaction a Postgres harness runs in, so a test makes it its last step.
type Harness struct {
	// Store starts empty as far as the test can see.
	Store serviceaccount.Repository
	// NewApp creates an application in the pool and returns its id.
	NewApp func(pool string) string
	// NewPool creates a pool and returns its id.
	NewPool func() string
}

// suiteCase is one named test function in the store suite.
type suiteCase struct {
	fn   func(t *testing.T, h Harness)
	name string
}

// Run executes the suite. newHarness is called once per test and must return an isolated
// repository: a fresh instance, or one inside a rolled-back transaction.
func Run(t *testing.T, newHarness func(t *testing.T) Harness) {
	t.Helper()

	cases := []suiteCase{
		{lifecycle, "Lifecycle"},
		{overlap, "Overlap"},
		{revokeApplication, "RevokeApplication"},
		{prefix, "Prefix"},
		{otherPoolIsolation, "OtherPoolIsolation"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.fn(t, newHarness(t))
		})
	}
}

func inPool(pool string) context.Context {
	return scope.WithPool(context.Background(), pool)
}

func insert(t *testing.T, h Harness, pool, app, clientID string) serviceaccount.Account {
	t.Helper()
	rec := serviceaccount.Record{SecretHash: "hash-" + clientID}
	rec.ID, rec.ClientID, rec.Name, rec.AppID = uuid.New().String(), clientID, "svc", app
	acc, err := h.Store.Insert(inPool(pool), rec)
	if err != nil {
		t.Fatalf("Insert(%s): %v", clientID, err)
	}

	return acc
}

func lifecycle(t *testing.T, h Harness) {
	t.Helper()
	pool := h.NewPool()
	app := h.NewApp(pool)
	ctx := inPool(pool)
	acc := insert(t, h, pool, app, "c-"+uuid.New().String())

	rec, err := h.Store.GetByClientID(ctx, acc.ClientID)
	if err != nil || rec.ID != acc.ID || rec.SecretHash == "" || rec.RevokedAt != nil {
		t.Fatalf("GetByClientID = %+v, %v", rec, err)
	}
	if _, err = h.Store.GetByClientID(ctx, "nope"); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("unknown client id = %v, want ErrNotFound", err)
	}
	if err = h.Store.SetSecretHash(ctx, acc.ID, "second"); err != nil {
		t.Fatalf("SetSecretHash: %v", err)
	}
	if rec, _ = h.Store.GetByClientID(ctx, acc.ClientID); rec.SecretHash != "second" {
		t.Errorf("secret hash = %q, want second", rec.SecretHash)
	}
	if err = h.Store.Revoke(ctx, acc.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err = h.Store.Revoke(ctx, acc.ID); err != nil {
		t.Errorf("revoking twice = %v, want nil", err)
	}
	if err = h.Store.SetSecretHash(ctx, acc.ID, "third"); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("rotating a revoked account = %v, want ErrNotFound", err)
	}
	if list, _ := h.Store.List(ctx, app, serviceaccount.Page{Limit: pageBudget}); len(list) != 0 {
		t.Errorf("List returned %d accounts after revoke, want 0", len(list))
	}
}

func overlap(t *testing.T, h Harness) {
	t.Helper()
	rot, ok := h.Store.(serviceaccount.OverlapRotator)
	if !ok {
		t.Skip("repository does not implement serviceaccount.OverlapRotator")
	}
	pool := h.NewPool()
	ctx := inPool(pool)
	acc := insert(t, h, pool, h.NewApp(pool), "ov-"+uuid.New().String())
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)

	if err := rot.SetSecretHashKeepPrevious(ctx, acc.ID, "new", until); err != nil {
		t.Fatalf("SetSecretHashKeepPrevious: %v", err)
	}
	rec, _ := h.Store.GetByClientID(ctx, acc.ClientID)
	if rec.SecretHash != "new" || rec.PreviousSecretHash != "hash-"+acc.ClientID ||
		rec.PreviousUntil == nil || !rec.PreviousUntil.Equal(until) {
		t.Errorf("after overlap = %+v, want new current, old previous until %s", rec, until)
	}
	// A plain rotation cuts the previous secret too.
	if err := h.Store.SetSecretHash(ctx, acc.ID, "newer"); err != nil {
		t.Fatal(err)
	}
	if rec, _ = h.Store.GetByClientID(ctx, acc.ClientID); rec.PreviousSecretHash != "" || rec.PreviousUntil != nil {
		t.Errorf("a plain rotation left the previous secret: %+v", rec)
	}
	if err := rot.SetSecretHashKeepPrevious(
		ctx,
		uuid.New().String(),
		"x",
		until,
	); !errors.Is(
		err,
		serviceaccount.ErrNotFound,
	) {
		t.Errorf("overlap of an unknown account = %v, want ErrNotFound", err)
	}
}

func revokeApplication(t *testing.T, h Harness) {
	t.Helper()
	rev, ok := h.Store.(serviceaccount.ApplicationRevoker)
	if !ok {
		t.Skip("repository does not implement serviceaccount.ApplicationRevoker")
	}
	pool, other := h.NewPool(), h.NewPool()
	appA, appB, appOther := h.NewApp(pool), h.NewApp(pool), h.NewApp(other)
	a1 := insert(t, h, pool, appA, "ra1-"+uuid.New().String())
	a2 := insert(t, h, pool, appA, "ra2-"+uuid.New().String())
	b1 := insert(t, h, pool, appB, "rb1-"+uuid.New().String())
	o1 := insert(t, h, other, appOther, "ro1-"+uuid.New().String())

	n, err := rev.RevokeApplication(inPool(pool), appA)
	if err != nil || n != 2 {
		t.Fatalf("RevokeApplication = %d, %v; want 2", n, err)
	}
	for _, acc := range []serviceaccount.Account{a1, a2} {
		if rec, _ := h.Store.GetByClientID(inPool(pool), acc.ClientID); rec.RevokedAt == nil {
			t.Errorf("%s was not revoked", acc.ClientID)
		}
	}
	if rec, _ := h.Store.GetByClientID(inPool(pool), b1.ClientID); rec.RevokedAt != nil {
		t.Error("another application's account was revoked")
	}
	if n, _ = rev.RevokeApplication(inPool(other), appA); n != 0 {
		t.Errorf("another pool revoked %d accounts of this application, want 0", n)
	}
	if n, _ = rev.RevokeApplication(inPool(pool), appA); n != 0 {
		t.Errorf("revoking twice revoked %d more, want 0", n)
	}
	if rec, _ := h.Store.GetByClientID(inPool(other), o1.ClientID); rec.RevokedAt != nil {
		t.Error("an account of another pool was revoked")
	}
}

func prefix(t *testing.T, h Harness) {
	t.Helper()
	pre, ok := h.Store.(serviceaccount.Prefixer)
	if !ok {
		t.Skip("repository does not implement serviceaccount.Prefixer")
	}
	pool := h.NewPool()
	ctx := inPool(pool)
	app := h.NewApp(pool)
	old := insert(t, h, pool, app, "sa_"+uuid.New().String()[:8])
	prefixed := insert(t, h, pool, app, pool+".abcdef")

	list, err := pre.ListUnprefixed(ctx, serviceaccount.Page{Limit: pageBudget})
	if err != nil || len(list) != 1 || list[0].ID != old.ID {
		t.Fatalf("ListUnprefixed = %+v, %v; want only the legacy account %s", list, err, old.ID)
	}
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	newID := pool + ".0123456789ab"
	if err = pre.SetClientID(ctx, old.ID, old.ClientID, newID, until); err != nil {
		t.Fatalf("SetClientID: %v", err)
	}
	for _, id := range []string{newID, old.ClientID} {
		rec, getErr := h.Store.GetByClientID(ctx, id)
		if getErr != nil || rec.ID != old.ID || rec.ClientID != newID || rec.LegacyClientID != old.ClientID ||
			rec.LegacyUntil == nil || !rec.LegacyUntil.Equal(until) {
			t.Errorf(
				"GetByClientID(%s) = %+v, %v; want the account under %s with legacy %s",
				id,
				rec,
				getErr,
				newID,
				old.ClientID,
			)
		}
	}
	if list, _ = pre.ListUnprefixed(ctx, serviceaccount.Page{Limit: pageBudget}); len(list) != 0 {
		t.Errorf("ListUnprefixed after the move = %+v, want none", list)
	}
	if err = pre.SetClientID(
		ctx,
		old.ID,
		old.ClientID,
		pool+".ffffffffffff",
		until,
	); !errors.Is(
		err,
		serviceaccount.ErrNotFound,
	) {
		t.Errorf("moving an account that no longer has the old id = %v, want ErrNotFound", err)
	}
	if err = pre.SetClientID(
		ctx,
		prefixed.ID,
		prefixed.ClientID,
		pool+".111111111111",
		until,
	); !errors.Is(
		err,
		serviceaccount.ErrNotFound,
	) {
		t.Errorf("moving an already prefixed account = %v, want ErrNotFound", err)
	}
}

func otherPoolIsolation(t *testing.T, h Harness) {
	t.Helper()
	pool, other := h.NewPool(), h.NewPool()
	app := h.NewApp(pool)
	acc := insert(t, h, pool, app, "iso-"+uuid.New().String())

	if _, err := h.Store.GetByClientID(inPool(other), acc.ClientID); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("GetByClientID from another pool = %v, want ErrNotFound", err)
	}
	if err := h.Store.SetSecretHash(inPool(other), acc.ID, "x"); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("SetSecretHash from another pool = %v, want ErrNotFound", err)
	}
	if err := h.Store.Revoke(inPool(other), acc.ID); !errors.Is(err, serviceaccount.ErrNotFound) {
		t.Errorf("Revoke from another pool = %v, want ErrNotFound", err)
	}
	if list, _ := h.Store.List(inPool(other), app, serviceaccount.Page{Limit: pageBudget}); len(list) != 0 {
		t.Errorf("List from another pool returned %d accounts, want 0", len(list))
	}
	if rec, err := h.Store.GetByClientID(
		inPool(pool),
		acc.ClientID,
	); err != nil || rec.RevokedAt != nil ||
		rec.SecretHash != "hash-"+acc.ClientID {
		t.Errorf("the account changed from another pool: %+v, %v", rec, err)
	}
}
