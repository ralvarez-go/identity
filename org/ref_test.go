package org_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/org/memory"
	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	refAppID  = "00000000-0000-7000-8000-0000000000a1"
	refPoolID = "00000000-0000-7000-8000-0000000000b1"
	refCode   = "shop"
)

// withoutPlatform hides the optional capability a repository may have.
type withoutPlatform struct{ org.Repository }

func liveApp() org.Application {
	return org.Application{ID: refAppID, Code: refCode, PoolID: refPoolID}
}

func TestVerify_matches(t *testing.T) {
	t.Parallel()
	ref := org.ApplicationRef{ID: refAppID, Code: refCode, PoolID: refPoolID}
	if err := liveApp().Verify(ref); err != nil {
		t.Errorf("Verify of a matching declaration = %v, want nil", err)
	}
}

func TestVerify_reportsEveryMismatchAtOnce(t *testing.T) {
	t.Parallel()
	ref := org.ApplicationRef{ID: "other-id", Code: "other", PoolID: "other-pool"}
	err := liveApp().Verify(ref)
	for _, want := range []error{
		org.ErrApplicationIDMismatch, org.ErrApplicationCodeMismatch, org.ErrApplicationPoolMismatch,
	} {
		if !errors.Is(err, want) {
			t.Errorf("Verify = %v, want it to include %v", err, want)
		}
	}
	if !errors.Is(err, org.ErrApplicationMismatch) {
		t.Errorf("Verify = %v, want it to wrap ErrApplicationMismatch", err)
	}
}

func TestVerify_oneMismatchNamesOnlyThatField(t *testing.T) {
	t.Parallel()
	err := liveApp().Verify(org.ApplicationRef{ID: refAppID, Code: "renamed", PoolID: refPoolID})
	if !errors.Is(err, org.ErrApplicationCodeMismatch) ||
		errors.Is(err, org.ErrApplicationPoolMismatch) || errors.Is(err, org.ErrApplicationIDMismatch) {
		t.Errorf("Verify = %v, want only the code mismatch", err)
	}
}

// TestVerify_requiresTheDeclaredFields: a declaration with a blank id, code or
// pool would pass by comparing nothing, so it is refused instead.
func TestVerify_requiresTheDeclaredFields(t *testing.T) {
	t.Parallel()
	for name, ref := range map[string]org.ApplicationRef{
		"no id":   {Code: refCode, PoolID: refPoolID},
		"no code": {ID: refAppID, PoolID: refPoolID},
		"no pool": {ID: refAppID, Code: refCode},
		"empty":   {},
	} {
		if err := liveApp().Verify(ref); !errors.Is(err, org.ErrApplicationRefIncomplete) {
			t.Errorf("%s: Verify = %v, want ErrApplicationRefIncomplete", name, err)
		}
	}
}

func TestGetApplicationPlatform_readsAcrossPools(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := memory.NewStore(memory.WithRequiredPool())
	svc := org.NewService(store)
	pool, err := store.CreatePool(ctx, org.Pool{ID: refPoolID, Code: "p", Name: "P"})
	if err != nil {
		t.Fatal(err)
	}
	app, err := store.CreateApplication(
		ctx,
		org.Application{ID: refAppID, Code: refCode, Name: "Shop", PoolID: pool.ID},
	)
	if err != nil {
		t.Fatal(err)
	}

	// No pool on the context, in a store that requires one: this is the platform read.
	got, err := svc.GetApplicationPlatform(ctx, app.ID)
	if err != nil {
		t.Fatalf("GetApplicationPlatform: %v", err)
	}
	if err := got.Verify(org.ApplicationRef{ID: app.ID, Code: refCode, PoolID: pool.ID}); err != nil {
		t.Errorf("Verify of the row it read = %v", err)
	}
	if _, err := svc.GetApplicationPlatform(
		ctx,
		"00000000-0000-7000-8000-0000000000ff",
	); !errors.Is(
		err,
		org.ErrApplicationNotFound,
	) {
		t.Errorf("unknown id = %v, want ErrApplicationNotFound", err)
	}
	if err := store.DeleteApplication(scope.WithPool(ctx, pool.ID), app.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetApplicationPlatform(ctx, app.ID); !errors.Is(err, org.ErrApplicationDeleted) {
		t.Errorf("deleted = %v, want ErrApplicationDeleted", err)
	}
}

func TestGetApplicationPlatform_needsTheCapability(t *testing.T) {
	t.Parallel()
	svc := org.NewService(withoutPlatform{memory.NewStore()})
	if _, err := svc.GetApplicationPlatform(context.Background(), refAppID); !errors.Is(err, org.ErrNotSupported) {
		t.Errorf("GetApplicationPlatform = %v, want ErrNotSupported", err)
	}
}
