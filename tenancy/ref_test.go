package tenancy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/tenancy/memory"
)

const (
	refAppID  = "00000000-0000-7000-8000-0000000000a1"
	refPoolID = "00000000-0000-7000-8000-0000000000b1"
	refCode   = "shop"
)

// withoutPlatform hides the optional capability a repository may have.
type withoutPlatform struct{ tenancy.Repository }

func liveApp() tenancy.Application {
	return tenancy.Application{ID: refAppID, Code: refCode, PoolID: refPoolID}
}

func TestVerify_matches(t *testing.T) {
	t.Parallel()
	ref := tenancy.ApplicationRef{ID: refAppID, Code: refCode, PoolID: refPoolID}
	if err := liveApp().Verify(ref); err != nil {
		t.Errorf("Verify of a matching declaration = %v, want nil", err)
	}
}

func TestVerify_reportsEveryMismatchAtOnce(t *testing.T) {
	t.Parallel()
	ref := tenancy.ApplicationRef{ID: "other-id", Code: "other", PoolID: "other-pool"}
	err := liveApp().Verify(ref)
	for _, want := range []error{
		tenancy.ErrApplicationIDMismatch, tenancy.ErrApplicationCodeMismatch, tenancy.ErrApplicationPoolMismatch,
	} {
		if !errors.Is(err, want) {
			t.Errorf("Verify = %v, want it to include %v", err, want)
		}
	}
	if !errors.Is(err, tenancy.ErrApplicationMismatch) {
		t.Errorf("Verify = %v, want it to wrap ErrApplicationMismatch", err)
	}
}

func TestVerify_oneMismatchNamesOnlyThatField(t *testing.T) {
	t.Parallel()
	err := liveApp().Verify(tenancy.ApplicationRef{ID: refAppID, Code: "renamed", PoolID: refPoolID})
	if !errors.Is(err, tenancy.ErrApplicationCodeMismatch) ||
		errors.Is(err, tenancy.ErrApplicationPoolMismatch) || errors.Is(err, tenancy.ErrApplicationIDMismatch) {
		t.Errorf("Verify = %v, want only the code mismatch", err)
	}
}

// TestVerify_requiresTheDeclaredFields: a declaration with a blank id, code or
// pool would pass by comparing nothing, so it is refused instead.
func TestVerify_requiresTheDeclaredFields(t *testing.T) {
	t.Parallel()
	for name, ref := range map[string]tenancy.ApplicationRef{
		"no id":   {Code: refCode, PoolID: refPoolID},
		"no code": {ID: refAppID, PoolID: refPoolID},
		"no pool": {ID: refAppID, Code: refCode},
		"empty":   {},
	} {
		if err := liveApp().Verify(ref); !errors.Is(err, tenancy.ErrApplicationRefIncomplete) {
			t.Errorf("%s: Verify = %v, want ErrApplicationRefIncomplete", name, err)
		}
	}
}

func TestGetApplicationPlatform_readsAcrossPools(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := memory.NewStore(memory.WithRequiredPool())
	svc := tenancy.NewService(store)
	pool, err := store.CreatePool(ctx, tenancy.Pool{ID: refPoolID, Code: "p", Name: "P"})
	if err != nil {
		t.Fatal(err)
	}
	app, err := store.CreateApplication(
		ctx,
		tenancy.Application{ID: refAppID, Code: refCode, Name: "Shop", PoolID: pool.ID},
	)
	if err != nil {
		t.Fatal(err)
	}

	// No pool on the context, in a store that requires one: this is the platform read.
	got, err := svc.GetApplicationPlatform(ctx, app.ID)
	if err != nil {
		t.Fatalf("GetApplicationPlatform: %v", err)
	}
	if err := got.Verify(tenancy.ApplicationRef{ID: app.ID, Code: refCode, PoolID: pool.ID}); err != nil {
		t.Errorf("Verify of the row it read = %v", err)
	}
	if _, err := svc.GetApplicationPlatform(
		ctx,
		"00000000-0000-7000-8000-0000000000ff",
	); !errors.Is(
		err,
		tenancy.ErrApplicationNotFound,
	) {
		t.Errorf("unknown id = %v, want ErrApplicationNotFound", err)
	}
	if err := store.DeleteApplication(scope.WithPool(ctx, pool.ID), app.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetApplicationPlatform(ctx, app.ID); !errors.Is(err, tenancy.ErrApplicationDeleted) {
		t.Errorf("deleted = %v, want ErrApplicationDeleted", err)
	}
}

func TestGetApplicationPlatform_needsTheCapability(t *testing.T) {
	t.Parallel()
	svc := tenancy.NewService(withoutPlatform{memory.NewStore()})
	if _, err := svc.GetApplicationPlatform(context.Background(), refAppID); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Errorf("GetApplicationPlatform = %v, want ErrNotSupported", err)
	}
}
