package tenancy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/tenancy/memory"
)

func TestNormalizeHost(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"shop.example.com":  "shop.example.com",
		"Shop.Example.COM.": "shop.example.com",
		"localhost":         "localhost",
		"a-b.example.co.uk": "a-b.example.co.uk",
	} {
		if got, err := tenancy.NormalizeHost(in); err != nil || got != want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "  ", "https://a.example.com", "a.example.com/x", "a.example.com:8080", "*.example.com",
		"a b.example.com", "a.example.com?x=1", "a.example.com#f", ".",
	} {
		if got, err := tenancy.NormalizeHost(in); !errors.Is(err, tenancy.ErrInvalidHost) {
			t.Errorf("NormalizeHost(%q) = %q, %v; want ErrInvalidHost", in, got, err)
		}
	}
}

func newHostService(t *testing.T) (*tenancy.Service, tenancy.Application) {
	t.Helper()
	ctx := context.Background()
	store := memory.NewStore(memory.WithRequiredPool())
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

	return tenancy.NewService(store), app
}

func TestService_hostLifecycle(t *testing.T) {
	t.Parallel()
	svc, app := newHostService(t)
	ctx := scope.WithPool(context.Background(), app.PoolID)

	added, err := svc.AddHost(ctx, app.ID, " Shop.Example.com. ")
	if err != nil || added.Host != "shop.example.com" {
		t.Fatalf("AddHost = %+v, %v; want the normalized host", added, err)
	}
	// The edge has no pool: ResolveHost works without one and returns the application.
	got, err := svc.ResolveHost(context.Background(), "SHOP.example.com")
	if err != nil || got.ID != app.ID || got.Code != refCode || got.PoolID != app.PoolID {
		t.Errorf("ResolveHost = %+v, %v; want %+v", got, err, app)
	}
	if _, err = svc.AddHost(ctx, app.ID, "https://shop.example.com"); !errors.Is(err, tenancy.ErrInvalidHost) {
		t.Errorf("AddHost of a URL = %v, want ErrInvalidHost", err)
	}
	if _, err = svc.AddHost(ctx, app.ID, "shop.example.com"); !errors.Is(err, tenancy.ErrHostTaken) {
		t.Errorf("AddHost twice = %v, want ErrHostTaken", err)
	}
	hosts, next, err := svc.ListHosts(context.Background(), tenancy.Page{Limit: 10})
	if err != nil || len(hosts) != 1 || next != "" {
		t.Errorf("ListHosts = %+v, %q, %v; want the one host and no cursor", hosts, next, err)
	}
	if err = svc.RemoveHost(ctx, "shop.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ResolveHost(context.Background(), "shop.example.com"); !errors.Is(err, tenancy.ErrHostNotFound) {
		t.Errorf("ResolveHost after removal = %v, want ErrHostNotFound", err)
	}
}

func TestService_hostsNeedTheCapability(t *testing.T) {
	t.Parallel()
	svc := tenancy.NewService(withoutPlatform{memory.NewStore()})
	ctx := context.Background()
	if _, err := svc.ResolveHost(ctx, "a.example.com"); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Errorf("ResolveHost = %v, want ErrNotSupported", err)
	}
	if _, err := svc.AddHost(ctx, refAppID, "a.example.com"); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Errorf("AddHost = %v, want ErrNotSupported", err)
	}
}
