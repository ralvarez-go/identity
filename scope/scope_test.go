package scope_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/scope"
)

func TestDefaultsApplyWithNoScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if got := scope.Pool(ctx); got != scope.DefaultPoolID {
		t.Fatalf("pool = %q", got)
	}
	if got := scope.ApplicationID(ctx); got != scope.DefaultApplicationID {
		t.Fatalf("application = %q", got)
	}
	if got := scope.ApplicationCode(ctx); got != "" {
		t.Fatalf("code = %q, want empty", got)
	}
}

func TestScopeIsCarriedOnTheContext(t *testing.T) {
	t.Parallel()

	ctx := scope.WithPool(scope.WithApplication(context.Background(), "app-1", "finance"), "pool-1")

	if got := scope.Pool(ctx); got != "pool-1" {
		t.Fatalf("pool = %q", got)
	}
	if scope.ApplicationID(ctx) != "app-1" || scope.ApplicationCode(ctx) != "finance" {
		t.Fatalf("application = %q/%q", scope.ApplicationID(ctx), scope.ApplicationCode(ctx))
	}
}

func TestEmptyIDsAreIgnored(t *testing.T) {
	t.Parallel()

	ctx := scope.WithPool(scope.WithApplication(context.Background(), "", "x"), "")
	if scope.Pool(ctx) != scope.DefaultPoolID || scope.ApplicationID(ctx) != scope.DefaultApplicationID {
		t.Fatal("an empty id must leave the default scope in place")
	}
}

func TestRequirePool(t *testing.T) {
	t.Parallel()
	if _, err := scope.RequirePool(context.Background()); !errors.Is(err, scope.ErrNoPool) {
		t.Fatalf("RequirePool on a bare context = %v, want scope.ErrNoPool", err)
	}
	if scope.HasPool(context.Background()) {
		t.Error("HasPool on a bare context = true")
	}
	ctx := scope.WithPool(context.Background(), "p1")
	if id, err := scope.RequirePool(ctx); err != nil || id != "p1" {
		t.Errorf("RequirePool = %q, %v; want p1, nil", id, err)
	}
	if !scope.HasPool(ctx) {
		t.Error("HasPool after WithPool = false")
	}
}

func TestRequireApplication(t *testing.T) {
	t.Parallel()

	bare := context.Background()
	if _, _, err := scope.RequireApplication(bare); !errors.Is(err, scope.ErrNoApplication) {
		t.Fatalf("RequireApplication on a bare context = %v, want scope.ErrNoApplication", err)
	}
	if scope.HasApplication(bare) {
		t.Error("HasApplication on a bare context = true")
	}
	ctx := scope.WithApplication(bare, "app-1", "finance")
	id, code, err := scope.RequireApplication(ctx)
	if err != nil || id != "app-1" || code != "finance" {
		t.Errorf("RequireApplication = %q, %q, %v", id, code, err)
	}
	if !scope.HasApplication(ctx) {
		t.Error("HasApplication after WithApplication = false")
	}
	if scope.HasApplication(scope.WithApplication(bare, "", "finance")) {
		t.Error("HasApplication with an empty id = true")
	}
}

func TestPoolSettingStrict(t *testing.T) {
	t.Parallel()

	if _, _, ok := scope.PoolSettingStrict(context.Background()); ok {
		t.Error("PoolSettingStrict on a bare context reports a value")
	}
	name, value, ok := scope.PoolSettingStrict(scope.WithPool(context.Background(), "p1"))
	if !ok || name != scope.PoolSettingName || value != "p1" {
		t.Errorf("PoolSettingStrict = %q, %q, %v", name, value, ok)
	}
}
