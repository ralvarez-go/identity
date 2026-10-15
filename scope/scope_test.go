package scope_test

import (
	"context"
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
