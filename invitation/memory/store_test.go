package memory_test

import (
	"context"
	"testing"

	"go.ralva.dev/identity/v3/invitation/memory"
	"go.ralva.dev/identity/v3/invitation/storetest"
	"go.ralva.dev/identity/v3/scope"
)

func TestStoreConformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(_ *testing.T) storetest.Fixture {
		ctx := scope.WithPool(context.Background(), scope.DefaultPoolID)
		ctx = scope.WithApplication(ctx, scope.DefaultApplicationID, "default")
		return storetest.Fixture{
			Store:  memory.NewStore(),
			Ctx:    ctx,
			UserID: "00000000-0000-7000-8000-0000000000a1",
			AppID:  scope.DefaultApplicationID,
			RoleID: "00000000-0000-7000-8000-0000000000r1",
		}
	})
}
