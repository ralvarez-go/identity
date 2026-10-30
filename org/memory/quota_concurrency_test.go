package memory_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"uuid"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/org/memory"
)

// TestCreatePool_concurrentCreationsStopAtTheCeiling proves the row lock of ADR 0009: the tenant
// can pass its ceiling by exactly zero pools, however many creations race.
func TestCreatePool_concurrentCreationsStopAtTheCeiling(t *testing.T) {
	t.Parallel()

	const (
		ceiling  = 5
		attempts = 20
		room     = ceiling - 2 // the two pools every tenant is born with
	)

	store := memory.NewStore()
	svc := org.NewService(store)
	tenant, err := svc.CreateTenant(context.Background(), org.Tenant{
		Code: "racing", Name: "Racing", MaxPools: ceiling,
	})
	require.NoError(t, err)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		created  int
		refusals int
	)
	ctx := context.Background()
	for range attempts {
		wg.Go(func() {
			_, createErr := store.CreatePool(ctx, org.Pool{
				ID: uuid.NewV7().String(), Code: "racing-" + uuid.NewV7().String(),
				Name: "Racing pool", TenantID: tenant.ID,
			})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case createErr == nil:
				created++
			case errors.Is(createErr, org.ErrTenantQuotaExceeded):
				refusals++
			default:
				t.Errorf("unexpected error: %v", createErr)
			}
		})
	}
	wg.Wait()

	require.Equal(t, room, created)
	require.Equal(t, attempts-room, refusals)
}
