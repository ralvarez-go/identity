package memory_test

import (
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/pat/memory"
	"github.com/ralvarezdev/identity/v2/pat/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(*testing.T) storetest.Harness {
		return storetest.Harness{
			Store:         memory.NewStore(),
			NewUser:       func() string { return uuid.New().String() },
			NewUserInPool: func(string) string { return uuid.New().String() },
			NewPool:       func() string { return uuid.New().String() },
		}
	})
}
