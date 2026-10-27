package memory_test

import (
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/user/memory"
	"github.com/ralvarezdev/identity/v2/user/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(*testing.T) storetest.Harness {
		return storetest.Harness{
			Store:   memory.NewStore(),
			NewPool: func() string { return uuid.New().String() },
		}
	})
}
