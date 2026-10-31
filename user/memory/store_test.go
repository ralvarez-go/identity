package memory_test

import (
	"testing"
	"uuid"

	"go.ralvarez.dev/identity/v3/user/memory"
	"go.ralvarez.dev/identity/v3/user/storetest"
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
