package memory_test

import (
	"testing"
	"uuid"

	"go.ralvarez.dev/identity/v3/serviceaccount/memory"
	"go.ralvarez.dev/identity/v3/serviceaccount/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) storetest.Harness {
		t.Helper()

		return storetest.Harness{
			Store:   memory.NewStore(),
			NewApp:  func(string) string { return uuid.New().String() },
			NewPool: func() string { return uuid.New().String() },
		}
	})
}
