package memory_test

import (
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth/memory"
	"github.com/ralvarezdev/identity/v2/auth/storetest"
)

func TestStore_Conformance(t *testing.T) {
	t.Parallel()

	storetest.Run(t, func(*testing.T) storetest.Harness {
		return storetest.Harness{
			Store:                memory.NewStore(),
			NewUser:              func() string { return uuid.New().String() },
			NewUserInPool:        func(string) string { return uuid.New().String() },
			NewApplication:       func() string { return uuid.New().String() },
			NewApplicationInPool: func(string) string { return uuid.New().String() },
			NewPool:              func() string { return uuid.New().String() },
		}
	})
}

func TestTrustedDevices_Conformance(t *testing.T) {
	t.Parallel()
	storetest.RunTrustedDevices(t, memory.NewTrustedDevices(), func() string { return uuid.New().String() })
}

func TestTrustedDevices_PoolIsolation(t *testing.T) {
	t.Parallel()

	storetest.RunTrustedDevicesPoolIsolation(
		t,
		memory.NewTrustedDevices(),
		func() string { return uuid.New().String() },
		func(string) string { return uuid.New().String() },
	)
}
