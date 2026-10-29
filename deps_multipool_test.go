package identity

import (
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

type poolStore struct {
	fullAuthStore
	required bool
}

type poolUsers struct {
	user.Accounts
	required bool
}

type appIssuer struct {
	auth.TokenIssuer
	required bool
}

func (s poolStore) RequiresPool() bool {
	return s.required
}

func (s poolUsers) RequiresPool() bool {
	return s.required
}

func (s appIssuer) RequiresApplication() bool {
	return s.required
}

// TestValidateMultiPoolRefusesALooseConfiguration is L0-1's start-up gate: a
// multi-pool instance refuses to build over a store that does not require the
// pool or an issuer that does not require the application.
func TestValidateMultiPoolRefusesALooseConfiguration(t *testing.T) {
	t.Parallel()

	strict := Deps{
		Store:  poolStore{required: true},
		Users:  poolUsers{required: true},
		Issuer: appIssuer{required: true},
	}
	if err := strict.validateMultiPool(true); err != nil {
		t.Errorf("a strict multi-pool configuration was refused: %v", err)
	}
	if err := strict.validateMultiPool(false); err != nil {
		t.Errorf("single-pool mode checked the multi-pool pieces: %v", err)
	}

	tests := []struct {
		name string
		deps Deps
	}{
		{"store without WithRequiredPool", Deps{
			Store: poolStore{}, Users: poolUsers{required: true}, Issuer: appIssuer{required: true},
		}},
		{"store without the capability", Deps{
			Store: fullAuthStore{}, Users: poolUsers{required: true}, Issuer: appIssuer{required: true},
		}},
		{"users without WithRequiredPool", Deps{
			Store: poolStore{required: true}, Users: poolUsers{}, Issuer: appIssuer{required: true},
		}},
		{"issuer without RequireApplication", Deps{
			Store: poolStore{required: true}, Users: poolUsers{required: true}, Issuer: appIssuer{},
		}},
		{"issuer without the capability", Deps{
			Store: poolStore{required: true}, Users: poolUsers{required: true}, Issuer: nilIssuer{},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := tt.deps.validateMultiPool(true); !errors.Is(err, ErrMultiPoolConfig) {
				t.Errorf("validateMultiPool = %v, want ErrMultiPoolConfig", err)
			}
		})
	}
}
