package identity

import (
	"context"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/user"

	"github.com/stretchr/testify/require"
)

// oneUser is the only account a user.Accounts fake needs: GetByID.
type oneUser struct {
	user.Accounts

	u user.User
}

func (o oneUser) GetByID(context.Context, string) (user.User, error) { return o.u, nil }

func TestUserLookupFindByID_actsInTheScopedPool(t *testing.T) {
	t.Parallel()

	const otherPool = "00000000-0000-7000-8000-0000000000aa"
	tests := []struct {
		name    string
		poolID  string
		scoped  string
		wantErr bool
	}{
		{"a user of the scoped pool", otherPool, otherPool, false},
		{"a user of another pool", otherPool, "00000000-0000-7000-8000-0000000000bb", true},
		{"a user of another pool, unscoped", otherPool, "", true},
		{"a user with no pool, unscoped", "", "", false},
		{"a user with no pool, scoped to another", "", otherPool, true},
		{"a default-pool user, unscoped", scope.DefaultPoolID, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			lookup := userLookupFrom(
				oneUser{u: user.User{ID: "u1", PoolID: tt.poolID}}, //nolint:exhaustruct // only the pool matters
			)
			ctx := scope.WithPool(t.Context(), tt.scoped)

			got, err := lookup.FindByID(ctx, "u1")
			if tt.wantErr {
				require.ErrorIs(t, err, auth.ErrNotFound)

				return
			}
			require.NoError(t, err)
			require.Equal(t, "u1", got.ID)
		})
	}
}
