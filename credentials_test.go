package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/scope"
)

// fakeRevocationStore records the calls the adapter fans out, and returns err
// when set.
type fakeRevocationStore struct {
	sharedErr error
	userErr   error
	pools     []string
	users     []string
}

func (f *fakeRevocationStore) RevokeSharedByPool(ctx context.Context, poolID string) error {
	f.pools = append(f.pools, scope.Pool(ctx)+"/"+poolID)

	return f.sharedErr
}

func (f *fakeRevocationStore) RevokeUserApplication(
	ctx context.Context, poolID, userID, appID string,
) error {
	f.users = append(f.users, scope.Pool(ctx)+"/"+poolID+"/"+userID+"/"+appID)

	return f.userErr
}

// TestCredentialRevokerFansOutAndJoinsErrors proves the adapter reaches every
// store, scopes the context to the pool argument and reports each failure.
func TestCredentialRevokerFansOutAndJoinsErrors(t *testing.T) {
	t.Parallel()

	first := &fakeRevocationStore{}
	second := &fakeRevocationStore{sharedErr: errors.New("shared failed"), userErr: errors.New("user failed")}
	revoker := identity.NewCredentialRevoker(first, nil, second)

	if err := revoker.RevokeShared(context.Background(), "pool-1"); err == nil ||
		!errors.Is(err, second.sharedErr) {
		t.Errorf("RevokeShared error = %v, want the second store's failure", err)
	}
	if len(first.pools) != 1 || first.pools[0] != "pool-1/pool-1" {
		t.Errorf("first store saw %v, want the call scoped to the pool", first.pools)
	}
	if len(second.pools) != 1 {
		t.Errorf("second store saw %v, want the call", second.pools)
	}

	if err := revoker.RevokeUserApplication(
		scope.WithPool(context.Background(), "other"), "pool-1", "user-1", "app-1",
	); err == nil || !errors.Is(err, second.userErr) {
		t.Errorf("RevokeUserApplication error = %v, want the second store's failure", err)
	}
	if len(first.users) != 1 || first.users[0] != "pool-1/pool-1/user-1/app-1" {
		t.Errorf("first store saw %v, want the pool argument to win over the context", first.users)
	}
}
