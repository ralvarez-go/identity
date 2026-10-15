package tenancy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/tenancy"
)

// fakeRepo overrides only what a test exercises; any other call panics on the
// nil embedded interface, which flags an unexpected dependency.
type fakeRepo struct {
	tenancy.Repository

	apps    map[string]tenancy.Application
	members map[string]tenancy.Membership
	pools   []tenancy.Pool
}

func (f *fakeRepo) GetApplication(_ context.Context, id string) (tenancy.Application, error) {
	app, ok := f.apps[id]
	if !ok {
		return tenancy.Application{}, tenancy.ErrApplicationNotFound
	}

	return app, nil
}

func (f *fakeRepo) GetMembership(_ context.Context, userID, appID string) (tenancy.Membership, error) {
	m, ok := f.members[userID+"/"+appID]
	if !ok {
		return tenancy.Membership{}, tenancy.ErrMembershipNotFound
	}

	return m, nil
}

func (f *fakeRepo) CreatePool(_ context.Context, p tenancy.Pool) (tenancy.Pool, error) {
	return p, nil
}

func (f *fakeRepo) ListPools(_ context.Context, page tenancy.Page) ([]tenancy.Pool, error) {
	out := make([]tenancy.Pool, 0, page.Limit)
	for _, p := range f.pools {
		if page.After != "" && p.ID <= page.After {
			continue
		}
		out = append(out, p)
		if len(out) == page.Limit {
			break
		}
	}

	return out, nil
}

func TestCanEnter(t *testing.T) {
	t.Parallel()

	repo := &fakeRepo{ //nolint:exhaustruct // only the maps used here
		apps: map[string]tenancy.Application{
			"open":   {ID: "open", PoolID: "pool-1"},                            //nolint:exhaustruct // minimal
			"invite": {ID: "invite", PoolID: "pool-1", RequireMembership: true}, //nolint:exhaustruct // minimal
		},
		members: map[string]tenancy.Membership{
			"active/invite":    {Status: tenancy.MembershipActive},    //nolint:exhaustruct // minimal
			"suspended/invite": {Status: tenancy.MembershipSuspended}, //nolint:exhaustruct // minimal
		},
	}
	svc := tenancy.NewService(repo)

	tests := []struct {
		wantErr error
		name    string
		user    string
		pool    string
		app     string
	}{
		{nil, "open app, same pool", "u", "pool-1", "open"},
		{tenancy.ErrNotPermitted, "open app, other pool", "u", "pool-2", "open"},
		{nil, "invite-only, active member", "active", "pool-1", "invite"},
		{tenancy.ErrNotPermitted, "invite-only, suspended member", "suspended", "pool-1", "invite"},
		{tenancy.ErrNotPermitted, "invite-only, not a member", "stranger", "pool-1", "invite"},
		{tenancy.ErrNotPermitted, "invite-only, member of another pool", "active", "pool-2", "invite"},
		{tenancy.ErrApplicationNotFound, "unknown application", "u", "pool-1", "nope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := svc.CanEnter(context.Background(), tt.user, tt.pool, tt.app)
			if tt.wantErr == nil {
				require.NoError(t, err)

				return
			}
			require.True(t, errors.Is(err, tt.wantErr), "got %v, want %v", err, tt.wantErr)
		})
	}
}

func TestCreatePoolValidatesTheCodeAndName(t *testing.T) {
	t.Parallel()

	svc := tenancy.NewService(&fakeRepo{}) //nolint:exhaustruct // validation never reaches the store

	for _, code := range []string{"", "Upper", "has space", "-lead", "trail-", "x_y"} {
		_, err := svc.CreatePool(context.Background(), code, "Name")
		require.ErrorIs(t, err, tenancy.ErrInvalidCode, "code %q", code)
	}

	_, err := svc.CreatePool(context.Background(), "ok-code", "   ")
	require.ErrorIs(t, err, tenancy.ErrInvalidName)

	pool, err := svc.CreatePool(context.Background(), "ok-code", " Family ")
	require.NoError(t, err)
	require.Equal(t, "Family", pool.Name)
	require.NotEmpty(t, pool.ID)
}

func TestListPoolsReturnsTheNextCursorOnlyWhenMoreRemain(t *testing.T) {
	t.Parallel()

	repo := &fakeRepo{pools: []tenancy.Pool{{ID: "1"}, {ID: "2"}, {ID: "3"}}} //nolint:exhaustruct // minimal
	svc := tenancy.NewService(repo)

	first, next, err := svc.ListPools(context.Background(), tenancy.Page{Limit: 2})
	require.NoError(t, err)
	require.Len(t, first, 2)
	require.Equal(t, "2", next)

	last, next, err := svc.ListPools(context.Background(), tenancy.Page{After: next, Limit: 2})
	require.NoError(t, err)
	require.Len(t, last, 1)
	require.Empty(t, next)
}
