package tenancy_test

import (
	"context"
	"errors"
	"sort"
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

// capableRepo adds the optional capabilities to the fake repository.
type capableRepo struct {
	*fakeRepo

	renamed map[string]string
	edited  map[string][2]string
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

func (c *capableRepo) ListMemberships(
	_ context.Context,
	appID string,
	page tenancy.Page,
) ([]tenancy.Membership, error) {
	var out []tenancy.Membership
	for _, m := range c.members {
		if m.AppID == appID && m.UserID > page.After {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	if len(out) > page.Limit {
		out = out[:page.Limit]
	}

	return out, nil
}

func (c *capableRepo) CountMemberships(_ context.Context, appID string) (int, error) {
	n := 0
	for _, m := range c.members {
		if m.AppID == appID {
			n++
		}
	}

	return n, nil
}

func (c *capableRepo) RenamePool(_ context.Context, id, name string) error {
	c.renamed[id] = name

	return nil
}

func (c *capableRepo) UpdateApplication(_ context.Context, id, name, description string) error {
	c.edited[id] = [2]string{name, description}

	return nil
}

func TestOptionalCapabilitiesReportNotSupportedOverAPlainRepository(t *testing.T) {
	t.Parallel()

	svc := tenancy.NewService(&fakeRepo{})
	ctx := context.Background()

	if _, _, err := svc.ListMemberships(ctx, "app", tenancy.Page{}); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Fatalf("list: want ErrNotSupported, got %v", err)
	}
	if _, err := svc.CountMemberships(ctx, "app"); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Fatalf("count: want ErrNotSupported, got %v", err)
	}
	if err := svc.RenamePool(ctx, "p", "name"); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Fatalf("rename: want ErrNotSupported, got %v", err)
	}
	if err := svc.UpdateApplication(ctx, "a", "name", ""); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Fatalf("update: want ErrNotSupported, got %v", err)
	}
}

func TestMembershipsPageWithACursorAndCount(t *testing.T) {
	t.Parallel()

	repo := &capableRepo{
		fakeRepo: &fakeRepo{members: map[string]tenancy.Membership{}},
		renamed:  map[string]string{},
		edited:   map[string][2]string{},
	}
	for _, id := range []string{"u1", "u2", "u3"} {
		repo.members[id] = tenancy.Membership{UserID: id, AppID: "app"}
	}
	repo.members["x"] = tenancy.Membership{UserID: "x", AppID: "elsewhere"}
	svc := tenancy.NewService(repo)
	ctx := context.Background()

	page, next, err := svc.ListMemberships(ctx, "app", tenancy.Page{Limit: 2})
	if err != nil || len(page) != 2 || next != "u2" {
		t.Fatalf("first page: %v next=%q err=%v", page, next, err)
	}
	page, next, err = svc.ListMemberships(ctx, "app", tenancy.Page{After: next, Limit: 2})
	if err != nil || len(page) != 1 || next != "" {
		t.Fatalf("last page: %v next=%q err=%v", page, next, err)
	}
	if n, err := svc.CountMemberships(ctx, "app"); err != nil || n != 3 {
		t.Fatalf("count = %d, %v", n, err)
	}
}

func TestRenameAndUpdateTrimAndRefuseABlankName(t *testing.T) {
	t.Parallel()

	repo := &capableRepo{fakeRepo: &fakeRepo{}, renamed: map[string]string{}, edited: map[string][2]string{}}
	svc := tenancy.NewService(repo)
	ctx := context.Background()

	if err := svc.RenamePool(ctx, "p1", "  The Shop  "); err != nil || repo.renamed["p1"] != "The Shop" {
		t.Fatalf("rename: %v, stored %q", err, repo.renamed["p1"])
	}
	if err := svc.UpdateApplication(
		ctx,
		"a1",
		" Shop ",
		" Orders ",
	); err != nil ||
		repo.edited["a1"] != [2]string{"Shop", "Orders"} {
		t.Fatalf("update: %v, stored %v", err, repo.edited["a1"])
	}
	if err := svc.RenamePool(ctx, "p1", "   "); !errors.Is(err, tenancy.ErrInvalidName) {
		t.Fatalf("blank pool name: want ErrInvalidName, got %v", err)
	}
	if err := svc.UpdateApplication(ctx, "a1", "", "x"); !errors.Is(err, tenancy.ErrInvalidName) {
		t.Fatalf("blank application name: want ErrInvalidName, got %v", err)
	}
}

// TestRepointApplicationIsRefusedInMultiPool is L0-5: moving an application to
// another pool is refused in multi-pool mode before the repository is touched.
func TestRepointApplicationIsRefusedInMultiPool(t *testing.T) {
	t.Parallel()

	svc := tenancy.NewService(&fakeRepo{}, tenancy.WithMultiPool()) //nolint:exhaustruct // refused before the store
	err := svc.RepointApplication(context.Background(), "app", "pool")
	require.ErrorIs(t, err, tenancy.ErrRepointNotAllowed)
}
