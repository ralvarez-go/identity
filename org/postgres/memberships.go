package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

// Grant implements org.MembershipStore. The membership is written in the
// pool on the context, and the composite foreign keys pin both parents to it: an
// application of another pool is ErrApplicationNotFound and a user of another
// pool is ErrUserNotFound.
func (s *Store) Grant(ctx context.Context, userID, appID, grantedBy string) (org.Membership, error) {
	if _, err := s.GetApplication(ctx, appID); err != nil {
		return org.Membership{}, err
	}
	pool, err := s.poolOf(ctx)
	if err != nil {
		return org.Membership{}, err
	}
	row, err := s.q.UpsertMembership(
		ctx,
		tdb.UpsertMembershipParams{UserID: userID, AppID: appID, GrantedBy: grantedBy, PoolID: pool},
	)
	if err != nil {
		if pgerr.IsForeignKeyViolation(err) {
			return org.Membership{}, org.ErrUserNotFound
		}

		return org.Membership{}, fmt.Errorf("postgres: grant membership: %w", err)
	}

	return toMembership(row.UserID, row.AppID, row.Status, row.GrantedBy, row.GrantedAt), nil
}

// SetStatus implements org.MembershipStore.
func (s *Store) SetStatus(ctx context.Context, userID, appID string, status org.MembershipStatus) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.SetMembershipStatus(ctx, tdb.SetMembershipStatusParams{
		UserID: userID, AppID: appID, Status: string(status), PoolID: pool,
	})
	if err != nil {
		return fmt.Errorf("postgres: set membership status: %w", err)
	}
	if n == 0 {
		return org.ErrMembershipNotFound
	}

	return nil
}

// GetMembership implements org.MembershipStore.
func (s *Store) GetMembership(ctx context.Context, userID, appID string) (org.Membership, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return org.Membership{}, err
	}
	row, err := s.q.GetMembership(
		ctx,
		tdb.GetMembershipParams{UserID: userID, AppID: appID, PoolID: pool},
	)
	if err != nil {
		return org.Membership{}, mapMissing(err, org.ErrMembershipNotFound, "postgres: get membership")
	}

	return toMembership(row.UserID, row.AppID, row.Status, row.GrantedBy, row.GrantedAt), nil
}

// ListMemberships implements org.MembershipLister.
func (s *Store) ListMemberships(ctx context.Context, appID string, page org.Page) ([]org.Membership, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListMemberships(ctx, tdb.ListMembershipsParams{
		AppID: appID, AfterID: page.After, PageLimit: int32(page.Limit), PoolID: pool,
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list memberships: %w", err)
	}

	members := make([]org.Membership, 0, len(rows))
	for _, row := range rows {
		members = append(members, toMembership(row.UserID, row.AppID, row.Status, row.GrantedBy, row.GrantedAt))
	}

	return members, nil
}

// CountMemberships implements org.MembershipLister.
func (s *Store) CountMemberships(ctx context.Context, appID string) (int, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return 0, err
	}
	n, err := s.q.CountMemberships(ctx, tdb.CountMembershipsParams{AppID: appID, PoolID: pool})
	if err != nil {
		return 0, fmt.Errorf("postgres: count memberships: %w", err)
	}

	return int(n), nil
}

// Revoke implements org.MembershipStore.
func (s *Store) Revoke(ctx context.Context, userID, appID string) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.DeleteMembership(
		ctx,
		tdb.DeleteMembershipParams{UserID: userID, AppID: appID, PoolID: pool},
	)
	if err != nil {
		return fmt.Errorf("postgres: revoke membership: %w", err)
	}
	if n == 0 {
		return org.ErrMembershipNotFound
	}

	return nil
}
