package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/tenancy"
	tdb "github.com/ralvarezdev/identity/v2/tenancy/postgres/db"
)

var _ tenancy.PoolSuspender = (*Store)(nil)

// SuspendPool implements tenancy.PoolSuspender. It is platform work and takes no pool: under
// row-level security the platform role writes the row of any pool.
func (s *Store) SuspendPool(ctx context.Context, id, reason string) error {
	n, err := s.q.SuspendPool(ctx, tdb.SuspendPoolParams{ID: id, Reason: pgkit.Text(reason)})
	if err != nil {
		return fmt.Errorf("postgres: suspend pool: %w", err)
	}
	if n == 0 {
		return tenancy.ErrPoolNotFound
	}

	return nil
}

// ResumePool implements tenancy.PoolSuspender.
func (s *Store) ResumePool(ctx context.Context, id string) error {
	n, err := s.q.ResumePool(ctx, id)
	if err != nil {
		return fmt.Errorf("postgres: resume pool: %w", err)
	}
	if n == 0 {
		return tenancy.ErrPoolNotFound
	}

	return nil
}
