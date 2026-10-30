package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

// sqlstateInsufficientPrivilege is what the guard trigger of user_pools raises.
const sqlstateInsufficientPrivilege = "42501"

var _ org.PoolSuspender = (*Store)(nil)

// SuspendPool implements org.PoolSuspender. It is platform work and takes no pool: under
// row-level security the platform role writes the row of any pool.
func (s *Store) SuspendPool(ctx context.Context, id, reason string) error {
	n, err := s.q.SuspendPool(ctx, tdb.SuspendPoolParams{ID: id, Reason: pgkit.Text(reason)})
	if err != nil {
		return platformOrWrap(err, "postgres: suspend pool")
	}
	if n == 0 {
		return org.ErrPoolNotFound
	}

	return nil
}

// ResumePool implements org.PoolSuspender.
func (s *Store) ResumePool(ctx context.Context, id string) error {
	n, err := s.q.ResumePool(ctx, id)
	if err != nil {
		return platformOrWrap(err, "postgres: resume pool")
	}
	if n == 0 {
		return org.ErrPoolNotFound
	}

	return nil
}

// platformOrWrap maps the guard trigger's refusal (SQLSTATE 42501) to ErrPlatformRoleRequired and
// wraps any other error under op.
func platformOrWrap(err error, op string) error {
	if pgerr.HasCode(err, sqlstateInsufficientPrivilege) {
		return org.ErrPlatformRoleRequired
	}

	return fmt.Errorf("%s: %w", op, err)
}
