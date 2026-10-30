package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

var (
	_ org.PoolSuspender       = (*Store)(nil)
	_ org.TenantPoolSuspender = (*Store)(nil)
	_ org.TenantPoolResumer   = (*Store)(nil)
)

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

// SuspendPoolsByTenant implements org.TenantPoolSuspender: one statement for every live pool of the
// tenant, so a tenant suspension is all or nothing.
func (s *Store) SuspendPoolsByTenant(ctx context.Context, tenantID, reason string) ([]string, error) {
	ids, err := s.q.SuspendPoolsByTenant(ctx, tdb.SuspendPoolsByTenantParams{
		TenantID: tenantID, Reason: pgkit.Text(reason),
	})
	if err != nil {
		return nil, platformOrWrap(err, "postgres: suspend tenant pools")
	}

	return ids, nil
}

// ResumePoolsByTenant implements org.TenantPoolResumer: one statement for every live pool of the
// tenant, so a tenant resume is all or nothing.
func (s *Store) ResumePoolsByTenant(ctx context.Context, tenantID string) ([]string, error) {
	ids, err := s.q.ResumePoolsByTenant(ctx, tenantID)
	if err != nil {
		return nil, platformOrWrap(err, "postgres: resume tenant pools")
	}

	return ids, nil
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
