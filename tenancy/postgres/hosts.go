package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/tenancy"
	tdb "github.com/ralvarezdev/identity/v2/tenancy/postgres/db"
)

// AddHost implements tenancy.HostWriter. The row takes the pool of the live
// application it names, so an application of another pool is ErrApplicationNotFound,
// and a host any pool already uses is ErrHostTaken.
func (s *Store) AddHost(ctx context.Context, appID, host string) (tenancy.ApplicationHost, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return tenancy.ApplicationHost{}, err
	}
	row, err := s.q.InsertApplicationHost(ctx, tdb.InsertApplicationHostParams{Host: host, AppID: appID, PoolID: pool})
	if err != nil {
		if pgerr.IsUniqueViolation(err) {
			return tenancy.ApplicationHost{}, tenancy.ErrHostTaken
		}

		return tenancy.ApplicationHost{}, mapMissing(err, tenancy.ErrApplicationNotFound, "postgres: add host")
	}

	return toHost(row.Host, row.AppID, row.PoolID, row.CreatedAt), nil
}

// RemoveHost implements tenancy.HostWriter.
func (s *Store) RemoveHost(ctx context.Context, host string) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.DeleteApplicationHost(ctx, tdb.DeleteApplicationHostParams{Host: host, PoolID: pool})
	if err != nil {
		return fmt.Errorf("postgres: remove host: %w", err)
	}
	if n == 0 {
		return tenancy.ErrHostNotFound
	}

	return nil
}

// ListApplicationHosts implements tenancy.HostReader.
func (s *Store) ListApplicationHosts(ctx context.Context, appID string) ([]tenancy.ApplicationHost, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListApplicationHosts(ctx, tdb.ListApplicationHostsParams{AppID: appID, PoolID: pool})
	if err != nil {
		return nil, fmt.Errorf("postgres: list application hosts: %w", err)
	}
	out := make([]tenancy.ApplicationHost, 0, len(rows))
	for _, row := range rows {
		out = append(out, toHost(row.Host, row.AppID, row.PoolID, row.CreatedAt))
	}

	return out, nil
}

// ResolveHost implements tenancy.HostReader. It is not scoped to a pool: the host_lookup
// policy lets the application role read the table, and the row carries the pool.
func (s *Store) ResolveHost(ctx context.Context, host string) (tenancy.ApplicationHost, error) {
	row, err := s.q.ResolveHost(ctx, host)
	if err != nil {
		return tenancy.ApplicationHost{}, mapMissing(err, tenancy.ErrHostNotFound, "postgres: resolve host")
	}

	return toHost(row.Host, row.AppID, row.PoolID, row.CreatedAt), nil
}

// ListHosts implements tenancy.HostReader.
func (s *Store) ListHosts(ctx context.Context, page tenancy.Page) ([]tenancy.ApplicationHost, error) {
	rows, err := s.q.ListHosts(ctx, tdb.ListHostsParams{AfterHost: page.After, PageLimit: int32(page.Limit)})
	if err != nil {
		return nil, fmt.Errorf("postgres: list hosts: %w", err)
	}
	out := make([]tenancy.ApplicationHost, 0, len(rows))
	for _, row := range rows {
		out = append(out, toHost(row.Host, row.AppID, row.PoolID, row.CreatedAt))
	}

	return out, nil
}
