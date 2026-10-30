package memory

import (
	"context"
	"slices"

	"github.com/ralvarezdev/identity/v2/tenancy"
)

// AddHost implements tenancy.HostWriter with the Postgres store's rules: only a live
// application of the pool on the context can be named, and a host is unique across pools.
func (s *Store) AddHost(ctx context.Context, appID, host string) (tenancy.ApplicationHost, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return tenancy.ApplicationHost{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, ok := s.apps[appID]
	if !ok || app.deleted || app.app.PoolID != pool {
		return tenancy.ApplicationHost{}, tenancy.ErrApplicationNotFound
	}
	if _, taken := s.hosts[host]; taken {
		return tenancy.ApplicationHost{}, tenancy.ErrHostTaken
	}
	row := tenancy.ApplicationHost{Host: host, AppID: appID, PoolID: pool, CreatedAt: s.now()}
	s.hosts[host] = row

	return row, nil
}

// RemoveHost implements tenancy.HostWriter.
func (s *Store) RemoveHost(ctx context.Context, host string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	row, ok := s.hosts[host]
	if !ok || row.PoolID != pool {
		return tenancy.ErrHostNotFound
	}
	delete(s.hosts, host)

	return nil
}

// ListApplicationHosts implements tenancy.HostReader.
func (s *Store) ListApplicationHosts(ctx context.Context, appID string) ([]tenancy.ApplicationHost, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []tenancy.ApplicationHost
	for _, row := range s.hosts {
		if row.AppID == appID && row.PoolID == pool {
			out = append(out, row)
		}
	}
	slices.SortFunc(out, func(a, b tenancy.ApplicationHost) int { return compare(a.Host, b.Host) })

	return out, nil
}

// ResolveHost implements tenancy.HostReader. It takes no pool, like the edge's lookup.
func (s *Store) ResolveHost(_ context.Context, host string) (tenancy.ApplicationHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row, ok := s.hosts[host]
	if !ok {
		return tenancy.ApplicationHost{}, tenancy.ErrHostNotFound
	}

	return row, nil
}

// ListHosts implements tenancy.HostReader.
func (s *Store) ListHosts(_ context.Context, page tenancy.Page) ([]tenancy.ApplicationHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	all := make([]tenancy.ApplicationHost, 0, len(s.hosts))
	for _, row := range s.hosts {
		if page.After == "" || row.Host > page.After {
			all = append(all, row)
		}
	}
	slices.SortFunc(all, func(a, b tenancy.ApplicationHost) int { return compare(a.Host, b.Host) })
	if page.Limit > 0 && len(all) > page.Limit {
		all = all[:page.Limit]
	}

	return all, nil
}

// compare orders two strings for slices.SortFunc.
func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}

	return 0
}
