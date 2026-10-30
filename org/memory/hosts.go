package memory

import (
	"context"
	"slices"

	"github.com/ralvarezdev/identity/v2/org"
)

// AddHost implements org.HostWriter with the Postgres store's rules: only a live
// application of the pool on the context can be named, and a host is unique across pools.
func (s *Store) AddHost(ctx context.Context, appID, host string) (org.ApplicationHost, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return org.ApplicationHost{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, ok := s.apps[appID]
	if !ok || app.deleted || app.app.PoolID != pool {
		return org.ApplicationHost{}, org.ErrApplicationNotFound
	}
	if _, taken := s.hosts[host]; taken {
		return org.ApplicationHost{}, org.ErrHostTaken
	}
	row := org.ApplicationHost{Host: host, AppID: appID, PoolID: pool, CreatedAt: s.now()}
	s.hosts[host] = row

	return row, nil
}

// RemoveHost implements org.HostWriter.
func (s *Store) RemoveHost(ctx context.Context, host string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	row, ok := s.hosts[host]
	if !ok || row.PoolID != pool {
		return org.ErrHostNotFound
	}
	delete(s.hosts, host)

	return nil
}

// ListApplicationHosts implements org.HostReader.
func (s *Store) ListApplicationHosts(ctx context.Context, appID string) ([]org.ApplicationHost, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []org.ApplicationHost
	for _, row := range s.hosts {
		if row.AppID == appID && row.PoolID == pool {
			out = append(out, row)
		}
	}
	slices.SortFunc(out, func(a, b org.ApplicationHost) int { return compare(a.Host, b.Host) })

	return out, nil
}

// ResolveHost implements org.HostReader. It takes no pool, like the edge's lookup.
func (s *Store) ResolveHost(_ context.Context, host string) (org.ApplicationHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row, ok := s.hosts[host]
	if !ok {
		return org.ApplicationHost{}, org.ErrHostNotFound
	}

	return row, nil
}

// ListHosts implements org.HostReader.
func (s *Store) ListHosts(_ context.Context, page org.Page) ([]org.ApplicationHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	all := make([]org.ApplicationHost, 0, len(s.hosts))
	for _, row := range s.hosts {
		if page.After == "" || row.Host > page.After {
			all = append(all, row)
		}
	}
	slices.SortFunc(all, func(a, b org.ApplicationHost) int { return compare(a.Host, b.Host) })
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
