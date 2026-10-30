package org

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// rootPoolName and rootAppName are the display names of the rows EnsureRoot creates.
	rootPoolName = "Root"
	rootAppName  = "Root console"
)

// EnsureRoot seeds the root tenant's pool and its protected administration application, and names
// the pool on the tenant as both its admin pool and its default pool (ADR 0009, decision 4). It is
// idempotent and safe to run from several processes at once: the rows are identified by what the
// root tenant already holds, then by their derived code (TenantAdminPoolCode and TenantConsoleCode
// of RootCode), and the process that loses a creation race adopts the winner's row. No fixed id is
// involved beyond RootTenantID.
//
// A root tenant that already names a pool, or already holds a root application, keeps them:
// a deployment migrated from identity-service's EnsureSystem is adopted, not duplicated. A seeded
// code held by a row of another tenant is ErrRootCodeConflict. It is platform work.
func (s *Service) EnsureRoot(ctx context.Context) (Root, error) {
	if err := requirePlatform(ctx); err != nil {
		return Root{}, err
	}
	tenants, err := s.tenants()
	if err != nil {
		return Root{}, err
	}
	namer, ok := s.repo.(TenantPoolNamer)
	if !ok {
		return Root{}, ErrNotSupported
	}
	tenant, err := tenants.GetTenant(ctx, RootTenantID)
	if err != nil {
		return Root{}, fmt.Errorf("org: ensure root: %w", err)
	}

	pool, err := s.rootPool(ctx, tenant)
	if err != nil {
		return Root{}, err
	}
	if tenant.AdminPoolID == "" {
		if tenant, pool, err = s.nameRootPool(ctx, namer, pool); err != nil {
			return Root{}, err
		}
	}

	app, err := s.rootApp(scope.WithPool(ctx, pool.ID), pool)
	if err != nil {
		return Root{}, err
	}

	return Root{Tenant: tenant, Pool: pool, App: app}, nil
}

// rootPool returns the pool the root tenant names, or the one with the derived code, creating it
// when neither exists.
func (s *Service) rootPool(ctx context.Context, tenant Tenant) (Pool, error) {
	if tenant.AdminPoolID != "" {
		pool, err := s.GetPool(ctx, tenant.AdminPoolID)
		if err != nil {
			return Pool{}, fmt.Errorf("org: ensure root: %w", err)
		}

		return pool, nil
	}
	code := TenantAdminPoolCode(RootCode)
	pool, err := s.repo.GetPoolByCode(ctx, code)
	if errors.Is(err, ErrPoolNotFound) {
		pool, err = s.repo.CreatePool(ctx, Pool{
			ID: uuid.NewV7().String(), Code: code, Name: rootPoolName, TenantID: RootTenantID,
		})
		if errors.Is(err, ErrPoolCodeTaken) {
			// Lost the race: the winner's row is the root pool.
			pool, err = s.repo.GetPoolByCode(ctx, code)
		}
	}
	if err != nil {
		return Pool{}, fmt.Errorf("org: ensure root: root pool: %w", err)
	}
	if pool.TenantID != RootTenantID {
		return Pool{}, fmt.Errorf("%w: pool %q", ErrRootCodeConflict, code)
	}

	return pool, nil
}

// rootApp returns the root application of the pool on ctx, creating it when the pool has none.
func (s *Service) rootApp(ctx context.Context, pool Pool) (Application, error) {
	for after := ""; ; {
		page, err := s.repo.ListApplications(ctx, Page{After: after, Limit: maxPageLimit})
		if err != nil {
			return Application{}, fmt.Errorf("org: ensure root: list applications: %w", err)
		}
		for _, app := range page {
			if app.IsRoot {
				return app, nil
			}
		}
		if len(page) < maxPageLimit {
			break
		}
		after = page[len(page)-1].ID
	}

	code := TenantConsoleCode(RootCode)
	app, err := s.CreateApplication(ctx, Application{Code: code, Name: rootAppName, PoolID: pool.ID, IsRoot: true})
	if errors.Is(err, ErrApplicationCodeTaken) {
		// Lost the race: the winner's row is the root application.
		app, err = s.repo.GetApplicationByCode(ctx, code)
		if err == nil && (!app.IsRoot || app.PoolID != pool.ID) {
			return Application{}, fmt.Errorf("%w: application %q", ErrRootCodeConflict, code)
		}
	}
	if err != nil {
		return Application{}, fmt.Errorf("org: ensure root: root application: %w", err)
	}

	return app, nil
}

// nameRootPool names pool on the root tenant and returns the tenant as it is afterwards with its
// pool: another process may have named a pool first, and then that one is the root pool.
func (s *Service) nameRootPool(ctx context.Context, namer TenantPoolNamer, pool Pool) (Tenant, Pool, error) {
	if err := namer.NameTenantPools(ctx, RootTenantID, pool.ID, pool.ID); err != nil {
		return Tenant{}, Pool{}, fmt.Errorf("org: ensure root: name the root pool: %w", err)
	}
	tenant, err := s.GetTenant(ctx, RootTenantID)
	if err != nil {
		return Tenant{}, Pool{}, fmt.Errorf("org: ensure root: %w", err)
	}
	if tenant.AdminPoolID != pool.ID {
		if pool, err = s.GetPool(ctx, tenant.AdminPoolID); err != nil {
			return Tenant{}, Pool{}, fmt.Errorf("org: ensure root: %w", err)
		}
	}

	return tenant, pool, nil
}
