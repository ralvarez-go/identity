package org

import (
	"context"
	"fmt"
	"strings"
)

const (
	// adminPoolSuffix, defaultPoolSuffix and consoleAppSuffix are appended to a tenant's code to
	// name the two pools every tenant is born with and the console application of its admin pool.
	adminPoolSuffix   = "-admin"
	defaultPoolSuffix = "-default"
	consoleAppSuffix  = "-console"
	// maxTenantCodeLength leaves room for the longest derived suffix, so a tenant code always
	// produces a valid pool and application code (codePattern allows 63 characters).
	maxTenantCodeLength = 63 - len(defaultPoolSuffix)
)

// GetTenant returns a tenant by id, or ErrTenantNotFound.
func (s *Service) GetTenant(ctx context.Context, id string) (Tenant, error) {
	tenants, err := s.tenants()
	if err != nil {
		return Tenant{}, err
	}
	tenant, err := tenants.GetTenant(ctx, id)
	if err != nil {
		return Tenant{}, fmt.Errorf("org: get tenant: %w", err)
	}

	return tenant, nil
}

// GetTenantByCode returns a tenant by its code, or ErrTenantNotFound.
func (s *Service) GetTenantByCode(ctx context.Context, code string) (Tenant, error) {
	tenants, err := s.tenants()
	if err != nil {
		return Tenant{}, err
	}
	tenant, err := tenants.GetTenantByCode(ctx, code)
	if err != nil {
		return Tenant{}, fmt.Errorf("org: get tenant by code: %w", err)
	}

	return tenant, nil
}

// ListTenants returns one page of tenants and the cursor for the next one (empty on the last
// page). It crosses tenants, so it is platform work.
func (s *Service) ListTenants(
	ctx context.Context, page Page,
) (tenants []Tenant, next string, err error) {
	store, err := s.tenants()
	if err != nil {
		return nil, "", err
	}
	limit := clamp(page.Limit)

	rows, err := store.ListTenants(ctx, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("org: list tenants: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		next = rows[len(rows)-1].ID
	}

	return rows, next, nil
}

// ValidateTenantCode checks a tenant code: it must match the pool code shape and leave room for
// the suffixes of its derived codes.
func ValidateTenantCode(code string) error {
	if err := validateCode(code); err != nil {
		return err
	}
	if len(code) > maxTenantCodeLength {
		return ErrInvalidCode
	}

	return nil
}

// tenants returns the repository's tenant capability, or ErrNotSupported.
//
//nolint:ireturn // the optional capability is an interface by design
func (s *Service) tenants() (TenantReader, error) {
	tenants, ok := s.repo.(TenantReader)
	if !ok {
		return nil, ErrNotSupported
	}

	return tenants, nil
}

// validateCode checks the shape of a pool, application or tenant code.
func validateCode(code string) error {
	if !codePattern.MatchString(code) {
		return ErrInvalidCode
	}

	return nil
}

// normalizeName returns name without its surrounding whitespace, or ErrInvalidName when it is blank.
func normalizeName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", ErrInvalidName
	}

	return trimmed, nil
}
