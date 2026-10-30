package org

import (
	"context"
	"fmt"
	"strings"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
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
	// minPoolsPerTenant and minApplicationsPerTenant are the room a ceiling must leave for the
	// pools and the console application every tenant is born with.
	minPoolsPerTenant        = 2
	minApplicationsPerTenant = 1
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

// CreateTenant creates a tenant, its admin pool, its default pool and the console application of
// the admin pool in one transaction (ADR 0009). Code and name are validated, a zero ceiling takes
// the default, and a ceiling without room for the two pools and the console is ErrInvalidQuota.
// It is platform work.
func (s *Service) CreateTenant(ctx context.Context, tenant Tenant) (Tenant, error) {
	if err := requirePlatform(ctx); err != nil {
		return Tenant{}, err
	}
	writer, err := s.tenantWriter()
	if err != nil {
		return Tenant{}, err
	}
	if err := ValidateTenantCode(tenant.Code); err != nil {
		return Tenant{}, err
	}
	name, err := normalizeName(tenant.Name)
	if err != nil {
		return Tenant{}, err
	}
	tenant.Name = name
	if tenant.MaxPools == 0 {
		tenant.MaxPools = DefaultMaxPools
	}
	if tenant.MaxApplications == 0 {
		tenant.MaxApplications = DefaultMaxApplications
	}
	if tenant.MaxPools < minPoolsPerTenant || tenant.MaxApplications < minApplicationsPerTenant {
		return Tenant{}, ErrInvalidQuota
	}
	tenant.ID = uuid.NewV7().String()

	created, err := writer.CreateTenant(ctx, tenant)
	if err != nil {
		return Tenant{}, fmt.Errorf("org: create tenant: %w", err)
	}
	s.auditTenant(
		ctx, auditTenantCreate, created.ID, created.AdminPoolID, map[string]any{detailTenantCode: created.Code},
	)

	return created, nil
}

// DeleteTenant soft-deletes a tenant, its console application and its two pools. It reports
// ErrTenantNotFound for an unknown tenant, ErrRootTenantProtected for the root tenant and
// ErrTenantInUse while the tenant owns other pools or its two hold users or applications beyond
// the console. It is platform work.
func (s *Service) DeleteTenant(ctx context.Context, id, deletedBy string) error {
	if err := requirePlatform(ctx); err != nil {
		return err
	}
	writer, err := s.tenantWriter()
	if err != nil {
		return err
	}
	// Read the admin pool first: the row is gone once the deletion commits.
	tenant, readErr := s.GetTenant(ctx, id)
	if err = writer.DeleteTenant(ctx, id, deletedBy); err != nil {
		return fmt.Errorf("org: delete tenant: %w", err)
	}
	adminPool := ""
	if readErr == nil {
		adminPool = tenant.AdminPoolID
	}
	s.auditTenant(ctx, auditTenantDelete, id, adminPool, nil)

	return nil
}

// SetTenantQuotas sets a tenant's ceilings. Only the platform calls it: a tenant never changes its
// own ceiling, which is why the delegated-administration rule (narrow cheaply, widen with
// approvals) does not apply. A ceiling without room for the two pools and the console is
// ErrInvalidQuota.
func (s *Service) SetTenantQuotas(ctx context.Context, id string, maxPools, maxApplications int) error {
	if err := requirePlatform(ctx); err != nil {
		return err
	}
	writer, err := s.tenantWriter()
	if err != nil {
		return err
	}
	if maxPools < minPoolsPerTenant || maxApplications < minApplicationsPerTenant {
		return ErrInvalidQuota
	}
	adminPool := ""
	if tenant, readErr := s.GetTenant(ctx, id); readErr == nil {
		adminPool = tenant.AdminPoolID
	}
	if err = writer.SetTenantQuotas(ctx, id, maxPools, maxApplications); err != nil {
		return fmt.Errorf("org: set tenant quotas: %w", err)
	}
	s.auditTenant(ctx, auditTenantQuota, id, adminPool, map[string]any{
		detailMaxPools: maxPools, detailMaxApplications: maxApplications,
	})

	return nil
}

// SuspendTenant suspends every pool of a tenant: its users cannot sign in or refresh, and the
// credentials of each pool are revoked. When the repository can close them in one statement the
// suspension is all or nothing; otherwise it is written pool by pool and a failure leaves the pools
// it reached closed, for the caller to run it again. It is platform work, and the root tenant,
// which holds the operators who would lift the suspension, is ErrRootTenantProtected.
func (s *Service) SuspendTenant(ctx context.Context, id, reason string) error {
	if err := requirePlatform(ctx); err != nil {
		return err
	}
	if id == RootTenantID {
		return ErrRootTenantProtected
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ErrSuspensionReason
	}
	tenant, err := s.GetTenant(ctx, id)
	if err != nil {
		return err
	}
	if err := s.closeTenantPools(ctx, id, reason); err != nil {
		return err
	}
	s.auditTenant(ctx, auditTenantSuspend, id, tenant.AdminPoolID, map[string]any{detailReason: reason})

	return nil
}

// closeTenantPools suspends every live pool of the tenant: in one store call when the repository can,
// so the suspension is all or nothing, and pool by pool otherwise.
func (s *Service) closeTenantPools(ctx context.Context, id, reason string) error {
	if bulk, ok := s.repo.(TenantPoolSuspender); ok {
		return s.closeTenantPoolsBulk(ctx, bulk, id, reason)
	}

	return s.closeTenantPoolsOneByOne(ctx, id, reason)
}

// closeTenantPoolsBulk closes the pools with one store call and then cuts each pool's credentials.
func (s *Service) closeTenantPoolsBulk(
	ctx context.Context, bulk TenantPoolSuspender, id, reason string,
) error {
	ids, err := bulk.SuspendPoolsByTenant(ctx, id, reason)
	if err != nil {
		return fmt.Errorf("org: suspend tenant: %w", err)
	}
	for _, poolID := range ids {
		if err = s.afterPoolSuspended(ctx, poolID, reason); err != nil {
			return fmt.Errorf("org: suspend tenant: %w", err)
		}
	}

	return nil
}

// closeTenantPoolsOneByOne is the path of a repository without TenantPoolSuspender.
func (s *Service) closeTenantPoolsOneByOne(ctx context.Context, id, reason string) error {
	pools, err := s.allTenantPools(ctx, id)
	if err != nil {
		return err
	}
	for _, pool := range pools {
		if err = s.SuspendPool(scope.WithPool(ctx, pool.ID), pool.ID, reason); err != nil {
			return fmt.Errorf("org: suspend tenant: %w", err)
		}
	}

	return nil
}

// ResumeTenant lifts the suspension of every pool of a tenant. When the repository can lift them in
// one statement the resume is all or nothing; otherwise it is written pool by pool. Credentials
// revoked by the suspension stay revoked: users sign in again. It is platform work.
func (s *Service) ResumeTenant(ctx context.Context, id string) error {
	if err := requirePlatform(ctx); err != nil {
		return err
	}
	tenant, err := s.GetTenant(ctx, id)
	if err != nil {
		return err
	}
	if err := s.reopenTenantPools(ctx, id); err != nil {
		return err
	}
	s.auditTenant(ctx, auditTenantResume, id, tenant.AdminPoolID, nil)

	return nil
}

// reopenTenantPools resumes every live pool of the tenant: in one store call when the repository can,
// so the resume is all or nothing, and pool by pool otherwise.
func (s *Service) reopenTenantPools(ctx context.Context, id string) error {
	if bulk, ok := s.repo.(TenantPoolResumer); ok {
		return s.reopenTenantPoolsBulk(ctx, bulk, id)
	}

	return s.reopenTenantPoolsOneByOne(ctx, id)
}

// reopenTenantPoolsBulk lifts the suspension with one store call and leaves a pool.resume event per
// pool it reached.
func (s *Service) reopenTenantPoolsBulk(ctx context.Context, bulk TenantPoolResumer, id string) error {
	ids, err := bulk.ResumePoolsByTenant(ctx, id)
	if err != nil {
		return fmt.Errorf("org: resume tenant: %w", err)
	}
	for _, poolID := range ids {
		s.audit(ctx, auditPoolResume, poolID, "")
	}

	return nil
}

// reopenTenantPoolsOneByOne is the path of a repository without TenantPoolResumer.
func (s *Service) reopenTenantPoolsOneByOne(ctx context.Context, id string) error {
	pools, err := s.allTenantPools(ctx, id)
	if err != nil {
		return err
	}
	for _, pool := range pools {
		if err = s.ResumePool(scope.WithPool(ctx, pool.ID), pool.ID); err != nil {
			return fmt.Errorf("org: resume tenant: %w", err)
		}
	}

	return nil
}

// allTenantPools walks every page of a tenant's live pools.
func (s *Service) allTenantPools(ctx context.Context, tenantID string) ([]Pool, error) {
	reader, ok := s.repo.(TenantPoolReader)
	if !ok {
		return nil, ErrNotSupported
	}
	ctx = scope.WithTenant(ctx, tenantID)
	var all []Pool
	for after := ""; ; {
		page, pageErr := reader.ListPoolsByTenant(ctx, tenantID, Page{After: after, Limit: maxPageLimit})
		if pageErr != nil {
			return nil, fmt.Errorf("org: list tenant pools: %w", pageErr)
		}
		all = append(all, page...)
		if len(page) < maxPageLimit {
			return all, nil
		}
		after = page[len(page)-1].ID
	}
}

// TenantAdminPoolCode returns the code of the admin pool a tenant is created with.
func TenantAdminPoolCode(tenantCode string) string {
	return tenantCode + adminPoolSuffix
}

// TenantDefaultPoolCode returns the code of the default pool a tenant is created with.
func TenantDefaultPoolCode(tenantCode string) string {
	return tenantCode + defaultPoolSuffix
}

// TenantConsoleCode returns the code of the console application a tenant's admin pool is created
// with.
func TenantConsoleCode(tenantCode string) string {
	return tenantCode + consoleAppSuffix
}

// RenameTenant changes a tenant's name. A tenant may rename itself (the catalog grants
// tenant:update); the platform and the root tenant's operators may rename any tenant. A blank name
// is ErrInvalidName, an unknown tenant ErrTenantNotFound, and a context scoped to another tenant
// ErrTenantMismatch.
func (s *Service) RenameTenant(ctx context.Context, id, name string) error {
	if err := requireTenantAccess(ctx, id); err != nil {
		return err
	}
	renamer, ok := s.repo.(TenantRenamer)
	if !ok {
		return ErrNotSupported
	}
	normalized, err := normalizeName(name)
	if err != nil {
		return err
	}
	// The admin pool is where the audit event goes; read it before the rename.
	adminPool := ""
	if tenant, readErr := s.GetTenant(ctx, id); readErr == nil {
		adminPool = tenant.AdminPoolID
	}
	if err = renamer.RenameTenant(ctx, id, normalized); err != nil {
		return fmt.Errorf("org: rename tenant: %w", err)
	}
	s.auditTenantRename(ctx, id, adminPool, normalized)

	return nil
}

// requirePlatform refuses a call made in a tenant other than the root one: the tenant lifecycle and
// the ceilings are the platform's, and a tenant never changes its own (ADR 0009). A context with no
// tenant is the platform role's, and the root tenant is where the operators act.
func requirePlatform(ctx context.Context) error {
	if tenant := scope.Tenant(ctx); tenant != "" && tenant != RootTenantID {
		return ErrPlatformOnly
	}

	return nil
}

// requireTenantAccess refuses a call that names a tenant other than the one on the context. A
// context with no tenant is the platform's, the root tenant is the operators', and a tenant may act
// on itself, which is what the catalog's tenant:update is for.
func requireTenantAccess(ctx context.Context, id string) error {
	tenant := scope.Tenant(ctx)
	if tenant == "" || tenant == RootTenantID || tenant == id {
		return nil
	}

	return ErrTenantMismatch
}

// ValidateTenantCode checks a tenant code: it must match the pool code shape and leave room for
// the suffixes of its derived codes. A bad code is ErrInvalidTenantCode, which is also an
// ErrInvalidCode.
func ValidateTenantCode(code string) error {
	if validateCode(code) != nil || len(code) > maxTenantCodeLength {
		return ErrInvalidTenantCode
	}

	return nil
}

// tenants returns the repository's tenant read capability, or ErrNotSupported.
//
//nolint:ireturn // the optional capability is an interface by design
func (s *Service) tenants() (TenantReader, error) {
	tenants, ok := s.repo.(TenantReader)
	if !ok {
		return nil, ErrNotSupported
	}

	return tenants, nil
}

// tenantWriter returns the repository's tenant write capability, or ErrNotSupported.
//
//nolint:ireturn // the optional capability is an interface by design
func (s *Service) tenantWriter() (TenantWriter, error) {
	writer, ok := s.repo.(TenantWriter)
	if !ok {
		return nil, ErrNotSupported
	}

	return writer, nil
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
