package postgres

const (
	// sqlstateTenantQuota is what the quota triggers of migration 050 raise when a tenant is at its
	// ceiling. The store answers it as org.ErrTenantQuotaExceeded, the same sentinel the service's
	// check returns.
	sqlstateTenantQuota = "IDQ01"
	// sqlstateRootApplication is what the applications root guard of migration 051 raises when a
	// root application names a pool of another tenant.
	sqlstateRootApplication = "IDR01"
)
