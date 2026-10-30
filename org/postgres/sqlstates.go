package postgres

const (
	// sqlstateInsufficientPrivilege is what the guard triggers raise when a role is not a superuser
	// or does not have BYPASSRLS.
	sqlstateInsufficientPrivilege = "42501"
	// sqlstateTenantQuota is what the quota triggers of migration 050 raise when a tenant is at its
	// ceiling. The store answers it as org.ErrTenantQuotaExceeded, the same sentinel the service's
	// check returns.
	sqlstateTenantQuota = "IDQ01"
	// sqlstateRootApplication is what the applications root guard of migration 051 raises when a
	// root application names a pool of another tenant.
	sqlstateRootApplication = "IDR01"
	// sqlstateCrossTenantRepoint is what the applications pool guard of migration 052 raises when
	// an application moves to a pool of another tenant.
	sqlstateCrossTenantRepoint = "IDT01"
)
