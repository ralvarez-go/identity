package postgres

// sqlstateTenantQuota is what the quota triggers of migration 050 raise when a tenant is at its
// ceiling. The store answers it as org.ErrTenantQuotaExceeded, the same sentinel the service's
// check returns.
const sqlstateTenantQuota = "IDQ01"
