package migrate

import (
	"embed"
	"fmt"
)

const (
	// AuditCodeShape is the audit of the pool and application codes that break the shape the Go
	// side enforces (audit/code_shape.sql): an empty result means a CHECK could be added.
	AuditCodeShape = "code_shape"
	// AuditTenantQuota is the audit of the live tenants whose live pools or applications already
	// pass their ceiling (audit/tenant_quota.sql): an empty result means no ceiling needs raising.
	AuditTenantQuota = "tenant_quota"
)

// auditFS carries the read-only audits a migration waits on: each one names the rows that would
// break the constraint, so a deployment runs it before the migration ships.
//
//go:embed audit/*.sql
var auditFS embed.FS

// AuditQuery returns the SQL of the named audit (AuditCodeShape or AuditTenantQuota). The query is
// read-only and must run as a superuser or a role with BYPASSRLS: under the policies it would see
// fewer rows and report a clean result it cannot see.
func AuditQuery(name string) (string, error) {
	switch name {
	case AuditCodeShape, AuditTenantQuota:
	default:
		return "", fmt.Errorf("audit %q: want %s or %s", name, AuditCodeShape, AuditTenantQuota)
	}
	query, err := auditFS.ReadFile("audit/" + name + ".sql")
	if err != nil {
		return "", fmt.Errorf("audit %q: %w", name, err)
	}

	return string(query), nil
}
