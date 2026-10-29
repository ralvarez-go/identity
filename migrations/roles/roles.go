// Package roles holds optional SQL that hardens a deployment's database roles.
// It is not applied by identity/migrate: the statements name roles only the
// deployment knows, so a caller renders them with the role names and runs them
// with whatever tool it applies its own grants with.
package roles

import (
	_ "embed" // the SQL is embedded
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed audit_append_only.sql
var auditAppendOnly string

// ErrRoleName is returned for an empty role name.
var ErrRoleName = errors.New("roles: empty role name")

// AuditAppendOnly returns the SQL that leaves appRole able to insert and read
// audit_events but not update, delete or truncate them, and gives platformRole
// full rights on the table (for pruning). The names are quoted as identifiers.
func AuditAppendOnly(appRole, platformRole string) (string, error) {
	if appRole == "" || platformRole == "" {
		return "", ErrRoleName
	}
	r := strings.NewReplacer(
		"{{app_role}}", pgx.Identifier{appRole}.Sanitize(),
		"{{platform_role}}", pgx.Identifier{platformRole}.Sanitize(),
	)

	return r.Replace(auditAppendOnly), nil
}
