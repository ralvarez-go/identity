package postgres

import (
	"fmt"
	"math"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgtype"
	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/org"
	tdb "go.ralva.dev/identity/v3/org/postgres/db"
)

// tenantRow is the column set every tenant query returns. It is a struct, not eight arguments,
// because the two pool ids and the two ceilings share a type and could be swapped in silence.
type tenantRow struct {
	CreatedAt       pgtype.Timestamptz
	ID              string
	Code            string
	Name            string
	MaxPools        int32
	MaxApplications int32
	AdminPoolID     pgtype.UUID
	DefaultPoolID   pgtype.UUID
}

// pageLimit clamps a pagination limit to Postgres' non-negative int4 range.
func pageLimit(limit int) int32 {
	return int32(min(max(limit, 0), math.MaxInt32))
}

// checkedInt32 narrows n to Postgres' int4 column width, refusing values that overflow.
func checkedInt32(n int, field string) (int32, error) {
	if n < math.MinInt32 || n > math.MaxInt32 {
		return 0, fmt.Errorf("postgres: %s %d out of int32 range", field, n)
	}
	return int32(n), nil
}

// toPool maps the generated columns onto the domain model.
func toPool(
	id, code, name, tenantID string, created, suspendedAt pgtype.Timestamptz, suspendedReason pgtype.Text,
) org.Pool {
	return org.Pool{
		ID: id, Code: code, Name: name, TenantID: tenantID, CreatedAt: timeOf(created),
		SuspendedAt: postgres.TimePtr(suspendedAt), SuspendedReason: suspendedReason.String,
	}
}

// toApplication maps the generated columns onto the domain model.
func toApplication(
	id, code, name string, description pgtype.Text, poolID string,
	requireMembership, isSystem bool, created pgtype.Timestamptz,
) org.Application {
	return org.Application{
		ID:                id,
		Code:              code,
		Name:              name,
		Description:       description.String,
		PoolID:            poolID,
		RequireMembership: requireMembership,
		IsRoot:            isSystem,
		CreatedAt:         timeOf(created),
	}
}

// toHost maps the generated columns onto the domain model.
func toHost(host, appID, poolID string, created pgtype.Timestamptz) org.ApplicationHost {
	return org.ApplicationHost{Host: host, AppID: appID, PoolID: poolID, CreatedAt: timeOf(created)}
}

// toMembership maps the generated columns onto the domain model.
func toMembership(userID, appID, status, grantedBy string, grantedAt pgtype.Timestamptz) org.Membership {
	return org.Membership{
		UserID:    userID,
		AppID:     appID,
		Status:    org.MembershipStatus(status),
		GrantedBy: grantedBy,
		GrantedAt: timeOf(grantedAt),
	}
}

// timeOf returns the UTC time of a timestamptz.
func timeOf(t pgtype.Timestamptz) time.Time {
	return t.Time.UTC()
}

// toApproval maps the generated columns onto the domain request.
func toApproval(row tdb.PoolSettingApproval) org.Approval {
	var target string
	if row.TargetID.Valid {
		target = uuid.UUID(row.TargetID.Bytes).String()
	}

	return org.Approval{
		ID:                row.ID,
		PoolID:            row.PoolID,
		Operation:         org.ApprovalOperation(row.Operation),
		TargetID:          target,
		FromValue:         row.FromValue,
		ToValue:           row.ToValue,
		RequestedBy:       row.RequestedBy,
		RequiredApprovals: int(row.RequiredApprovals),
		Status:            org.ApprovalStatus(row.Status),
		CreatedAt:         row.CreatedAt.Time,
		ExpiresAt:         row.ExpiresAt.Time,
		DecidedAt:         postgres.TimePtr(row.DecidedAt),
	}
}

// toTenant maps the generated columns onto the domain model.
func toTenant(row tenantRow) org.Tenant {
	return org.Tenant{
		ID: row.ID, Code: row.Code, Name: row.Name,
		AdminPoolID: postgres.UUIDString(row.AdminPoolID), DefaultPoolID: postgres.UUIDString(row.DefaultPoolID),
		MaxPools: int(row.MaxPools), MaxApplications: int(row.MaxApplications),
		CreatedAt: timeOf(row.CreatedAt),
	}
}
