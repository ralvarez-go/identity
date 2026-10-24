// Package postgres implements all Postgres-backed auth store ports in a single
// Store type: AccessTokenStore, RefreshTokenStore, OTTStore, BackupCodeStore,
// RoleStore, UserRoleStore, PermissionStore, and CredentialStore.
//
// A single *Store value satisfies all eight interfaces; wire it once in main
// and pass the same pointer wherever each interface is required (spec §7).
// SQL is executed via sqlc-generated code in the db/ subdirectory.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// Store also implements the optional pool-wide session surface.
var _ auth.PoolSessionStore = (*Store)(nil)

// Store also implements the optional access-token owner lookup Logout scopes by pool with.
var _ auth.AccessTokenOwnerFinder = (*Store)(nil)

// Store implements AccessTokenStore, RefreshTokenStore, OTTStore,
// BackupCodeStore, RoleStore, UserRoleStore, PermissionStore, and
// CredentialStore backed by PostgreSQL. A single *Store pointer satisfies all
// eight interfaces.
type Store struct {
	q    *adb.Queries
	pool *pgxpool.Pool
}

// NewStore constructs a Store. pool must be configured with the identity_svc
// Postgres role that has grants on all identity tables (spec §8).
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{q: adb.New(pool), pool: pool}
}

// SaveAccessToken implements auth.AccessTokenStore.
func (s *Store) SaveAccessToken(ctx context.Context, t auth.AccessToken) error {
	if err := s.q.SaveAccessToken(ctx, adb.SaveAccessTokenParams{
		ID:        t.ID,
		UserID:    t.UserID,
		Hash:      t.Hash,
		ExpiresAt: pgkit.Timestamptz(t.ExpiresAt),
	}); err != nil {
		return fmt.Errorf("postgres: save access token: %w", err)
	}
	return nil
}

// IsAccessTokenActive implements auth.AccessTokenStore.
func (s *Store) IsAccessTokenActive(ctx context.Context, id string) (bool, error) {
	active, err := s.q.IsAccessTokenActive(ctx, id)
	if err != nil {
		return false, fmt.Errorf("postgres: is active access token: %w", err)
	}
	return active, nil
}

// FindAccessTokenOwner implements auth.AccessTokenOwnerFinder.
func (s *Store) FindAccessTokenOwner(ctx context.Context, id string) (string, error) {
	owner, err := s.q.FindAccessTokenOwner(ctx, id)
	if err != nil {
		return "", pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: find access token owner")
	}
	return owner, nil
}

// RevokeAccessToken implements auth.AccessTokenStore.
func (s *Store) RevokeAccessToken(ctx context.Context, id string) error {
	if err := s.q.RevokeAccessToken(ctx, id); err != nil {
		return fmt.Errorf("postgres: revoke access token: %w", err)
	}
	return nil
}

// RevokeAllAccessTokens implements auth.AccessTokenStore.
func (s *Store) RevokeAllAccessTokens(ctx context.Context, userID string) error {
	if err := s.q.RevokeAllAccessTokens(ctx, userID); err != nil {
		return fmt.Errorf("postgres: revoke all access tokens: %w", err)
	}
	return nil
}

// SaveRefreshToken implements auth.RefreshTokenStore.
func (s *Store) SaveRefreshToken(ctx context.Context, t auth.RefreshToken) error {
	if err := s.q.SaveRefreshToken(ctx, adb.SaveRefreshTokenParams{
		ID:               t.ID,
		UserID:           t.UserID,
		RotatedFromID:    pgkit.OptUUID(t.RotatedFromID),
		Hash:             t.Hash,
		UserAgent:        t.UserAgent,
		Ip:               t.IP,
		CreatedAt:        pgkit.Timestamptz(t.CreatedAt),
		ExpiresAt:        pgkit.Timestamptz(t.ExpiresAt),
		SessionStartedAt: optTime(t.SessionStartedAt),
	}); err != nil {
		return fmt.Errorf("postgres: save refresh token: %w", err)
	}
	return nil
}

// FindRefreshTokenByHash implements auth.RefreshTokenStore.
func (s *Store) FindRefreshTokenByHash(ctx context.Context, hash string) (auth.RefreshToken, error) {
	row, err := s.q.FindRefreshTokenByHash(ctx, hash)
	if err != nil {
		return auth.RefreshToken{}, pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: find refresh token")
	}
	return auth.RefreshToken{
		ID:            row.ID,
		UserID:        row.UserID,
		RotatedFromID: nullUUIDToStr(row.RotatedFromID),
		Hash:          row.Hash,
		UserAgent:     row.UserAgent,
		IP:            row.Ip,
		CreatedAt:     row.CreatedAt.Time,
		ExpiresAt:     row.ExpiresAt.Time,
		RevokedAt:     pgkit.TimePtr(row.RevokedAt),

		SessionStartedAt: row.SessionStartedAt.Time,
		Rotated:          row.Rotated,
	}, nil
}

// optTime maps the zero time to SQL NULL.
func optTime(t time.Time) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return pgkit.Timestamptz(t)
}

// RevokeRefreshToken implements auth.RefreshTokenStore.
func (s *Store) RevokeRefreshToken(ctx context.Context, id string) error {
	if err := s.q.RevokeRefreshToken(ctx, id); err != nil {
		return fmt.Errorf("postgres: revoke refresh token: %w", err)
	}
	return nil
}

// RevokeAllRefreshTokens implements auth.RefreshTokenStore.
func (s *Store) RevokeAllRefreshTokens(ctx context.Context, userID string) error {
	if err := s.q.RevokeAllRefreshTokens(ctx, userID); err != nil {
		return fmt.Errorf("postgres: revoke all refresh tokens: %w", err)
	}
	return nil
}

// ListSessionsByUser implements auth.RefreshTokenStore.
func (s *Store) ListSessionsByUser(ctx context.Context, userID string) ([]auth.Session, error) {
	rows, err := s.q.ListSessionsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list sessions: %w", err)
	}
	sessions := make([]auth.Session, len(rows))
	for i, r := range rows {
		sessions[i] = auth.Session{
			ID:         r.ID,
			UserAgent:  r.UserAgent,
			IP:         r.Ip,
			CreatedAt:  r.CreatedAt.Time,
			LastUsedAt: r.LastUsedAt.Time,
		}
	}
	return sessions, nil
}

// RotateRefreshToken implements auth.RefreshTokenStore.
// The rotation is performed atomically by a CTE that UPDATE-revokes the old
// token and INSERT-inserts the new one WHERE the old token exists. Zero rows
// affected means the old token was already revoked, indicating token reuse.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash string, newToken auth.RefreshToken) error {
	tag, err := s.q.RotateRefreshToken(ctx, adb.RotateRefreshTokenParams{
		OldHash:          oldHash,
		ID:               newToken.ID,
		UserID:           newToken.UserID,
		RotatedFromID:    pgkit.OptUUID(newToken.RotatedFromID),
		Hash:             newToken.Hash,
		UserAgent:        newToken.UserAgent,
		Ip:               newToken.IP,
		CreatedAt:        pgkit.Timestamptz(newToken.CreatedAt),
		ExpiresAt:        pgkit.Timestamptz(newToken.ExpiresAt),
		SessionStartedAt: optTime(newToken.SessionStartedAt),
	})
	if err != nil {
		return fmt.Errorf("postgres: rotate refresh token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrTokenReuse
	}
	return nil
}

// SaveOTT implements auth.OTTStore.
func (s *Store) SaveOTT(ctx context.Context, t auth.OneTimeToken) error {
	if err := s.q.SaveOTT(ctx, adb.SaveOTTParams{
		ID:        t.ID,
		UserID:    t.UserID,
		Kind:      t.Kind,
		Hash:      t.Hash,
		ExpiresAt: pgkit.Timestamptz(t.ExpiresAt),
	}); err != nil {
		return fmt.Errorf("postgres: save OTT: %w", err)
	}
	return nil
}

// FindOTTByHash implements auth.OTTStore.
func (s *Store) FindOTTByHash(ctx context.Context, hash string, kind auth.OTTKind) (auth.OneTimeToken, error) {
	row, err := s.q.FindOTTByHash(ctx, adb.FindOTTByHashParams{Hash: hash, Kind: kind})
	if err != nil {
		return auth.OneTimeToken{}, pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: find OTT")
	}
	return auth.OneTimeToken{
		ID:        row.ID,
		UserID:    row.UserID,
		Kind:      row.Kind,
		Hash:      row.Hash,
		ExpiresAt: row.ExpiresAt.Time,
		UsedAt:    pgkit.TimePtr(row.UsedAt),
	}, nil
}

// MarkOTTUsed implements auth.OTTStore.
func (s *Store) MarkOTTUsed(ctx context.Context, id string) error {
	n, err := s.q.MarkOTTUsed(ctx, id)
	if err != nil {
		return fmt.Errorf("postgres: mark OTT used: %w", err)
	}
	if n == 0 {
		return auth.ErrTokenUsed
	}
	return nil
}

// RevokeOTTsByUser implements auth.OTTRevoker: it marks every unused one-time
// token of userID and kind as used.
func (s *Store) RevokeOTTsByUser(ctx context.Context, userID string, kind auth.OTTKind) error {
	if err := s.q.RevokeOTTsByUser(ctx, adb.RevokeOTTsByUserParams{UserID: userID, Kind: kind}); err != nil {
		return fmt.Errorf("postgres: revoke OTTs by user: %w", err)
	}
	return nil
}

// CountUsersWithRole returns how many ACTIVE (status active, not soft-deleted)
// users hold roleID. It satisfies identity.RoleMemberCounter.
func (s *Store) CountUsersWithRole(ctx context.Context, roleID string) (int, error) {
	n, err := s.q.CountUsersWithRole(ctx, roleID)
	if err != nil {
		return 0, fmt.Errorf("postgres: count users with role: %w", err)
	}
	return int(n), nil
}

// SaveBackupCodes implements auth.BackupCodeStore. Any existing codes for the
// user are deleted and each hash is inserted as a separate row, all within a
// single transaction; a UUID v7 primary key is generated per row in Go.
func (s *Store) SaveBackupCodes(ctx context.Context, userID string, hashes []string) error {
	return pgkit.RunInTx(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.DeleteBackupCodesForUser(ctx, userID); err != nil {
			return fmt.Errorf("postgres: clear old backup codes: %w", err)
		}
		for _, hash := range hashes {
			id := uuid.NewV7()
			if err := q.InsertBackupCode(ctx, adb.InsertBackupCodeParams{
				ID: id.String(), UserID: userID, Hash: hash,
			}); err != nil {
				return fmt.Errorf("postgres: insert backup code: %w", err)
			}
		}
		return nil
	})
}

// FindBackupCodeByHash implements auth.BackupCodeStore.
func (s *Store) FindBackupCodeByHash(ctx context.Context, userID, hash string) (auth.BackupCode, error) {
	row, err := s.q.FindBackupCodeByHash(ctx, adb.FindBackupCodeByHashParams{UserID: userID, Hash: hash})
	if err != nil {
		return auth.BackupCode{}, pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: find backup code")
	}
	return auth.BackupCode{
		ID:     row.ID,
		UserID: row.UserID,
		Hash:   row.Hash,
		UsedAt: pgkit.TimePtr(row.UsedAt),
	}, nil
}

// MarkBackupCodeUsed implements auth.BackupCodeStore.
func (s *Store) MarkBackupCodeUsed(ctx context.Context, id string) error {
	n, err := s.q.MarkBackupCodeUsed(ctx, id)
	if err != nil {
		return fmt.Errorf("postgres: mark backup code used: %w", err)
	}
	if n == 0 {
		return auth.ErrBackupCodeInvalid
	}
	return nil
}

// DeleteAllBackupCodes implements auth.BackupCodeStore.
func (s *Store) DeleteAllBackupCodes(ctx context.Context, userID string) error {
	if err := s.q.DeleteBackupCodesForUser(ctx, userID); err != nil {
		return fmt.Errorf("postgres: delete backup codes: %w", err)
	}
	return nil
}

// CreateRole implements auth.RoleStore.
func (s *Store) CreateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	now := time.Now()
	row, err := s.q.CreateRole(ctx, adb.CreateRoleParams{
		ID:          r.ID,
		Code:        r.Code,
		Name:        r.Name,
		Description: pgkit.OptText(r.Description),
		CreatedAt:   pgkit.Timestamptz(now),
		UpdatedAt:   pgkit.Timestamptz(now),
		AppID:       scope.ApplicationID(ctx),
	})
	if err != nil {
		if pgerr.IsUniqueViolation(err) {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
		return auth.Role{}, fmt.Errorf("postgres: create role: %w", err)
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// GetRoleByID implements auth.RoleStore.
func (s *Store) GetRoleByID(ctx context.Context, id string) (auth.Role, error) {
	row, err := s.q.GetRoleByID(ctx, adb.GetRoleByIDParams{ID: id, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return auth.Role{}, pgkit.MapNoRows(err, auth.ErrRoleNotFound, "postgres: get role by id")
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// GetRoleByCode implements auth.RoleStore.
func (s *Store) GetRoleByCode(ctx context.Context, code string) (auth.Role, error) {
	row, err := s.q.GetRoleByCode(ctx, adb.GetRoleByCodeParams{Code: code, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return auth.Role{}, pgkit.MapNoRows(err, auth.ErrRoleNotFound, "postgres: get role by code")
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// ListRoles implements auth.RoleStore.
func (s *Store) ListRoles(ctx context.Context) ([]auth.Role, error) {
	rows, err := s.q.ListRoles(ctx, scope.ApplicationID(ctx))
	if err != nil {
		return nil, fmt.Errorf("postgres: list roles: %w", err)
	}
	roles := make([]auth.Role, len(rows))
	for i, r := range rows {
		roles[i] = rowToRole(r.ID, r.Code, r.Name, r.Description)
	}
	return roles, nil
}

// UpdateRole implements auth.RoleStore.
func (s *Store) UpdateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	row, err := s.q.UpdateRole(ctx, adb.UpdateRoleParams{
		ID:          r.ID,
		Code:        r.Code,
		Name:        r.Name,
		Description: pgkit.OptText(r.Description),
		AppID:       scope.ApplicationID(ctx),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		if pgerr.IsUniqueViolation(err) {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
		return auth.Role{}, fmt.Errorf("postgres: update role: %w", err)
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// DeleteRole implements auth.RoleStore.
func (s *Store) DeleteRole(ctx context.Context, id, deletedBy string) error {
	parsed, err := uuid.Parse(deletedBy)
	if err != nil {
		return fmt.Errorf("postgres: invalid deletedBy uuid: %w", err)
	}
	n, err := s.q.DeleteRole(ctx, adb.DeleteRoleParams{
		ID:        id,
		DeletedBy: pgkit.UUIDOf(parsed),
		AppID:     scope.ApplicationID(ctx),
	})
	if err != nil {
		return fmt.Errorf("postgres: delete role: %w", err)
	}
	if n == 0 {
		return auth.ErrRoleNotFound
	}
	return nil
}

// AssignRoleToUser implements auth.UserRoleStore.
func (s *Store) AssignRoleToUser(ctx context.Context, userID, roleID, grantedBy string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if err := s.q.AssignRoleToUser(ctx, adb.AssignRoleToUserParams{
		UserID:    userID,
		RoleID:    roleID,
		GrantedBy: grantedBy,
	}); err != nil {
		return fmt.Errorf("postgres: assign role to user: %w", err)
	}
	return nil
}

// RemoveRoleFromUser implements auth.UserRoleStore.
func (s *Store) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if err := s.q.RemoveRoleFromUser(ctx, adb.RemoveRoleFromUserParams{
		UserID: userID,
		RoleID: roleID,
	}); err != nil {
		return fmt.Errorf("postgres: remove role from user: %w", err)
	}
	return nil
}

// ListRolesForUser implements auth.UserRoleStore.
func (s *Store) ListRolesForUser(ctx context.Context, userID string) ([]auth.Role, error) {
	rows, err := s.q.ListRolesForUser(ctx, adb.ListRolesForUserParams{UserID: userID, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return nil, fmt.Errorf("postgres: list roles for user: %w", err)
	}
	roles := make([]auth.Role, len(rows))
	for i, r := range rows {
		roles[i] = rowToRole(r.ID, r.Code, r.Name, r.Description)
	}
	return roles, nil
}

// CreatePermission implements auth.PermissionStore.
func (s *Store) CreatePermission(ctx context.Context, p auth.Permission) (auth.Permission, error) {
	row, err := s.q.CreatePermission(ctx, adb.CreatePermissionParams{
		ID:          p.ID,
		Code:        p.Code,
		Description: pgkit.OptText(p.Description),
		AppID:       scope.ApplicationID(ctx),
	})
	if err != nil {
		if pgerr.IsUniqueViolation(err) {
			return auth.Permission{}, auth.ErrPermissionCodeTaken
		}
		return auth.Permission{}, fmt.Errorf("postgres: create permission: %w", err)
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: pgkit.TextPtr(row.Description)}, nil
}

// GetPermissionByID implements auth.PermissionStore.
func (s *Store) GetPermissionByID(ctx context.Context, id string) (auth.Permission, error) {
	row, err := s.q.GetPermissionByID(ctx, adb.GetPermissionByIDParams{ID: id, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return auth.Permission{}, pgkit.MapNoRows(err, auth.ErrPermissionNotFound, "postgres: get permission by id")
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: pgkit.TextPtr(row.Description)}, nil
}

// GetPermissionByCode implements auth.PermissionStore.
func (s *Store) GetPermissionByCode(ctx context.Context, code string) (auth.Permission, error) {
	row, err := s.q.GetPermissionByCode(ctx, adb.GetPermissionByCodeParams{Code: code, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return auth.Permission{}, pgkit.MapNoRows(err, auth.ErrPermissionNotFound, "postgres: get permission by code")
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: pgkit.TextPtr(row.Description)}, nil
}

// ListPermissions implements auth.PermissionStore.
func (s *Store) ListPermissions(ctx context.Context) ([]auth.Permission, error) {
	rows, err := s.q.ListPermissions(ctx, scope.ApplicationID(ctx))
	if err != nil {
		return nil, fmt.Errorf("postgres: list permissions: %w", err)
	}
	return rowsToPerms(rows), nil
}

// ListPermissionsForRole implements auth.PermissionStore.
func (s *Store) ListPermissionsForRole(ctx context.Context, roleID string) ([]auth.Permission, error) {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return nil, err
	}
	rows, err := s.q.ListPermissionsForRole(ctx, roleID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list permissions for role: %w", err)
	}
	return rowsToPerms(rows), nil
}

// GetPermissionsForUser implements auth.PermissionStore.
func (s *Store) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	codes, err := s.q.GetPermissionsForUser(
		ctx,
		adb.GetPermissionsForUserParams{UserID: userID, AppID: scope.ApplicationID(ctx)},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: get permissions for user: %w", err)
	}
	return codes, nil
}

// SetRolePermission implements auth.PermissionStore.
func (s *Store) SetRolePermission(ctx context.Context, roleID, permID string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if _, err := s.GetPermissionByID(ctx, permID); err != nil {
		return err
	}
	if err := s.q.SetRolePermission(ctx, adb.SetRolePermissionParams{
		RoleID:       roleID,
		PermissionID: permID,
	}); err != nil {
		return fmt.Errorf("postgres: set role permission: %w", err)
	}
	return nil
}

// RemoveRolePermission implements auth.PermissionStore.
func (s *Store) RemoveRolePermission(ctx context.Context, roleID, permID string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if _, err := s.GetPermissionByID(ctx, permID); err != nil {
		return err
	}
	if err := s.q.RemoveRolePermission(ctx, adb.RemoveRolePermissionParams{
		RoleID:       roleID,
		PermissionID: permID,
	}); err != nil {
		return fmt.Errorf("postgres: remove role permission: %w", err)
	}
	return nil
}

// SaveCredential implements auth.CredentialStore.
func (s *Store) SaveCredential(ctx context.Context, c auth.Credential) error {
	if err := s.q.SaveCredential(ctx, adb.SaveCredentialParams{
		ID:              c.ID,
		UserID:          c.UserID,
		PublicKey:       c.PublicKey,
		AttestationType: c.AttestationType,
		Transports:      joinTransports(c.Transports),
		SignCount:       int64(c.SignCount),
	}); err != nil {
		return fmt.Errorf("postgres: save credential: %w", err)
	}
	return nil
}

// FindCredentialsByUserID implements auth.CredentialStore.
func (s *Store) FindCredentialsByUserID(ctx context.Context, userID string) ([]auth.Credential, error) {
	rows, err := s.q.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: find credentials: %w", err)
	}
	credentials := make([]auth.Credential, len(rows))
	for i, r := range rows {
		credentials[i] = auth.Credential{
			ID:              r.ID,
			UserID:          r.UserID,
			PublicKey:       r.PublicKey,
			AttestationType: r.AttestationType,
			Transports:      splitTransports(r.Transports),
			SignCount:       uint32(r.SignCount),
			CreatedAt:       r.CreatedAt.Time,
		}
	}
	return credentials, nil
}

// UpdateCredentialSignCount implements auth.CredentialStore. The stored
// counter only moves forward: a lower or equal count is ignored (except that
// 0 over 0 is a no-op success, so authenticators without a counter keep
// working).
func (s *Store) UpdateCredentialSignCount(ctx context.Context, credentialID string, count uint32) error {
	if err := s.q.UpdateCredentialSignCount(ctx, adb.UpdateCredentialSignCountParams{
		ID:        credentialID,
		SignCount: int64(count),
	}); err != nil {
		return fmt.Errorf("postgres: update credential sign count: %w", err)
	}
	return nil
}

// DeleteCredential implements auth.CredentialStore.
func (s *Store) DeleteCredential(ctx context.Context, userID, credentialID string) error {
	if err := s.q.DeleteCredential(ctx, adb.DeleteCredentialParams{
		ID:     credentialID,
		UserID: userID,
	}); err != nil {
		return fmt.Errorf("postgres: delete credential: %w", err)
	}
	return nil
}

// joinTransports and splitTransports store []string as a comma-separated
// column, sidestepping sqlc/pgx array-type overrides for a single small,
// order-insensitive field.
func joinTransports(t []string) string {
	return strings.Join(t, ",")
}

func splitTransports(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func rowToRole(id, code, name string, description pgtype.Text) auth.Role {
	return auth.Role{ID: id, Code: code, Name: name, Description: pgkit.TextPtr(description)}
}

func rowsToPerms(rows []adb.Permission) []auth.Permission {
	perms := make([]auth.Permission, len(rows))
	for i, r := range rows {
		perms[i] = auth.Permission{ID: r.ID, Code: r.Code, Description: pgkit.TextPtr(r.Description)}
	}
	return perms
}

func nullUUIDToStr(u pgtype.UUID) *string {
	if !u.Valid {
		return nil
	}
	s := uuid.UUID(u.Bytes).String()
	return &s
}

// ListSessionsByPool implements auth.PoolSessionStore.
func (s *Store) ListSessionsByPool(
	ctx context.Context, poolID, afterID string, limit int,
) ([]auth.PoolSession, error) {
	rows, err := s.q.ListSessionsByPool(ctx, adb.ListSessionsByPoolParams{
		PoolID: poolID, AfterID: afterID, PageLimit: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list sessions by pool: %w", err)
	}
	out := make([]auth.PoolSession, len(rows))
	for i, r := range rows {
		out[i] = auth.PoolSession{
			ID: r.ID, UserAgent: r.UserAgent, IP: r.Ip, CreatedAt: r.CreatedAt.Time, LastUsedAt: r.LastUsedAt.Time,
			UserID: r.UserID,
			Email:  r.Email,
		}
	}
	return out, nil
}

// CountSessionsByPool implements auth.PoolSessionStore.
func (s *Store) CountSessionsByPool(ctx context.Context, poolID string) (int, error) {
	n, err := s.q.CountSessionsByPool(ctx, poolID)
	if err != nil {
		return 0, fmt.Errorf("postgres: count sessions by pool: %w", err)
	}
	return int(n), nil
}

// RevokeSessionInPool implements auth.PoolSessionStore.
func (s *Store) RevokeSessionInPool(ctx context.Context, poolID, sessionID string) (string, error) {
	userID, err := s.q.RevokeSessionInPool(ctx, adb.RevokeSessionInPoolParams{ID: sessionID, PoolID: poolID})
	if err != nil {
		return "", pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: revoke session in pool")
	}
	return userID, nil
}

// RevokeSessionsByPool implements auth.PoolSessionStore.
func (s *Store) RevokeSessionsByPool(ctx context.Context, poolID string) ([]string, error) {
	users, err := s.q.RevokeSessionsByPool(ctx, poolID)
	if err != nil {
		return nil, fmt.Errorf("postgres: revoke sessions by pool: %w", err)
	}
	return users, nil
}
