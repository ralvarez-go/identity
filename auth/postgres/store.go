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

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/auth"
	adb "github.com/ralvarezdev/identity/auth/postgres/db"
	ipg "github.com/ralvarezdev/identity/internal/pg"
)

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
		ExpiresAt: pgtype.Timestamptz{Time: t.ExpiresAt, Valid: true},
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
		ID:            t.ID,
		UserID:        t.UserID,
		RotatedFromID: uuidOrNull(t.RotatedFromID),
		Hash:          t.Hash,
		UserAgent:     t.UserAgent,
		Ip:            t.IP,
		CreatedAt:     pgtype.Timestamptz{Time: t.CreatedAt, Valid: true},
		ExpiresAt:     pgtype.Timestamptz{Time: t.ExpiresAt, Valid: true},
	}); err != nil {
		return fmt.Errorf("postgres: save refresh token: %w", err)
	}
	return nil
}

// FindRefreshTokenByHash implements auth.RefreshTokenStore.
func (s *Store) FindRefreshTokenByHash(ctx context.Context, hash string) (auth.RefreshToken, error) {
	row, err := s.q.FindRefreshTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.RefreshToken{}, auth.ErrNotFound
		}
		return auth.RefreshToken{}, fmt.Errorf("postgres: find refresh token: %w", err)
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
		RevokedAt:     tsToPtr(row.RevokedAt),
	}, nil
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
		OldHash:       oldHash,
		ID:            newToken.ID,
		UserID:        newToken.UserID,
		RotatedFromID: uuidOrNull(newToken.RotatedFromID),
		Hash:          newToken.Hash,
		UserAgent:     newToken.UserAgent,
		Ip:            newToken.IP,
		CreatedAt:     pgtype.Timestamptz{Time: newToken.CreatedAt, Valid: true},
		ExpiresAt:     pgtype.Timestamptz{Time: newToken.ExpiresAt, Valid: true},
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
		ExpiresAt: pgtype.Timestamptz{Time: t.ExpiresAt, Valid: true},
	}); err != nil {
		return fmt.Errorf("postgres: save OTT: %w", err)
	}
	return nil
}

// FindOTTByHash implements auth.OTTStore.
func (s *Store) FindOTTByHash(ctx context.Context, hash string, kind auth.OTTKind) (auth.OneTimeToken, error) {
	row, err := s.q.FindOTTByHash(ctx, adb.FindOTTByHashParams{Hash: hash, Kind: kind})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.OneTimeToken{}, auth.ErrNotFound
		}
		return auth.OneTimeToken{}, fmt.Errorf("postgres: find OTT: %w", err)
	}
	return auth.OneTimeToken{
		ID:        row.ID,
		UserID:    row.UserID,
		Kind:      row.Kind,
		Hash:      row.Hash,
		ExpiresAt: row.ExpiresAt.Time,
		UsedAt:    tsToPtr(row.UsedAt),
	}, nil
}

// MarkOTTUsed implements auth.OTTStore.
func (s *Store) MarkOTTUsed(ctx context.Context, id string) error {
	if err := s.q.MarkOTTUsed(ctx, id); err != nil {
		return fmt.Errorf("postgres: mark OTT used: %w", err)
	}
	return nil
}

// SaveBackupCodes implements auth.BackupCodeStore. Each hash is inserted as a
// separate row within a single transaction; a UUID v7 primary key is generated
// per row in Go.
func (s *Store) SaveBackupCodes(ctx context.Context, userID string, hashes []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres: begin tx for backup codes: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	q := s.q.WithTx(tx)
	for _, hash := range hashes {
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("postgres: generate backup code id: %w", err)
		}
		if err := q.InsertBackupCode(ctx, adb.InsertBackupCodeParams{
			ID: id.String(), UserID: userID, Hash: hash,
		}); err != nil {
			return fmt.Errorf("postgres: insert backup code: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit backup codes: %w", err)
	}
	return nil
}

// FindBackupCodeByHash implements auth.BackupCodeStore.
func (s *Store) FindBackupCodeByHash(ctx context.Context, userID, hash string) (auth.BackupCode, error) {
	row, err := s.q.FindBackupCodeByHash(ctx, adb.FindBackupCodeByHashParams{UserID: userID, Hash: hash})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.BackupCode{}, auth.ErrNotFound
		}
		return auth.BackupCode{}, fmt.Errorf("postgres: find backup code: %w", err)
	}
	return auth.BackupCode{
		ID:     row.ID,
		UserID: row.UserID,
		Hash:   row.Hash,
		UsedAt: tsToPtr(row.UsedAt),
	}, nil
}

// MarkBackupCodeUsed implements auth.BackupCodeStore.
func (s *Store) MarkBackupCodeUsed(ctx context.Context, id string) error {
	if err := s.q.MarkBackupCodeUsed(ctx, id); err != nil {
		return fmt.Errorf("postgres: mark backup code used: %w", err)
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
		Description: textOrNull(r.Description),
		CreatedAt:   pgtype.Timestamptz{Time: now, Valid: true},
		UpdatedAt:   pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		if ipg.IsUniqueViolation(err) {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
		return auth.Role{}, fmt.Errorf("postgres: create role: %w", err)
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// GetRoleByID implements auth.RoleStore.
func (s *Store) GetRoleByID(ctx context.Context, id string) (auth.Role, error) {
	row, err := s.q.GetRoleByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		return auth.Role{}, fmt.Errorf("postgres: get role by id: %w", err)
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// GetRoleByCode implements auth.RoleStore.
func (s *Store) GetRoleByCode(ctx context.Context, code string) (auth.Role, error) {
	row, err := s.q.GetRoleByCode(ctx, code)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		return auth.Role{}, fmt.Errorf("postgres: get role by code: %w", err)
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// ListRoles implements auth.RoleStore.
func (s *Store) ListRoles(ctx context.Context) ([]auth.Role, error) {
	rows, err := s.q.ListRoles(ctx)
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
		Description: textOrNull(r.Description),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		if ipg.IsUniqueViolation(err) {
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
	if err := s.q.DeleteRole(ctx, adb.DeleteRoleParams{
		ID:        id,
		DeletedBy: pgtype.UUID{Bytes: parsed, Valid: true},
	}); err != nil {
		return fmt.Errorf("postgres: delete role: %w", err)
	}
	return nil
}

// AssignRoleToUser implements auth.UserRoleStore.
func (s *Store) AssignRoleToUser(ctx context.Context, userID, roleID, grantedBy string) error {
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
	rows, err := s.q.ListRolesForUser(ctx, userID)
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
		Description: textOrNull(p.Description),
	})
	if err != nil {
		if ipg.IsUniqueViolation(err) {
			return auth.Permission{}, auth.ErrPermissionCodeTaken
		}
		return auth.Permission{}, fmt.Errorf("postgres: create permission: %w", err)
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: textToPtr(row.Description)}, nil
}

// GetPermissionByCode implements auth.PermissionStore.
func (s *Store) GetPermissionByCode(ctx context.Context, code string) (auth.Permission, error) {
	row, err := s.q.GetPermissionByCode(ctx, code)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Permission{}, auth.ErrPermissionNotFound
		}
		return auth.Permission{}, fmt.Errorf("postgres: get permission by code: %w", err)
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: textToPtr(row.Description)}, nil
}

// ListPermissions implements auth.PermissionStore.
func (s *Store) ListPermissions(ctx context.Context) ([]auth.Permission, error) {
	rows, err := s.q.ListPermissions(ctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: list permissions: %w", err)
	}
	return rowsToPerms(rows), nil
}

// ListPermissionsForRole implements auth.PermissionStore.
func (s *Store) ListPermissionsForRole(ctx context.Context, roleID string) ([]auth.Permission, error) {
	rows, err := s.q.ListPermissionsForRole(ctx, roleID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list permissions for role: %w", err)
	}
	return rowsToPerms(rows), nil
}

// GetPermissionsForUser implements auth.PermissionStore.
func (s *Store) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	codes, err := s.q.GetPermissionsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: get permissions for user: %w", err)
	}
	return codes, nil
}

// SetRolePermission implements auth.PermissionStore.
func (s *Store) SetRolePermission(ctx context.Context, roleID, permID string) error {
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

// UpdateCredentialSignCount implements auth.CredentialStore.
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
	return auth.Role{ID: id, Code: code, Name: name, Description: textToPtr(description)}
}

func rowsToPerms(rows []adb.Permission) []auth.Permission {
	perms := make([]auth.Permission, len(rows))
	for i, r := range rows {
		perms[i] = auth.Permission{ID: r.ID, Code: r.Code, Description: textToPtr(r.Description)}
	}
	return perms
}

func textOrNull(s *string) pgtype.Text {
	if s == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *s, Valid: true}
}

func textToPtr(t pgtype.Text) *string {
	if !t.Valid {
		return nil
	}
	s := t.String
	return &s
}

func tsToPtr(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	return &t.Time
}

func uuidOrNull(s *string) pgtype.UUID {
	if s == nil {
		return pgtype.UUID{}
	}
	parsed, err := uuid.Parse(*s)
	if err != nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: parsed, Valid: true}
}

func nullUUIDToStr(u pgtype.UUID) *string {
	if !u.Valid {
		return nil
	}
	s := uuid.UUID(u.Bytes).String()
	return &s
}
