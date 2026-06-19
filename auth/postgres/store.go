// Package postgres implements all Postgres-backed auth store ports in a single
// Store type: AccessTokenStore, RefreshTokenStore, OTTStore, BackupCodeStore,
// RoleStore, UserRoleStore, and PermissionStore.
//
// A single *Store value satisfies all seven interfaces; wire it once in main
// and pass the same pointer wherever each interface is required (spec §7).
// SQL queries are embedded at compile time from the queries/ subdirectory.
package postgres

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"

	"github.com/ralvarezdev/identity/auth"
)

//go:embed queries
var queryFiles embed.FS

func mustQuery(name string) string {
	b, err := queryFiles.ReadFile("queries/" + name)
	if err != nil {
		panic("auth/postgres: missing SQL file: " + name)
	}
	return string(b)
}

var (
	saveAccessTokenSQL       = mustQuery("save_access_token.sql")
	isActiveAccessTokenSQL   = mustQuery("is_active_access_token.sql")
	revokeAccessTokenSQL     = mustQuery("revoke_access_token.sql")
	revokeAllAccessTokensSQL = mustQuery("revoke_all_access_tokens.sql")

	saveRefreshTokenSQL       = mustQuery("save_refresh_token.sql")
	findRefreshTokenByHashSQL = mustQuery("find_refresh_token_by_hash.sql")
	revokeRefreshTokenSQL     = mustQuery("revoke_refresh_token.sql")
	revokeAllRefreshTokensSQL = mustQuery("revoke_all_refresh_tokens.sql")
	listSessionsByUserSQL     = mustQuery("list_sessions_by_user.sql")
	rotateRefreshTokenSQL     = mustQuery("rotate_refresh_token.sql")

	createOTTSQL     = mustQuery("create_ott.sql")
	findOTTByHashSQL = mustQuery("find_ott_by_hash.sql")
	markOTTUsedSQL   = mustQuery("mark_ott_used.sql")

	insertBackupCodeSQL     = mustQuery("insert_backup_code.sql")
	findBackupCodeByHashSQL = mustQuery("find_backup_code_by_hash.sql")
	markBackupCodeUsedSQL   = mustQuery("mark_backup_code_used.sql")
	deleteBackupCodesSQL    = mustQuery("delete_backup_codes_for_user.sql")

	createRoleSQL = mustQuery("create_role.sql")
	getRoleByIDSQL   = mustQuery("get_role_by_id.sql")
	getRoleByCodeSQL = mustQuery("get_role_by_code.sql")
	listRolesSQL     = mustQuery("list_roles.sql")
	updateRoleSQL    = mustQuery("update_role.sql")
	deleteRoleSQL    = mustQuery("delete_role.sql")

	assignRoleToUserSQL   = mustQuery("assign_role_to_user.sql")
	removeRoleFromUserSQL = mustQuery("remove_role_from_user.sql")
	listRolesForUserSQL   = mustQuery("list_roles_for_user.sql")

	listPermissionsSQL      = mustQuery("list_permissions.sql")
	listPermForRoleSQL      = mustQuery("list_permissions_for_role.sql")
	getPermsForUserSQL      = mustQuery("get_permissions_for_user.sql")
	setRolePermissionSQL    = mustQuery("set_role_permission.sql")
	removeRolePermissionSQL = mustQuery("remove_role_permission.sql")
)

type refreshTokenRow struct {
	ID            string     `db:"id"`
	UserID        string     `db:"user_id"`
	RotatedFromID *string    `db:"rotated_from_id"`
	Hash          string     `db:"hash"`
	UserAgent     string     `db:"user_agent"`
	IP            string     `db:"ip"`
	CreatedAt     time.Time  `db:"created_at"`
	ExpiresAt     time.Time  `db:"expires_at"`
	RevokedAt     *time.Time `db:"revoked_at"`
}

type ottRow struct {
	ID        string     `db:"id"`
	UserID    string     `db:"user_id"`
	Kind      string     `db:"kind"`
	Hash      string     `db:"hash"`
	ExpiresAt time.Time  `db:"expires_at"`
	UsedAt    *time.Time `db:"used_at"`
}

type backupCodeRow struct {
	ID     string     `db:"id"`
	UserID string     `db:"user_id"`
	Hash   string     `db:"hash"`
	UsedAt *time.Time `db:"used_at"`
}

type roleRow struct {
	ID          string  `db:"id"`
	Code        string  `db:"code"`
	Name        string  `db:"name"`
	Description *string `db:"description"`
}

type permRow struct {
	ID          string  `db:"id"`
	Code        string  `db:"code"`
	Description *string `db:"description"`
}

type sessionRow struct {
	ID         string    `db:"id"`
	UserAgent  string    `db:"user_agent"`
	IP         string    `db:"ip"`
	CreatedAt  time.Time `db:"created_at"`
	LastUsedAt time.Time `db:"last_used_at"`
}

// Store implements AccessTokenStore, RefreshTokenStore, OTTStore,
// BackupCodeStore, RoleStore, UserRoleStore, and PermissionStore backed by
// PostgreSQL. A single *Store pointer satisfies all seven interfaces.
type Store struct {
	db *sqlx.DB
}

// NewStore constructs a Store. db must be opened with the identity_svc
// Postgres role that has grants on all identity tables (spec §8).
func NewStore(db *sqlx.DB) *Store {
	return &Store{db: db}
}

// SaveAccessToken implements auth.AccessTokenStore.
func (s *Store) SaveAccessToken(ctx context.Context, t auth.AccessToken) error {
	_, err := s.db.ExecContext(ctx, saveAccessTokenSQL,
		t.ID, t.UserID, t.Hash, t.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: save access token: %w", err)
	}
	return nil
}

// IsAccessTokenActive implements auth.AccessTokenStore.
func (s *Store) IsAccessTokenActive(ctx context.Context, id string) (bool, error) {
	var active bool
	if err := s.db.GetContext(ctx, &active, isActiveAccessTokenSQL, id); err != nil {
		return false, fmt.Errorf("postgres: is active access token: %w", err)
	}
	return active, nil
}

// RevokeAccessToken implements auth.AccessTokenStore.
func (s *Store) RevokeAccessToken(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, revokeAccessTokenSQL, id)
	if err != nil {
		return fmt.Errorf("postgres: revoke access token: %w", err)
	}
	return nil
}

// RevokeAllAccessTokens implements auth.AccessTokenStore.
func (s *Store) RevokeAllAccessTokens(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, revokeAllAccessTokensSQL, userID)
	if err != nil {
		return fmt.Errorf("postgres: revoke all access tokens: %w", err)
	}
	return nil
}

// SaveRefreshToken implements auth.RefreshTokenStore.
func (s *Store) SaveRefreshToken(ctx context.Context, t auth.RefreshToken) error {
	_, err := s.db.ExecContext(ctx, saveRefreshTokenSQL,
		t.ID, t.UserID, t.RotatedFromID, t.Hash,
		t.UserAgent, t.IP, t.CreatedAt, t.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: save refresh token: %w", err)
	}
	return nil
}

// FindRefreshTokenByHash implements auth.RefreshTokenStore.
func (s *Store) FindRefreshTokenByHash(ctx context.Context, hash string) (auth.RefreshToken, error) {
	var row refreshTokenRow
	if err := s.db.GetContext(ctx, &row, findRefreshTokenByHashSQL, hash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.RefreshToken{}, auth.ErrNotFound
		}
		return auth.RefreshToken{}, fmt.Errorf("postgres: find refresh token: %w", err)
	}
	return auth.RefreshToken{
		ID:            row.ID,
		UserID:        row.UserID,
		RotatedFromID: row.RotatedFromID,
		Hash:          row.Hash,
		UserAgent:     row.UserAgent,
		IP:            row.IP,
		CreatedAt:     row.CreatedAt,
		ExpiresAt:     row.ExpiresAt,
		RevokedAt:     row.RevokedAt,
	}, nil
}

// RevokeRefreshToken implements auth.RefreshTokenStore.
func (s *Store) RevokeRefreshToken(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, revokeRefreshTokenSQL, id)
	if err != nil {
		return fmt.Errorf("postgres: revoke refresh token: %w", err)
	}
	return nil
}

// RevokeAllRefreshTokens implements auth.RefreshTokenStore.
func (s *Store) RevokeAllRefreshTokens(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, revokeAllRefreshTokensSQL, userID)
	if err != nil {
		return fmt.Errorf("postgres: revoke all refresh tokens: %w", err)
	}
	return nil
}

// ListSessionsByUser implements auth.RefreshTokenStore.
func (s *Store) ListSessionsByUser(ctx context.Context, userID string) ([]auth.Session, error) {
	var rows []sessionRow
	if err := s.db.SelectContext(ctx, &rows, listSessionsByUserSQL, userID); err != nil {
		return nil, fmt.Errorf("postgres: list sessions: %w", err)
	}
	sessions := make([]auth.Session, len(rows))
	for i, r := range rows {
		sessions[i] = auth.Session{
			ID:         r.ID,
			UserAgent:  r.UserAgent,
			IP:         r.IP,
			CreatedAt:  r.CreatedAt,
			LastUsedAt: r.LastUsedAt,
		}
	}
	return sessions, nil
}

// RotateRefreshToken implements auth.RefreshTokenStore.
// The rotation is performed atomically by a CTE that UPDATE-revokes the old
// token and INSERT-inserts the new one WHERE the old token exists. Zero rows
// affected means the old token was already revoked, indicating token reuse.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash string, newToken auth.RefreshToken) error {
	result, err := s.db.ExecContext(ctx, rotateRefreshTokenSQL,
		oldHash,
		newToken.ID,
		newToken.UserID,
		newToken.RotatedFromID,
		newToken.Hash,
		newToken.UserAgent,
		newToken.IP,
		newToken.CreatedAt,
		newToken.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: rotate refresh token: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: rotate rows affected: %w", err)
	}
	if n == 0 {
		return auth.ErrTokenReuse
	}
	return nil
}

// SaveOTT implements auth.OTTStore.
func (s *Store) SaveOTT(ctx context.Context, t auth.OneTimeToken) error {
	_, err := s.db.ExecContext(ctx, createOTTSQL,
		t.ID, t.UserID, string(t.Kind), t.Hash, t.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: save OTT: %w", err)
	}
	return nil
}

// FindOTTByHash implements auth.OTTStore.
func (s *Store) FindOTTByHash(ctx context.Context, hash string, kind auth.OTTKind) (auth.OneTimeToken, error) {
	var row ottRow
	if err := s.db.GetContext(ctx, &row, findOTTByHashSQL, hash, string(kind)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.OneTimeToken{}, auth.ErrNotFound
		}
		return auth.OneTimeToken{}, fmt.Errorf("postgres: find OTT: %w", err)
	}
	return auth.OneTimeToken{
		ID:        row.ID,
		UserID:    row.UserID,
		Kind:      auth.OTTKind(row.Kind),
		Hash:      row.Hash,
		ExpiresAt: row.ExpiresAt,
		UsedAt:    row.UsedAt,
	}, nil
}

// MarkOTTUsed implements auth.OTTStore.
func (s *Store) MarkOTTUsed(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, markOTTUsedSQL, id)
	if err != nil {
		return fmt.Errorf("postgres: mark OTT used: %w", err)
	}
	return nil
}

// SaveBackupCodes implements auth.BackupCodeStore. Each hash is inserted as a
// separate row within a single transaction; a UUID v7 primary key is generated
// per row in Go.
func (s *Store) SaveBackupCodes(ctx context.Context, userID string, hashes []string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("postgres: begin tx for backup codes: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, hash := range hashes {
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("postgres: generate backup code id: %w", err)
		}
		if _, err := tx.ExecContext(ctx, insertBackupCodeSQL, id.String(), userID, hash); err != nil {
			return fmt.Errorf("postgres: insert backup code: %w", err)
		}
	}
	return tx.Commit()
}

// FindBackupCodeByHash implements auth.BackupCodeStore.
func (s *Store) FindBackupCodeByHash(ctx context.Context, userID, hash string) (auth.BackupCode, error) {
	var row backupCodeRow
	if err := s.db.GetContext(ctx, &row, findBackupCodeByHashSQL, userID, hash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.BackupCode{}, auth.ErrNotFound
		}
		return auth.BackupCode{}, fmt.Errorf("postgres: find backup code: %w", err)
	}
	return auth.BackupCode{
		ID:     row.ID,
		UserID: row.UserID,
		Hash:   row.Hash,
		UsedAt: row.UsedAt,
	}, nil
}

// MarkBackupCodeUsed implements auth.BackupCodeStore.
func (s *Store) MarkBackupCodeUsed(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, markBackupCodeUsedSQL, id)
	if err != nil {
		return fmt.Errorf("postgres: mark backup code used: %w", err)
	}
	return nil
}

// DeleteAllBackupCodes implements auth.BackupCodeStore.
func (s *Store) DeleteAllBackupCodes(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, deleteBackupCodesSQL, userID)
	if err != nil {
		return fmt.Errorf("postgres: delete backup codes: %w", err)
	}
	return nil
}

// CreateRole implements auth.RoleStore.
func (s *Store) CreateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	now := time.Now()
	var row roleRow
	if err := s.db.GetContext(ctx, &row, createRoleSQL,
		r.ID, r.Code, r.Name, r.Description, now, now,
	); err != nil {
		if isUniqueViolation(err) {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
		return auth.Role{}, fmt.Errorf("postgres: create role: %w", err)
	}
	return rowToRole(row), nil
}

// GetRoleByID implements auth.RoleStore.
func (s *Store) GetRoleByID(ctx context.Context, id string) (auth.Role, error) {
	var row roleRow
	if err := s.db.GetContext(ctx, &row, getRoleByIDSQL, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		return auth.Role{}, fmt.Errorf("postgres: get role by id: %w", err)
	}
	return rowToRole(row), nil
}

// GetRoleByCode implements auth.RoleStore.
func (s *Store) GetRoleByCode(ctx context.Context, code string) (auth.Role, error) {
	var row roleRow
	if err := s.db.GetContext(ctx, &row, getRoleByCodeSQL, code); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		return auth.Role{}, fmt.Errorf("postgres: get role by code: %w", err)
	}
	return rowToRole(row), nil
}

// ListRoles implements auth.RoleStore.
func (s *Store) ListRoles(ctx context.Context) ([]auth.Role, error) {
	var rows []roleRow
	if err := s.db.SelectContext(ctx, &rows, listRolesSQL); err != nil {
		return nil, fmt.Errorf("postgres: list roles: %w", err)
	}
	roles := make([]auth.Role, len(rows))
	for i, r := range rows {
		roles[i] = rowToRole(r)
	}
	return roles, nil
}

// UpdateRole implements auth.RoleStore.
func (s *Store) UpdateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	var row roleRow
	if err := s.db.GetContext(ctx, &row, updateRoleSQL,
		r.ID, r.Code, r.Name, r.Description,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		if isUniqueViolation(err) {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
		return auth.Role{}, fmt.Errorf("postgres: update role: %w", err)
	}
	return rowToRole(row), nil
}

// DeleteRole implements auth.RoleStore.
func (s *Store) DeleteRole(ctx context.Context, id string, deletedBy string) error {
	_, err := s.db.ExecContext(ctx, deleteRoleSQL, id, deletedBy)
	if err != nil {
		return fmt.Errorf("postgres: delete role: %w", err)
	}
	return nil
}

// AssignRoleToUser implements auth.UserRoleStore.
func (s *Store) AssignRoleToUser(ctx context.Context, userID, roleID string, grantedBy string) error {
	_, err := s.db.ExecContext(ctx, assignRoleToUserSQL, userID, roleID, grantedBy)
	if err != nil {
		return fmt.Errorf("postgres: assign role to user: %w", err)
	}
	return nil
}

// RemoveRoleFromUser implements auth.UserRoleStore.
func (s *Store) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	_, err := s.db.ExecContext(ctx, removeRoleFromUserSQL, userID, roleID)
	if err != nil {
		return fmt.Errorf("postgres: remove role from user: %w", err)
	}
	return nil
}

// ListRolesForUser implements auth.UserRoleStore.
func (s *Store) ListRolesForUser(ctx context.Context, userID string) ([]auth.Role, error) {
	var rows []roleRow
	if err := s.db.SelectContext(ctx, &rows, listRolesForUserSQL, userID); err != nil {
		return nil, fmt.Errorf("postgres: list roles for user: %w", err)
	}
	roles := make([]auth.Role, len(rows))
	for i, r := range rows {
		roles[i] = rowToRole(r)
	}
	return roles, nil
}

// ListPermissions implements auth.PermissionStore.
func (s *Store) ListPermissions(ctx context.Context) ([]auth.Permission, error) {
	var rows []permRow
	if err := s.db.SelectContext(ctx, &rows, listPermissionsSQL); err != nil {
		return nil, fmt.Errorf("postgres: list permissions: %w", err)
	}
	return rowsToPerms(rows), nil
}

// ListPermissionsForRole implements auth.PermissionStore.
func (s *Store) ListPermissionsForRole(ctx context.Context, roleID string) ([]auth.Permission, error) {
	var rows []permRow
	if err := s.db.SelectContext(ctx, &rows, listPermForRoleSQL, roleID); err != nil {
		return nil, fmt.Errorf("postgres: list permissions for role: %w", err)
	}
	return rowsToPerms(rows), nil
}

// GetPermissionsForUser implements auth.PermissionStore.
func (s *Store) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	var codes []string
	if err := s.db.SelectContext(ctx, &codes, getPermsForUserSQL, userID); err != nil {
		return nil, fmt.Errorf("postgres: get permissions for user: %w", err)
	}
	return codes, nil
}

// SetRolePermission implements auth.PermissionStore.
func (s *Store) SetRolePermission(ctx context.Context, roleID, permID string) error {
	_, err := s.db.ExecContext(ctx, setRolePermissionSQL, roleID, permID)
	if err != nil {
		return fmt.Errorf("postgres: set role permission: %w", err)
	}
	return nil
}

// RemoveRolePermission implements auth.PermissionStore.
func (s *Store) RemoveRolePermission(ctx context.Context, roleID, permID string) error {
	_, err := s.db.ExecContext(ctx, removeRolePermissionSQL, roleID, permID)
	if err != nil {
		return fmt.Errorf("postgres: remove role permission: %w", err)
	}
	return nil
}

func rowToRole(r roleRow) auth.Role {
	return auth.Role{ID: r.ID, Code: r.Code, Name: r.Name, Description: r.Description}
}

func rowsToPerms(rows []permRow) []auth.Permission {
	perms := make([]auth.Permission, len(rows))
	for i, r := range rows {
		perms[i] = auth.Permission{ID: r.ID, Code: r.Code, Description: r.Description}
	}
	return perms
}

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}
