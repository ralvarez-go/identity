// Package postgres implements user.UserStore backed by PostgreSQL.
// SQL is executed via sqlc-generated code in the db/ subdirectory;
// this file translates between the generated DB types and domain types.
package postgres

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/user"
	udb "go.ralva.dev/identity/v3/user/postgres/db"
)

// Compile-time check: Store offers the targeted writes Service prefers.
var (
	_ user.FieldUpdater       = (*Store)(nil)
	_ user.DeleteFieldUpdater = (*Store)(nil)
)

// Store implements user.UserStore.
type Store struct {
	q        *udb.Queries
	pool     *pgxpool.Pool
	settings []postgres.Setting
	required bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, instead of acting in scope.DefaultPoolID. Use it in a
// deployment with several pools, where a forgotten scope.WithPool would
// otherwise read or write the wrong tenant.
func WithRequiredPool() Option {
	return func(s *Store) {
		s.required = true
	}
}

// RequiresPool reports whether WithRequiredPool was set. identity.New checks it
// in multi-pool mode.
func (s *Store) RequiresPool() bool {
	return s.required
}

// WithRowLevelSecurity makes the store set the pool parameter that the policies of
// identity/migrations/rls read, on every call it runs. Use it once those policies are
// enabled; without them it only costs the extra statement.
func WithRowLevelSecurity() Option {
	return func(s *Store) {
		s.settings = []postgres.Setting{scope.PoolSetting, scope.TenantSetting}
	}
}

// guard rejects a call without a pool when the store requires one.
func (s *Store) guard(ctx context.Context) error {
	if s.required && !scope.HasPool(ctx) {
		return scope.ErrNoPool
	}
	return nil
}

// NewStore constructs a Store. pool must be configured with the identity_svc
// Postgres role that has grants on the users table only (spec §8).
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{pool: pool}
	for _, opt := range opts {
		opt(s)
	}
	s.q = udb.New(postgres.NewContextDB(pool, s.settings...))
	return s
}

// Save implements user.UserStore.
func (s *Store) Save(ctx context.Context, u user.User) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	err := s.q.SaveUser(ctx, udb.SaveUserParams{
		ID:           u.ID,
		Email:        u.Email.String(),
		Name:         u.Name,
		PasswordHash: u.PasswordHash,
		Status:       u.Status,
		CreatedAt:    postgres.Timestamptz(u.CreatedAt),
		UpdatedAt:    postgres.Timestamptz(u.UpdatedAt),
		PoolID:       scope.Pool(ctx),
	})
	if err != nil {
		if postgres.IsUniqueViolation(err) {
			return user.ErrEmailTaken
		}
		return fmt.Errorf("postgres: save user: %w", err)
	}
	return nil
}

// Update implements user.UserStore.
func (s *Store) Update(ctx context.Context, u user.User) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	if err := s.q.UpdateUser(ctx, udb.UpdateUserParams{
		PoolID:       scope.Pool(ctx),
		ID:           u.ID,
		Email:        u.Email.String(),
		Name:         u.Name,
		PasswordHash: u.PasswordHash,
		TotpSecret:   u.TOTPSecret,
		TotpEnabled:  u.TOTPEnabled,
		Status:       u.Status,
		PendingEmail: postgres.OptText(u.PendingEmail),

		MustChangePassword:  u.MustChangePassword,
		PasswordRecheckedAt: postgres.OptTimestamptz(u.PasswordRecheckedAt),
		UpdatedAt:           postgres.Timestamptz(u.UpdatedAt),
		DeletedAt:           postgres.OptTimestamptz(u.DeletedAt),

		SuspendedAt:     postgres.OptTimestamptz(suspensionAt(u.Suspension)),
		SuspendedUntil:  postgres.OptTimestamptz(suspensionUntil(u.Suspension)),
		SuspendedReason: postgres.OptText(suspensionReason(u.Suspension)),
		SuspendedBy:     postgres.OptText(suspensionBy(u.Suspension)),
	}); err != nil {
		if postgres.IsUniqueViolation(err) {
			return user.ErrEmailTaken
		}
		return fmt.Errorf("postgres: update user: %w", err)
	}
	return nil
}

// FindByID implements user.UserStore.
func (s *Store) FindByID(ctx context.Context, id string) (user.User, error) {
	if err := s.guard(ctx); err != nil {
		return user.User{}, err
	}
	row, err := s.q.FindUserByID(ctx, udb.FindUserByIDParams{ID: id, PoolID: scope.Pool(ctx)})
	if err != nil {
		return user.User{}, postgres.MapNoRows(err, user.ErrNotFound, "postgres: find user by id")
	}
	return rowToUser(row)
}

// FindByEmail implements user.UserStore.
func (s *Store) FindByEmail(ctx context.Context, email string) (user.User, error) {
	if err := s.guard(ctx); err != nil {
		return user.User{}, err
	}
	row, err := s.q.FindUserByEmail(
		ctx,
		udb.FindUserByEmailParams{Email: strings.ToLower(email), PoolID: scope.Pool(ctx)},
	)
	if err != nil {
		return user.User{}, postgres.MapNoRows(err, user.ErrNotFound, "postgres: find user by email")
	}
	return rowToUser(row)
}

// FindByIDs implements user.UserStore.
func (s *Store) FindByIDs(ctx context.Context, ids []string) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	// The query compares uuids (so the primary key index serves it); an id that
	// is not a uuid can match no user and would fail the whole cast, so it is
	// dropped here.
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if postgres.UUID(id).Valid {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return []user.User{}, nil
	}
	rows, err := s.q.FindUsersByIDs(ctx, udb.FindUsersByIDsParams{Ids: valid, PoolID: scope.Pool(ctx)})
	if err != nil {
		return nil, fmt.Errorf("postgres: find users by ids: %w", err)
	}
	return rowsToUsers(rows)
}

// ListUsers implements user.UserStore.
func (s *Store) ListUsers(ctx context.Context, limit int, after user.Cursor) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	rows, err := s.q.ListUsers(ctx, udb.ListUsersParams{
		AfterCreatedAt: pgtype.Timestamptz{Time: after.CreatedAt, Valid: !after.CreatedAt.IsZero()},
		AfterID:        postgres.UUID(after.ID),
		PageLimit:      int32(min(max(limit, 0), math.MaxInt32)),
		PoolID:         scope.Pool(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list users: %w", err)
	}
	return rowsToUsers(rows)
}

// ListFiltered implements user.FilteredLister.
func (s *Store) ListFiltered(
	ctx context.Context, filter user.ListFilter, limit int, after user.Cursor,
) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	var status udb.NullUserStatus
	if !filter.ExpiredSuspensions && filter.Status != "" {
		status = udb.NullUserStatus{UserStatus: udb.UserStatus(filter.Status), Valid: true}
	}
	rows, err := s.q.ListUsersFiltered(ctx, udb.ListUsersFilteredParams{
		PoolID:             scope.Pool(ctx),
		Status:             status,
		ExpiredSuspensions: filter.ExpiredSuspensions,
		SuspendedStatus:    user.StatusSuspended,
		Now:                postgres.Timestamptz(time.Now()),
		AfterCreatedAt:     pgtype.Timestamptz{Time: after.CreatedAt, Valid: !after.CreatedAt.IsZero()},
		AfterID:            postgres.UUID(after.ID),
		PageLimit:          int32(min(max(limit, 0), math.MaxInt32)),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list users filtered: %w", err)
	}
	return rowsToUsers(rows)
}

// CountUsersWithRole implements user.RoleMemberCounter.
func (s *Store) CountUsersWithRole(ctx context.Context, roleID string) (int, error) {
	if err := s.guard(ctx); err != nil {
		return 0, err
	}
	n, err := s.q.CountUsersWithRole(ctx, udb.CountUsersWithRoleParams{RoleID: roleID, PoolID: scope.Pool(ctx)})
	if err != nil {
		return 0, fmt.Errorf("postgres: count users with role: %w", err)
	}

	return int(n), nil
}

// CountUsers implements user.UserStore.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	if err := s.guard(ctx); err != nil {
		return 0, err
	}
	n, err := s.q.CountUsers(ctx, scope.Pool(ctx))
	if err != nil {
		return 0, fmt.Errorf("postgres: count users: %w", err)
	}
	return int(n), nil
}

// CountPlaintextTOTPSecrets implements user.PlaintextTOTPSecretCounter.
func (s *Store) CountPlaintextTOTPSecrets(ctx context.Context) (int, error) {
	if err := s.guard(ctx); err != nil {
		return 0, err
	}
	n, err := s.q.CountPlaintextTOTPSecrets(ctx, scope.Pool(ctx))
	if err != nil {
		return 0, fmt.Errorf("postgres: count plaintext totp secrets: %w", err)
	}

	return int(n), nil
}

// CountPasswordHashes implements user.PasswordHashCounter.
func (s *Store) CountPasswordHashes(ctx context.Context) (user.PasswordHashReport, error) {
	if err := s.guard(ctx); err != nil {
		return user.PasswordHashReport{}, err
	}
	row, err := s.q.CountPasswordHashes(ctx, scope.Pool(ctx))
	if err != nil {
		return user.PasswordHashReport{}, fmt.Errorf("postgres: count password hashes: %w", err)
	}
	return user.PasswordHashReport{
		Argon2id: int(row.Argon2id),
		Bcrypt:   int(row.Bcrypt),
		Other:    int(row.Other),
	}, nil
}

// SearchByEmail implements user.UserStore.
func (s *Store) SearchByEmail(ctx context.Context, prefix string, limit int) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	rows, err := s.q.SearchUsersByEmail(ctx, udb.SearchUsersByEmailParams{
		EmailPattern: likePrefix(prefix),
		ResultLimit:  int32(min(max(limit, 0), math.MaxInt32)),
		PoolID:       scope.Pool(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: search users by email: %w", err)
	}
	return rowsToUsers(rows)
}

// likePrefix builds a case-insensitive LIKE pattern matching values that start
// with raw, escaping the LIKE metacharacters so user input cannot inject
// wildcards. The backslash is PostgreSQL's default ILIKE escape character.
func likePrefix(raw string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(raw) + "%"
}

func rowsToUsers(rows []udb.User) ([]user.User, error) {
	users := make([]user.User, 0, len(rows))
	for _, r := range rows {
		u, err := rowToUser(r)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, nil
}

func rowToUser(r udb.User) (user.User, error) {
	// Email may be empty for scrubbed (deleted) accounts — tolerate the zero Email.
	var em user.Email
	if r.Email != "" {
		var err error
		em, err = user.NewEmail(r.Email)
		if err != nil {
			return user.User{}, fmt.Errorf("postgres: malformed email in db row %s: %w", r.ID, err)
		}
	}
	return user.User{
		ID:           r.ID,
		Email:        em,
		Name:         r.Name,
		PasswordHash: r.PasswordHash,
		PoolID:       r.PoolID,
		TOTPSecret:   r.TotpSecret,
		TOTPEnabled:  r.TotpEnabled,
		Status:       r.Status,
		PendingEmail: postgres.TextPtr(r.PendingEmail),

		MustChangePassword:  r.MustChangePassword,
		PasswordRecheckedAt: postgres.TimePtr(r.PasswordRecheckedAt),
		CreatedAt:           r.CreatedAt.Time,
		UpdatedAt:           r.UpdatedAt.Time,
		DeletedAt:           postgres.TimePtr(r.DeletedAt),
		Suspension:          suspensionFrom(r.SuspendedAt, r.SuspendedUntil, r.SuspendedReason, r.SuspendedBy),
	}, nil
}

// suspensionFrom rebuilds the suspension details of a row; nil when the row
// carries none (suspended_at is set exactly when it does).
func suspensionFrom(at, until pgtype.Timestamptz, reason, by pgtype.Text) *user.Suspension {
	if !at.Valid {
		return nil
	}
	s := &user.Suspension{At: at.Time, Until: postgres.TimePtr(until)}
	if r := postgres.TextPtr(reason); r != nil {
		s.Reason = *r
	}
	if b := postgres.TextPtr(by); b != nil {
		s.By = *b
	}

	return s
}

func suspensionAt(s *user.Suspension) *time.Time {
	if s == nil {
		return nil
	}

	return &s.At
}

func suspensionUntil(s *user.Suspension) *time.Time {
	if s == nil {
		return nil
	}

	return s.Until
}

func suspensionReason(s *user.Suspension) *string {
	if s == nil {
		return nil
	}

	return &s.Reason
}

func suspensionBy(s *user.Suspension) *string {
	if s == nil {
		return nil
	}

	return &s.By
}

// SetPasswordHash implements user.FieldUpdater.
func (s *Store) SetPasswordHash(ctx context.Context, id, hash string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserPasswordHash(ctx, udb.SetUserPasswordHashParams{
		PoolID: scope.Pool(ctx),
		ID:     id, PasswordHash: hash, UpdatedAt: postgres.Timestamptz(now),
	})
	return affected(n, err, user.ErrNotFound, "set password hash")
}

// SwapPasswordHash implements user.FieldUpdater.
func (s *Store) SwapPasswordHash(ctx context.Context, id, expected, hash string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SwapUserPasswordHash(ctx, udb.SwapUserPasswordHashParams{
		PoolID: scope.Pool(ctx),
		ID:     id, ExpectedHash: expected, NewHash: hash, UpdatedAt: postgres.Timestamptz(now),
	})
	return affected(n, err, user.ErrStateConflict, "swap password hash")
}

// SetPasswordRecheck implements user.PasswordRecheckStore.
func (s *Store) SetPasswordRecheck(
	ctx context.Context,
	id string,
	recheckedAt time.Time,
	compromised bool,
) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserPasswordRecheck(ctx, udb.SetUserPasswordRecheckParams{
		PoolID:      scope.Pool(ctx),
		ID:          id,
		Compromised: compromised,
		RecheckedAt: postgres.Timestamptz(recheckedAt),
		UpdatedAt:   postgres.Timestamptz(recheckedAt),
	})
	return affected(n, err, user.ErrNotFound, "set password recheck")
}

// SetName implements user.FieldUpdater.
func (s *Store) SetName(ctx context.Context, id, name string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserName(ctx, udb.SetUserNameParams{
		PoolID: scope.Pool(ctx),
		ID:     id, Name: name, UpdatedAt: postgres.Timestamptz(now),
	})
	return affected(n, err, user.ErrNotFound, "set name")
}

// SetStatus implements user.FieldUpdater.
func (s *Store) SetStatus(ctx context.Context, id string, from, to user.Status, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserStatus(ctx, udb.SetUserStatusParams{
		PoolID: scope.Pool(ctx),
		ID:     id, ExpectedStatus: from, NextStatus: to, UpdatedAt: postgres.Timestamptz(now),
	})
	return affected(n, err, user.ErrStateConflict, "set status")
}

// SetSuspension implements user.SuspensionFieldUpdater.
func (s *Store) SetSuspension(ctx context.Context, id string, details user.Suspension, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserSuspension(ctx, udb.SetUserSuspensionParams{
		PoolID:          scope.Pool(ctx),
		ID:              id,
		Now:             postgres.Timestamptz(now),
		SuspendedStatus: user.StatusSuspended,
		ActiveStatus:    user.StatusActive,
		SuspendedUntil:  postgres.OptTimestamptz(details.Until),
		SuspendedReason: postgres.OptText(&details.Reason),
		SuspendedBy:     postgres.OptText(&details.By),
	})
	return affected(n, err, user.ErrStateConflict, "set suspension")
}

// ReactivateExpired implements user.SuspensionSweeper.
func (s *Store) ReactivateExpired(ctx context.Context, now time.Time) (int, error) {
	if err := s.guard(ctx); err != nil {
		return 0, err
	}
	n, err := s.q.ReactivateExpiredSuspensions(ctx, udb.ReactivateExpiredSuspensionsParams{
		NextStatus: user.StatusActive,
		Now:        postgres.Timestamptz(now),
		PoolID:     scope.Pool(ctx),
		FromStatus: user.StatusSuspended,
	})
	if err != nil {
		return 0, fmt.Errorf("postgres: reactivate expired suspensions: %w", err)
	}
	return int(n), nil
}

// SetDeleted implements user.DeleteFieldUpdater.
func (s *Store) SetDeleted(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserDeleted(ctx, udb.SetUserDeletedParams{
		PoolID:        scope.Pool(ctx),
		ID:            id,
		Now:           postgres.Timestamptz(now),
		DeletedStatus: user.StatusDeleted,
	})
	return affected(n, err, user.ErrNotFound, "set deleted")
}

// SetTOTPSecret implements user.FieldUpdater.
func (s *Store) SetTOTPSecret(ctx context.Context, id, secret string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserTOTPSecret(ctx, udb.SetUserTOTPSecretParams{
		PoolID: scope.Pool(ctx),
		ID:     id, TotpSecret: secret, UpdatedAt: postgres.Timestamptz(now),
	})
	return affected(n, err, user.ErrStateConflict, "set totp secret")
}

// EnableTOTP implements user.FieldUpdater.
func (s *Store) EnableTOTP(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.EnableUserTOTP(
		ctx,
		udb.EnableUserTOTPParams{PoolID: scope.Pool(ctx), ID: id, UpdatedAt: postgres.Timestamptz(now)},
	)
	return affected(n, err, user.ErrStateConflict, "enable totp")
}

// ClearTOTP implements user.FieldUpdater.
func (s *Store) ClearTOTP(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.ClearUserTOTP(
		ctx,
		udb.ClearUserTOTPParams{PoolID: scope.Pool(ctx), ID: id, UpdatedAt: postgres.Timestamptz(now)},
	)
	return affected(n, err, user.ErrNotFound, "clear totp")
}

// SetPendingEmail implements user.FieldUpdater.
func (s *Store) SetPendingEmail(ctx context.Context, id, pending string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.SetUserPendingEmail(ctx, udb.SetUserPendingEmailParams{
		PoolID: scope.Pool(ctx),
		ID:     id, PendingEmail: postgres.OptText(&pending), UpdatedAt: postgres.Timestamptz(now),
	})
	return affected(n, err, user.ErrNotFound, "set pending email")
}

// ConfirmPendingEmail implements user.FieldUpdater.
func (s *Store) ConfirmPendingEmail(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.ConfirmUserPendingEmail(ctx, udb.ConfirmUserPendingEmailParams{
		PoolID: scope.Pool(ctx),
		ID:     id, UpdatedAt: postgres.Timestamptz(now),
	})
	if err != nil && postgres.IsUniqueViolation(err) {
		return user.ErrEmailTaken
	}
	return affected(n, err, user.ErrStateConflict, "confirm pending email")
}

// ConfirmPendingEmailIf implements user.PendingEmailFieldUpdater.
func (s *Store) ConfirmPendingEmailIf(ctx context.Context, id, expected string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.ConfirmUserPendingEmailIf(ctx, udb.ConfirmUserPendingEmailIfParams{
		PoolID: scope.Pool(ctx),
		ID:     id, Expected: expected, UpdatedAt: postgres.Timestamptz(now),
	})
	if err != nil && postgres.IsUniqueViolation(err) {
		return user.ErrEmailTaken
	}
	return affected(n, err, user.ErrStateConflict, "confirm pending email")
}

// ClearPendingEmail implements user.PendingEmailFieldUpdater.
func (s *Store) ClearPendingEmail(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	n, err := s.q.ClearUserPendingEmail(ctx, udb.ClearUserPendingEmailParams{
		PoolID: scope.Pool(ctx),
		ID:     id, UpdatedAt: postgres.Timestamptz(now),
	})
	return affected(n, err, user.ErrNotFound, "clear pending email")
}

// affected maps an :execrows result to an error: a driver error is wrapped,
// and zero affected rows becomes none.
func affected(n int64, err, none error, op string) error {
	if err != nil {
		return fmt.Errorf("postgres: %s: %w", op, err)
	}
	if n == 0 {
		return none
	}
	return nil
}
