// Package postgres implements user.UserStore backed by PostgreSQL.
// SQL queries are embedded at compile time from the queries/ subdirectory.
package postgres

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"

	"github.com/ralvarezdev/identity/user"
)

//go:embed queries/save_user.sql
var saveUserSQL string

//go:embed queries/find_user_by_id.sql
var findUserByIDSQL string

//go:embed queries/find_user_by_email.sql
var findUserByEmailSQL string

//go:embed queries/update_user.sql
var updateUserSQL string

// userRow is the database scan target for user queries.
type userRow struct {
	ID           string     `db:"id"`
	Email        string     `db:"email"`
	Name         string     `db:"name"`
	PasswordHash string     `db:"password_hash"`
	TOTPSecret   string     `db:"totp_secret"`
	TOTPEnabled  bool       `db:"totp_enabled"`
	Status       string     `db:"status"`
	PendingEmail *string    `db:"pending_email"`
	CreatedAt    time.Time  `db:"created_at"`
	UpdatedAt    time.Time  `db:"updated_at"`
	DeletedAt    *time.Time `db:"deleted_at"`
}

func rowToUser(r userRow) (user.User, error) {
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
		TOTPSecret:   r.TOTPSecret,
		TOTPEnabled:  r.TOTPEnabled,
		Status:       user.UserStatus(r.Status),
		PendingEmail: r.PendingEmail,
		CreatedAt:    r.CreatedAt,
		UpdatedAt:    r.UpdatedAt,
		DeletedAt:    r.DeletedAt,
	}, nil
}

// Store implements user.UserStore.
type Store struct {
	db *sqlx.DB
}

// NewStore constructs a Store. db must be opened with the identity_svc
// Postgres role that has grants on the users table only (spec §8).
func NewStore(db *sqlx.DB) *Store {
	return &Store{db: db}
}

func (s *Store) Save(ctx context.Context, u user.User) error {
	_, err := s.db.ExecContext(ctx, saveUserSQL,
		u.ID,
		u.Email.String(),
		u.Name,
		u.PasswordHash,
		u.Status.String(),
		u.CreatedAt,
		u.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return user.ErrEmailTaken
		}
		return fmt.Errorf("postgres: save user: %w", err)
	}
	return nil
}

func (s *Store) Update(ctx context.Context, u user.User) error {
	_, err := s.db.ExecContext(ctx, updateUserSQL,
		u.ID,
		u.Email.String(),
		u.Name,
		u.PasswordHash,
		u.TOTPSecret,
		u.TOTPEnabled,
		u.Status.String(),
		u.PendingEmail,
		u.UpdatedAt,
		u.DeletedAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: update user: %w", err)
	}
	return nil
}

func (s *Store) FindByID(ctx context.Context, id string) (user.User, error) {
	var row userRow
	if err := s.db.GetContext(ctx, &row, findUserByIDSQL, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return user.User{}, user.ErrNotFound
		}
		return user.User{}, fmt.Errorf("postgres: find user by id: %w", err)
	}
	return rowToUser(row)
}

func (s *Store) FindByEmail(ctx context.Context, email string) (user.User, error) {
	var row userRow
	if err := s.db.GetContext(ctx, &row, findUserByEmailSQL, email); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return user.User{}, user.ErrNotFound
		}
		return user.User{}, fmt.Errorf("postgres: find user by email: %w", err)
	}
	return rowToUser(row)
}

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}
