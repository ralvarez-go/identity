// Package postgres implements user.UserStore backed by PostgreSQL.
// SQL is executed via sqlc-generated code in the db/ subdirectory;
// this file translates between the generated DB types and domain types.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	udb "github.com/ralvarezdev/identity/user/postgres/db"
	"github.com/ralvarezdev/identity/user"
)

// Store implements user.UserStore.
type Store struct {
	q    *udb.Queries
	pool *pgxpool.Pool
}

// NewStore constructs a Store. pool must be configured with the identity_svc
// Postgres role that has grants on the users table only (spec §8).
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{q: udb.New(pool), pool: pool}
}

// Save implements user.UserStore.
func (s *Store) Save(ctx context.Context, u user.User) error {
	err := s.q.SaveUser(ctx, udb.SaveUserParams{
		ID:           u.ID,
		Email:        u.Email.String(),
		Name:         u.Name,
		PasswordHash: u.PasswordHash,
		Status:       u.Status.String(),
		CreatedAt:    pgtype.Timestamptz{Time: u.CreatedAt, Valid: true},
		UpdatedAt:    pgtype.Timestamptz{Time: u.UpdatedAt, Valid: true},
	})
	if err != nil {
		if isUniqueViolation(err) {
			return user.ErrEmailTaken
		}
		return fmt.Errorf("postgres: save user: %w", err)
	}
	return nil
}

// Update implements user.UserStore.
func (s *Store) Update(ctx context.Context, u user.User) error {
	if err := s.q.UpdateUser(ctx, udb.UpdateUserParams{
		ID:           u.ID,
		Email:        u.Email.String(),
		Name:         u.Name,
		PasswordHash: u.PasswordHash,
		TotpSecret:   u.TOTPSecret,
		TotpEnabled:  u.TOTPEnabled,
		Status:       u.Status.String(),
		PendingEmail: textOrNull(u.PendingEmail),
		UpdatedAt:    pgtype.Timestamptz{Time: u.UpdatedAt, Valid: true},
		DeletedAt:    timeOrNull(u.DeletedAt),
	}); err != nil {
		return fmt.Errorf("postgres: update user: %w", err)
	}
	return nil
}

// FindByID implements user.UserStore.
func (s *Store) FindByID(ctx context.Context, id string) (user.User, error) {
	row, err := s.q.FindUserByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return user.User{}, user.ErrNotFound
		}
		return user.User{}, fmt.Errorf("postgres: find user by id: %w", err)
	}
	return rowToUser(row)
}

// FindByEmail implements user.UserStore.
func (s *Store) FindByEmail(ctx context.Context, email string) (user.User, error) {
	row, err := s.q.FindUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return user.User{}, user.ErrNotFound
		}
		return user.User{}, fmt.Errorf("postgres: find user by email: %w", err)
	}
	return rowToUser(row)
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
		TOTPSecret:   r.TotpSecret,
		TOTPEnabled:  r.TotpEnabled,
		Status:       user.UserStatus(r.Status),
		PendingEmail: textToPtr(r.PendingEmail),
		CreatedAt:    r.CreatedAt.Time,
		UpdatedAt:    r.UpdatedAt.Time,
		DeletedAt:    tsToPtr(r.DeletedAt),
	}, nil
}

func textOrNull(s *string) pgtype.Text {
	if s == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *s, Valid: true}
}

func timeOrNull(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: *t, Valid: true}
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

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
