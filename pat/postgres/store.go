// Package postgres implements pat.Repository backed by PostgreSQL. SQL is
// executed via sqlc-generated code in the db/ subdirectory; this file
// translates between the generated DB types and domain types.
package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/scope"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/pat"
	patdb "github.com/ralvarezdev/identity/v2/pat/postgres/db"
)

var _ pat.Repository = (*Store)(nil)

// Store implements pat.Repository.
type Store struct {
	q        *patdb.Queries
	settings []pgkit.Setting
}

// Option configures a Store.
type Option func(*Store)

// WithRowLevelSecurity makes the store set the pool parameter that the policies of
// identity/migrations/rls read, on every call and transaction it runs. Use it once
// those policies are enabled; without them it only costs the extra statement.
func WithRowLevelSecurity() Option {
	return func(s *Store) { s.settings = []pgkit.Setting{scope.PoolSetting} }
}

// NewStore constructs a Store. pool must be configured with the identity_svc
// Postgres role that has grants on the personal_access_tokens table (spec §8).
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{}
	for _, opt := range opts {
		opt(s)
	}
	s.q = patdb.New(pgkit.NewContextDB(pool, s.settings...))

	return s
}

// Insert implements pat.Writer.
func (s *Store) Insert(ctx context.Context, p pat.InsertParams) (pat.PersonalAccessToken, error) {
	row, err := s.q.InsertPAT(ctx, patdb.InsertPATParams{
		ID:          p.ID,
		UserID:      p.UserID,
		Name:        p.Name,
		TokenHash:   p.TokenHash,
		TokenPrefix: p.TokenPrefix,
		ExpiresAt:   pgkit.OptTimestamptz(p.ExpiresAt),
	})
	if err != nil {
		return pat.PersonalAccessToken{}, fmt.Errorf("postgres: insert pat: %w", err)
	}
	return toPAT(row), nil
}

// GetByHash implements pat.Reader. The revoked and expired checks are the
// domain's (pat.PersonalAccessToken.Check), so the rule lives in one place.
func (s *Store) GetByHash(ctx context.Context, tokenHash string) (pat.PersonalAccessToken, error) {
	row, err := s.q.FindPATByHash(ctx, tokenHash)
	if err != nil {
		return pat.PersonalAccessToken{}, pgkit.MapNoRows(err, pat.ErrNotFound, "postgres: find pat by hash")
	}

	rec := toPAT(row)
	if err := rec.Check(time.Now()); err != nil {
		return pat.PersonalAccessToken{}, err //nolint:wrapcheck // domain sentinel, callers match it with errors.Is
	}
	return rec, nil
}

// ListByUser implements pat.Reader.
func (s *Store) ListByUser(ctx context.Context, userID string) ([]pat.PersonalAccessToken, error) {
	rows, err := s.q.ListPATsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list pats by user: %w", err)
	}

	out := make([]pat.PersonalAccessToken, 0, len(rows))
	for _, row := range rows {
		out = append(out, toPAT(row))
	}
	return out, nil
}

// Revoke implements pat.Writer.
func (s *Store) Revoke(ctx context.Context, id, userID string) error {
	n, err := s.q.RevokePAT(ctx, patdb.RevokePATParams{ID: id, UserID: userID})
	if err != nil {
		return fmt.Errorf("postgres: revoke pat: %w", err)
	}
	if n == 0 {
		return pat.ErrNotFound
	}
	return nil
}

// RevokeAllForUser implements pat.Writer.
func (s *Store) RevokeAllForUser(ctx context.Context, userID string) error {
	if err := s.q.RevokeAllPATsForUser(ctx, userID); err != nil {
		return fmt.Errorf("postgres: revoke all pats for user: %w", err)
	}
	return nil
}

// TouchLastUsed implements pat.Writer.
func (s *Store) TouchLastUsed(ctx context.Context, id string) error {
	if err := s.q.TouchPATLastUsed(ctx, id); err != nil {
		return fmt.Errorf("postgres: touch pat last used: %w", err)
	}
	return nil
}

func toPAT(row patdb.PersonalAccessToken) pat.PersonalAccessToken {
	return pat.PersonalAccessToken{
		ID:          row.ID,
		UserID:      row.UserID,
		Name:        row.Name,
		TokenHash:   row.TokenHash,
		TokenPrefix: row.TokenPrefix,
		ExpiresAt:   pgkit.TimePtr(row.ExpiresAt),
		RevokedAt:   pgkit.TimePtr(row.RevokedAt),
		LastUsedAt:  pgkit.TimePtr(row.LastUsedAt),
		CreatedAt:   row.CreatedAt.Time,
	}
}
