// Package postgres implements pat.Repository backed by PostgreSQL. SQL is
// executed via sqlc-generated code in the db/ subdirectory; this file
// translates between the generated DB types and domain types.
package postgres

import (
	"context"
	"fmt"
	"math"
	"time"

	"go.ralva.dev/identity/v3/scope"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/pat"
	patdb "go.ralva.dev/identity/v3/pat/postgres/db"
)

var _ pat.Repository = (*Store)(nil)

// Store implements pat.Repository.
type Store struct {
	q        *patdb.Queries
	settings []postgres.Setting
	required bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, instead of acting in scope.DefaultPoolID. Use it in a
// deployment with several pools, where a forgotten scope.WithPool would
// otherwise look in the wrong tenant.
func WithRequiredPool() Option {
	return func(s *Store) { s.required = true }
}

// WithRowLevelSecurity makes the store set the pool parameter that the policies of
// identity/migrations/rls read, on every call and transaction it runs. Use it once
// those policies are enabled; without them it only costs the extra statement.
func WithRowLevelSecurity() Option {
	return func(s *Store) { s.settings = []postgres.Setting{scope.PoolSetting, scope.TenantSetting} }
}

// applicationOn returns the application the call acts for, or "" when the
// context carries none (the read queries then accept any application of the
// pool, the single-pool behavior before the binding).
func applicationOn(ctx context.Context) string {
	if scope.HasApplication(ctx) {
		return scope.ApplicationID(ctx)
	}

	return ""
}

// pool returns the pool the call acts in: the one on its context, or the default
// one when there is none and the store does not require it.
func (s *Store) pool(ctx context.Context) (string, error) {
	if s.required {
		//nolint:wrapcheck // the sentinel is the contract; callers match it with errors.Is
		return scope.RequirePool(ctx)
	}

	return scope.Pool(ctx), nil
}

// NewStore constructs a Store. pool must be configured with the identity_svc
// Postgres role that has grants on the personal_access_tokens table (spec §8).
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{}
	for _, opt := range opts {
		opt(s)
	}
	s.q = patdb.New(postgres.NewContextDB(pool, s.settings...))

	return s
}

// Insert implements pat.Writer.
func (s *Store) Insert(ctx context.Context, p pat.InsertParams) (pat.PersonalAccessToken, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return pat.PersonalAccessToken{}, err
	}
	appID := p.AppID
	if appID == "" && scope.HasApplication(ctx) {
		appID = scope.ApplicationID(ctx)
	}
	if appID == "" {
		appID, err = s.q.PickApplicationForPool(ctx, poolID)
		if err != nil {
			return pat.PersonalAccessToken{}, fmt.Errorf("postgres: pick application for pat: %w", err)
		}
	}
	patScope := p.Scope
	if patScope == "" {
		patScope = pat.ScopeApplication
	}
	permissions := p.Permissions
	if permissions == nil {
		// The column is NOT NULL: an unscoped token stores an empty array, not
		// NULL, so "no narrowing" and "not set" are the same row.
		permissions = []string{}
	}
	if p.RateLimit < math.MinInt32 || p.RateLimit > math.MaxInt32 {
		return pat.PersonalAccessToken{}, fmt.Errorf("postgres: rate_limit %d out of int32 range", p.RateLimit)
	}
	row, err := s.q.InsertPAT(ctx, patdb.InsertPATParams{
		ID:                 p.ID,
		UserID:             p.UserID,
		Name:               p.Name,
		TokenHash:          p.TokenHash,
		TokenPrefix:        p.TokenPrefix,
		ExpiresAt:          postgres.OptTimestamptz(p.ExpiresAt),
		PoolID:             poolID,
		AppID:              appID,
		Scope:              string(patScope),
		Permissions:        permissions,
		RateLimitPerMinute: int32(p.RateLimit),
	})
	if err != nil {
		return pat.PersonalAccessToken{}, fmt.Errorf("postgres: insert pat: %w", err)
	}
	return toPAT(row.ID, row.UserID, row.PoolID, row.AppID, row.Name, row.TokenHash, row.TokenPrefix,
		row.ExpiresAt, row.RevokedAt, row.LastUsedAt, row.CreatedAt, row.Shared, row.Permissions,
		int(row.RateLimitPerMinute)), nil
}

// GetByHash implements pat.Reader. The revoked and expired checks are the
// domain's (pat.PersonalAccessToken.Check), so the rule lives in one place.
func (s *Store) GetByHash(ctx context.Context, tokenHash string) (pat.PersonalAccessToken, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return pat.PersonalAccessToken{}, err
	}
	row, err := s.q.FindPATByHash(ctx, patdb.FindPATByHashParams{
		TokenHash: tokenHash, PoolID: poolID, AppID: applicationOn(ctx),
	})
	if err != nil {
		return pat.PersonalAccessToken{}, postgres.MapNoRows(err, pat.ErrNotFound, "postgres: find pat by hash")
	}

	rec := toPAT(row.ID, row.UserID, row.PoolID, row.AppID, row.Name, row.TokenHash, row.TokenPrefix,
		row.ExpiresAt, row.RevokedAt, row.LastUsedAt, row.CreatedAt, row.Shared, row.Permissions,
		int(row.RateLimitPerMinute))
	if err := rec.Check(time.Now()); err != nil {
		return pat.PersonalAccessToken{}, err //nolint:wrapcheck // domain sentinel, callers match it with errors.Is
	}
	return rec, nil
}

// ListByUser implements pat.Reader.
func (s *Store) ListByUser(ctx context.Context, userID string) ([]pat.PersonalAccessToken, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListPATsByUser(ctx, patdb.ListPATsByUserParams{
		UserID: userID, PoolID: poolID, AppID: applicationOn(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list pats by user: %w", err)
	}

	out := make([]pat.PersonalAccessToken, 0, len(rows))
	for _, row := range rows {
		out = append(out, toPAT(row.ID, row.UserID, row.PoolID, row.AppID, row.Name, row.TokenHash, row.TokenPrefix,
			row.ExpiresAt, row.RevokedAt, row.LastUsedAt, row.CreatedAt, row.Shared, row.Permissions,
			int(row.RateLimitPerMinute)))
	}
	return out, nil
}

// Revoke implements pat.Writer.
func (s *Store) Revoke(ctx context.Context, id, userID string) error {
	poolID, err := s.pool(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.RevokePAT(ctx, patdb.RevokePATParams{
		ID: id, UserID: userID, PoolID: poolID, AppID: applicationOn(ctx),
	})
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
	poolID, err := s.pool(ctx)
	if err != nil {
		return err
	}
	if err := s.q.RevokeAllPATsForUser(
		ctx,
		patdb.RevokeAllPATsForUserParams{UserID: userID, PoolID: poolID},
	); err != nil {
		return fmt.Errorf("postgres: revoke all pats for user: %w", err)
	}
	return nil
}

// TouchLastUsed implements pat.Writer.
func (s *Store) TouchLastUsed(ctx context.Context, id string) error {
	poolID, err := s.pool(ctx)
	if err != nil {
		return err
	}
	if err := s.q.TouchPATLastUsed(ctx, patdb.TouchPATLastUsedParams{ID: id, PoolID: poolID}); err != nil {
		return fmt.Errorf("postgres: touch pat last used: %w", err)
	}
	return nil
}

// toPAT maps the generated columns onto the domain record.
func toPAT(
	id, userID, poolID, appID, name, tokenHash, tokenPrefix string,
	expiresAt, revokedAt, lastUsedAt, createdAt pgtype.Timestamptz,
	shared bool, permissions []string, rateLimit int,
) pat.PersonalAccessToken {
	return pat.PersonalAccessToken{
		ID:          id,
		UserID:      userID,
		PoolID:      poolID,
		AppID:       appID,
		Name:        name,
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		ExpiresAt:   postgres.TimePtr(expiresAt),
		RevokedAt:   postgres.TimePtr(revokedAt),
		LastUsedAt:  postgres.TimePtr(lastUsedAt),
		CreatedAt:   createdAt.Time,
		Permissions: permissions,
		RateLimit:   rateLimit,
		Shared:      shared,
	}
}
