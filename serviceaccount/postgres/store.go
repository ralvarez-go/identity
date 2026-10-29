// Package postgres implements serviceaccount.Repository backed by PostgreSQL.
// SQL runs through the sqlc-generated code in db/; this file translates between
// the generated types and the domain types.
package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/scope"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/serviceaccount"
	sdb "github.com/ralvarezdev/identity/v2/serviceaccount/postgres/db"
)

var _ serviceaccount.Repository = (*Store)(nil)

// Store implements serviceaccount.Repository.
type Store struct {
	q        *sdb.Queries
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

// NewStore constructs a Store over pool.
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{}
	for _, opt := range opts {
		opt(s)
	}
	s.q = sdb.New(pgkit.NewContextDB(pool, s.settings...))

	return s
}

// Insert implements serviceaccount.Writer.
func (s *Store) Insert(ctx context.Context, rec serviceaccount.Record) (serviceaccount.Account, error) {
	row, err := s.q.InsertServiceAccount(ctx, sdb.InsertServiceAccountParams{
		ID:         rec.ID,
		ClientID:   rec.ClientID,
		Name:       rec.Name,
		AppID:      rec.AppID,
		SecretHash: rec.SecretHash,
	})
	if err != nil {
		if pgerr.IsForeignKeyViolation(err) {
			return serviceaccount.Account{}, serviceaccount.ErrUnknownApplication
		}

		return serviceaccount.Account{}, fmt.Errorf("postgres: insert service account: %w", err)
	}

	return toAccount(row.ID, row.ClientID, row.Name, row.AppID, row.CreatedAt, row.LastUsedAt, row.RevokedAt), nil
}

// GetByClientID implements serviceaccount.Reader.
func (s *Store) GetByClientID(ctx context.Context, clientID string) (serviceaccount.Record, error) {
	row, err := s.q.GetServiceAccountByClientID(ctx, clientID)
	if err != nil {
		return serviceaccount.Record{}, pgkit.MapNoRows(
			err,
			serviceaccount.ErrNotFound,
			"postgres: get service account",
		)
	}

	return serviceaccount.Record{
		SecretHash: row.SecretHash,
		Account:    toAccount(row.ID, row.ClientID, row.Name, row.AppID, row.CreatedAt, row.LastUsedAt, row.RevokedAt),
	}, nil
}

// List implements serviceaccount.Reader.
func (s *Store) List(ctx context.Context, appID string, page serviceaccount.Page) ([]serviceaccount.Account, error) {
	rows, err := s.q.ListServiceAccounts(ctx, sdb.ListServiceAccountsParams{
		AppID: appID, AfterID: page.After, PageLimit: int32(page.Limit),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list service accounts: %w", err)
	}

	out := make([]serviceaccount.Account, 0, len(rows))
	for _, row := range rows {
		out = append(
			out,
			toAccount(row.ID, row.ClientID, row.Name, row.AppID, row.CreatedAt, row.LastUsedAt, row.RevokedAt),
		)
	}

	return out, nil
}

// SetSecretHash implements serviceaccount.Writer.
func (s *Store) SetSecretHash(ctx context.Context, id, secretHash string) error {
	n, err := s.q.SetServiceAccountSecretHash(
		ctx,
		sdb.SetServiceAccountSecretHashParams{ID: id, SecretHash: secretHash},
	)
	if err != nil {
		return fmt.Errorf("postgres: set service account secret: %w", err)
	}
	if n == 0 {
		return serviceaccount.ErrNotFound
	}

	return nil
}

// Revoke implements serviceaccount.Writer.
func (s *Store) Revoke(ctx context.Context, id string) error {
	n, err := s.q.RevokeServiceAccount(ctx, id)
	if err != nil {
		return fmt.Errorf("postgres: revoke service account: %w", err)
	}
	if n == 0 {
		return serviceaccount.ErrNotFound
	}

	return nil
}

// TouchLastUsed implements serviceaccount.Writer.
func (s *Store) TouchLastUsed(ctx context.Context, id string, at time.Time) error {
	if err := s.q.TouchServiceAccountLastUsed(ctx, sdb.TouchServiceAccountLastUsedParams{
		ID: id, At: pgkit.Timestamptz(at),
	}); err != nil {
		return fmt.Errorf("postgres: touch service account: %w", err)
	}

	return nil
}

// toAccount maps the generated columns onto the domain model.
func toAccount(
	id, clientID, name, appID string, created, lastUsed, revoked pgtype.Timestamptz,
) serviceaccount.Account {
	return serviceaccount.Account{
		ID:         id,
		ClientID:   clientID,
		Name:       name,
		AppID:      appID,
		CreatedAt:  created.Time.UTC(),
		LastUsedAt: pgkit.TimePtr(lastUsed),
		RevokedAt:  pgkit.TimePtr(revoked),
	}
}
