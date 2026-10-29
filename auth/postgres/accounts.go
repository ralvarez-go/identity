package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

var _ auth.AccountStore = (*Store)(nil)

// SaveAccount implements auth.AccountStore. The pool is the one on the
// context, as the users table does it.
func (s *Store) SaveAccount(ctx context.Context, a auth.Account) (auth.Account, error) {
	pool := scope.Pool(ctx)
	var sealed *string
	if a.SealedTokens != "" {
		sealed = &a.SealedTokens
	}
	row, err := s.q.SaveAccount(ctx, adb.SaveAccountParams{
		ID:            a.ID,
		UserID:        a.UserID,
		PoolID:        pool,
		Provider:      a.Provider,
		Subject:       a.Subject,
		Email:         a.Email,
		EmailVerified: a.EmailVerified,
		SealedTokens:  pgkit.OptText(sealed),
	})
	if err != nil {
		if pgerr.IsUniqueViolation(err) {
			return auth.Account{}, auth.ErrAccountAlreadyLinked
		}

		return auth.Account{}, fmt.Errorf("postgres: save account: %w", err)
	}

	return toAccount(row), nil
}

// FindAccountBySubject implements auth.AccountStore.
func (s *Store) FindAccountBySubject(ctx context.Context, provider, subject string) (auth.Account, error) {
	row, err := s.q.FindAccountBySubject(ctx, adb.FindAccountBySubjectParams{
		PoolID:   scope.Pool(ctx),
		Provider: provider,
		Subject:  subject,
	})
	if err != nil {
		return auth.Account{}, pgkit.MapNoRows(err, auth.ErrAccountNotFound, "postgres: find account by subject")
	}

	return toAccount(row), nil
}

// ListAccountsByUser implements auth.AccountStore.
func (s *Store) ListAccountsByUser(ctx context.Context, userID string) ([]auth.Account, error) {
	rows, err := s.q.ListAccountsByUser(ctx, adb.ListAccountsByUserParams{
		UserID: userID,
		PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list accounts by user: %w", err)
	}

	out := make([]auth.Account, len(rows))
	for i, row := range rows {
		out[i] = toAccount(row)
	}

	return out, nil
}

// DeleteAccount implements auth.AccountStore.
func (s *Store) DeleteAccount(ctx context.Context, userID, id string) error {
	n, err := s.q.DeleteAccount(ctx, adb.DeleteAccountParams{
		ID:     id,
		UserID: userID,
		PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return fmt.Errorf("postgres: delete account: %w", err)
	}
	if n == 0 {
		return auth.ErrAccountNotFound
	}

	return nil
}

// TouchAccountLastUsed implements auth.AccountStore.
func (s *Store) TouchAccountLastUsed(ctx context.Context, id string) error {
	if err := s.q.TouchAccountLastUsed(ctx, adb.TouchAccountLastUsedParams{
		ID: id, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: touch account last used: %w", err)
	}

	return nil
}

// toAccount maps the generated row onto the domain type.
func toAccount(row adb.Account) auth.Account {
	return auth.Account{
		ID:            row.ID,
		UserID:        row.UserID,
		PoolID:        row.PoolID,
		Provider:      row.Provider,
		Subject:       row.Subject,
		Email:         row.Email,
		EmailVerified: row.EmailVerified,
		SealedTokens:  row.SealedTokens.String,
		CreatedAt:     row.CreatedAt.Time,
		LastUsedAt:    pgkit.TimePtr(row.LastUsedAt),
	}
}
