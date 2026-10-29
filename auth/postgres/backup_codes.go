package postgres

import (
	"context"
	"fmt"
	"uuid"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// SaveBackupCodes implements auth.BackupCodeStore. Any existing codes for the
// user are deleted and each hash is inserted as a separate row, all within a
// single transaction; a UUID v7 primary key is generated per row in Go.
//
// A Store bound to a caller's transaction (as the conformance harness builds
// it) has no pool of its own, so the two statements run in that transaction
// instead of opening a second one.
func (s *Store) SaveBackupCodes(ctx context.Context, userID string, hashes []string) error {
	if s.pool == nil {
		return s.replaceBackupCodes(ctx, s.q, userID, hashes)
	}
	return pgkit.NewTransactor(s.pool, s.settings...).WithinTx(ctx, func(ctx context.Context) error {
		return s.replaceBackupCodes(ctx, s.q, userID, hashes)
	})
}

// CountLegacyBackupCodes implements auth.LegacyBackupCodeCounter.
func (s *Store) CountLegacyBackupCodes(ctx context.Context) (int, error) {
	n, err := s.q.CountLegacyBackupCodes(ctx, scope.Pool(ctx))
	if err != nil {
		return 0, fmt.Errorf("postgres: count legacy backup codes: %w", err)
	}

	return int(n), nil
}

// replaceBackupCodes deletes and re-inserts the codes through q.
func (s *Store) replaceBackupCodes(ctx context.Context, q *adb.Queries, userID string, hashes []string) error {
	if err := q.DeleteBackupCodesForUser(ctx, adb.DeleteBackupCodesForUserParams{
		UserID: userID, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: clear old backup codes: %w", err)
	}
	for _, hash := range hashes {
		id := uuid.NewV7()
		if err := q.InsertBackupCode(ctx, adb.InsertBackupCodeParams{
			ID: id.String(), UserID: userID, Hash: hash, PoolID: scope.Pool(ctx),
		}); err != nil {
			return fmt.Errorf("postgres: insert backup code: %w", err)
		}
	}

	return nil
}

// FindBackupCodeByHash implements auth.BackupCodeStore.
func (s *Store) FindBackupCodeByHash(ctx context.Context, userID, hash string) (auth.BackupCode, error) {
	row, err := s.q.FindBackupCodeByHash(ctx, adb.FindBackupCodeByHashParams{
		UserID: userID, Hash: hash, PoolID: scope.Pool(ctx),
	})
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
	n, err := s.q.MarkBackupCodeUsed(ctx, adb.MarkBackupCodeUsedParams{ID: id, PoolID: scope.Pool(ctx)})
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
	if err := s.q.DeleteBackupCodesForUser(ctx, adb.DeleteBackupCodesForUserParams{
		UserID: userID, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: delete backup codes: %w", err)
	}
	return nil
}
