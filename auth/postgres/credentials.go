package postgres

import (
	"context"
	"fmt"
	"math"
	"strings"

	"go.ralva.dev/identity/v3/auth"
	adb "go.ralva.dev/identity/v3/auth/postgres/db"
	"go.ralva.dev/identity/v3/scope"
)

// SaveCredential implements auth.CredentialStore.
func (s *Store) SaveCredential(ctx context.Context, c auth.Credential) error {
	if err := s.q.SaveCredential(ctx, adb.SaveCredentialParams{
		ID:              c.ID,
		UserID:          c.UserID,
		PublicKey:       c.PublicKey,
		AttestationType: c.AttestationType,
		Transports:      joinTransports(c.Transports),
		SignCount:       int64(c.SignCount),
		PoolID:          scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: save credential: %w", err)
	}
	return nil
}

// FindCredentialsByUserID implements auth.CredentialStore.
func (s *Store) FindCredentialsByUserID(ctx context.Context, userID string) ([]auth.Credential, error) {
	rows, err := s.q.FindCredentialsByUserID(ctx, adb.FindCredentialsByUserIDParams{
		UserID: userID, PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: find credentials: %w", err)
	}
	credentials := make([]auth.Credential, len(rows))
	for i, r := range rows {
		if r.SignCount < 0 || r.SignCount > math.MaxUint32 {
			return nil, fmt.Errorf("postgres: credential %s sign count %d out of uint32 range", r.ID, r.SignCount)
		}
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

// UpdateCredentialSignCount implements auth.CredentialStore. The stored
// counter only moves forward: a lower or equal count is ignored (except that
// 0 over 0 is a no-op success, so authenticators without a counter keep
// working).
func (s *Store) UpdateCredentialSignCount(ctx context.Context, credentialID string, count uint32) error {
	if err := s.q.UpdateCredentialSignCount(ctx, adb.UpdateCredentialSignCountParams{
		ID:        credentialID,
		SignCount: int64(count),
		PoolID:    scope.Pool(ctx),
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
		PoolID: scope.Pool(ctx),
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
