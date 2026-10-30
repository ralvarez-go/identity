package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/pat"
	patdb "github.com/ralvarezdev/identity/v2/pat/postgres/db"
)

// Store implements the bulk revocation tenancy.CredentialRevoker calls for
// personal access tokens.
var _ pat.CredentialRevoker = (*Store)(nil)
var _ pat.PoolCredentialRevoker = (*Store)(nil)

// RevokeSharedByPool implements pat.CredentialRevoker.
func (s *Store) RevokeSharedByPool(ctx context.Context, poolID string) error {
	if err := s.q.RevokeSharedPATsByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke shared pats: %w", err)
	}

	return nil
}

// RevokeUserApplication implements pat.CredentialRevoker, with the same
// acceptance rule the reads apply.
func (s *Store) RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error {
	if err := s.q.RevokeUserPATsForApplication(ctx, patdb.RevokeUserPATsForApplicationParams{
		UserID: userID, PoolID: poolID, AppID: appID,
	}); err != nil {
		return fmt.Errorf("postgres: revoke user pats for application: %w", err)
	}

	return nil
}

// RevokeAllByPool implements pat.PoolCredentialRevoker.
func (s *Store) RevokeAllByPool(ctx context.Context, poolID string) error {
	if err := s.q.RevokeAllPATsByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke pool pats: %w", err)
	}

	return nil
}
