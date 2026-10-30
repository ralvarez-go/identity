package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
)

// Store implements the bulk revocation tenancy.CredentialRevoker calls. It
// covers the access, refresh, one-time-token and trusted-device tables; the
// personal access tokens live in pat/postgres and implement the same two
// methods there.
var _ auth.CredentialRevoker = (*Store)(nil)
var _ auth.PoolCredentialRevoker = (*Store)(nil)

// RevokeSharedByPool implements auth.CredentialRevoker. Each update filters by
// pool_id and shared, so the call cannot touch another tenant even with row
// level security off.
func (s *Store) RevokeSharedByPool(ctx context.Context, poolID string) error {
	if err := s.q.RevokeSharedAccessTokensByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke shared access tokens: %w", err)
	}
	if err := s.q.RevokeSharedRefreshTokensByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke shared refresh tokens: %w", err)
	}
	if err := s.q.RevokeSharedOTTsByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke shared one-time tokens: %w", err)
	}
	if err := s.q.RevokeSharedTrustedDevicesByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke shared trusted devices: %w", err)
	}

	return nil
}

// RevokeUserApplication implements auth.CredentialRevoker. The SQL applies the
// acceptance rule of ADR 0008: the application's own credentials, and the
// shared ones it still accepts (the pool allows sharing and it is not
// isolated).
func (s *Store) RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error {
	if err := s.q.RevokeUserAccessTokensForApplication(ctx, adb.RevokeUserAccessTokensForApplicationParams{
		UserID: userID, PoolID: poolID, AppID: appID,
	}); err != nil {
		return fmt.Errorf("postgres: revoke user access tokens for application: %w", err)
	}
	if err := s.q.RevokeUserRefreshTokensForApplication(ctx, adb.RevokeUserRefreshTokensForApplicationParams{
		UserID: userID, PoolID: poolID, AppID: appID,
	}); err != nil {
		return fmt.Errorf("postgres: revoke user refresh tokens for application: %w", err)
	}
	if err := s.q.RevokeUserOTTsForApplication(ctx, adb.RevokeUserOTTsForApplicationParams{
		UserID: userID, PoolID: poolID, AppID: appID,
	}); err != nil {
		return fmt.Errorf("postgres: revoke user one-time tokens for application: %w", err)
	}
	if err := s.q.RevokeUserTrustedDevicesForApplication(
		ctx,
		adb.RevokeUserTrustedDevicesForApplicationParams{UserID: userID, PoolID: poolID, AppID: appID},
	); err != nil {
		return fmt.Errorf("postgres: revoke user trusted devices for application: %w", err)
	}

	return nil
}

// RevokeAllByPool implements auth.PoolCredentialRevoker. Each update filters by pool_id, so the
// call cannot touch another tenant even with row level security off.
func (s *Store) RevokeAllByPool(ctx context.Context, poolID string) error {
	if err := s.q.RevokeAllAccessTokensByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke pool access tokens: %w", err)
	}
	if err := s.q.RevokeAllRefreshTokensByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke pool refresh tokens: %w", err)
	}
	if err := s.q.RevokeAllOTTsByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke pool one-time tokens: %w", err)
	}
	if err := s.q.RevokeAllTrustedDevicesByPool(ctx, poolID); err != nil {
		return fmt.Errorf("postgres: revoke pool trusted devices: %w", err)
	}

	return nil
}
