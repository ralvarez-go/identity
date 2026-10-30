package memory

import (
	"context"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// TrustedDevices implements the bulk revocation auth.CredentialRevoker calls
// for remembered devices.
var _ auth.CredentialRevoker = (*TrustedDevices)(nil)
var _ auth.PoolCredentialRevoker = (*TrustedDevices)(nil)

// RevokeSharedByPool implements auth.CredentialRevoker: every shared device of
// poolID expires now.
func (s *TrustedDevices) RevokeSharedByPool(_ context.Context, poolID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for hash, d := range s.m {
		if d.PoolID != poolID || !d.Shared || !now.Before(d.ExpiresAt) {
			continue
		}
		d.ExpiresAt = now
		s.m[hash] = d
	}

	return nil
}

// RevokeUserApplication implements auth.CredentialRevoker: the user's devices
// of poolID issued by appID or shared expire now. As in the token store, the
// memory adapter revokes every shared device; the Postgres adapter applies the
// pool's current policy too.
func (s *TrustedDevices) RevokeUserApplication(_ context.Context, poolID, userID, appID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for hash, d := range s.m {
		if d.PoolID != poolID || d.UserID != userID || !now.Before(d.ExpiresAt) ||
			(d.AppID != appID && !d.Shared) {
			continue
		}
		d.ExpiresAt = now
		s.m[hash] = d
	}

	return nil
}

// RevokeAllByPool implements auth.PoolCredentialRevoker: every device of poolID expires now.
func (s *TrustedDevices) RevokeAllByPool(_ context.Context, poolID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for hash, d := range s.m {
		if d.PoolID != poolID || !now.Before(d.ExpiresAt) {
			continue
		}
		d.ExpiresAt = now
		s.m[hash] = d
	}

	return nil
}
