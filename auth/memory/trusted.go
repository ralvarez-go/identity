package memory

import (
	"context"
	"sync"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// TrustedDevices is an in-memory auth.TrustedDeviceStore and
// auth.TrustedDeviceRevoker.
type TrustedDevices struct {
	m  map[string]auth.TrustedDevice // by token hash
	mu sync.Mutex
}

// NewTrustedDevices returns an empty store.
func NewTrustedDevices() *TrustedDevices {
	return &TrustedDevices{m: map[string]auth.TrustedDevice{}}
}

// Save implements auth.TrustedDeviceStore.
func (s *TrustedDevices) Save(ctx context.Context, d auth.TrustedDevice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d.PoolID = scope.Pool(ctx)
	if d.AppID == "" {
		d.AppID = scope.ApplicationID(ctx)
	}
	s.m[d.TokenHash] = d

	return nil
}

// FindByTokenHash implements auth.TrustedDeviceStore. An expired device is a
// miss, as if it had been removed.
func (s *TrustedDevices) FindByTokenHash(ctx context.Context, hash string) (auth.TrustedDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.m[hash]
	app := applicationOn(ctx)
	if !ok || !time.Now().Before(d.ExpiresAt) || d.PoolID != scope.Pool(ctx) ||
		!accepts(d.AppID, d.Shared, app) {
		return auth.TrustedDevice{}, auth.ErrNotFound
	}

	return d, nil
}

// Revoke implements auth.TrustedDeviceStore.
func (s *TrustedDevices) Revoke(ctx context.Context, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, d := range s.m {
		if d.ID == id && d.UserID == userID && d.PoolID == scope.Pool(ctx) {
			delete(s.m, hash)

			return nil
		}
	}

	return auth.ErrNotFound
}

// RevokeAllTrustedDevices implements auth.TrustedDeviceRevoker.
func (s *TrustedDevices) RevokeAllTrustedDevices(ctx context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, d := range s.m {
		if d.UserID == userID && d.PoolID == scope.Pool(ctx) {
			delete(s.m, hash)
		}
	}

	return nil
}

// TouchTrustedDevice implements auth.TrustedDeviceToucher.
func (s *TrustedDevices) TouchTrustedDevice(ctx context.Context, id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, d := range s.m {
		if d.ID == id && d.PoolID == scope.Pool(ctx) {
			d.LastUsedAt = &now
			s.m[hash] = d

			return nil
		}
	}

	return auth.ErrNotFound
}

// ListTrustedDevices implements auth.TrustedDeviceLister, current devices first.
func (s *TrustedDevices) ListTrustedDevices(ctx context.Context, userID string) ([]auth.TrustedDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]auth.TrustedDevice, 0, len(s.m))
	app := applicationOn(ctx)
	for _, d := range s.m {
		if d.UserID != userID || !now.Before(d.ExpiresAt) || d.PoolID != scope.Pool(ctx) ||
			!accepts(d.AppID, d.Shared, app) {
			continue
		}
		out = append(out, d)
	}

	return out, nil
}
