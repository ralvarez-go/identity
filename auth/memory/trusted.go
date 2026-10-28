package memory

import (
	"context"
	"sync"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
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
func (s *TrustedDevices) Save(_ context.Context, d auth.TrustedDevice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[d.TokenHash] = d

	return nil
}

// FindByTokenHash implements auth.TrustedDeviceStore. An expired device is a
// miss, as if it had been removed.
func (s *TrustedDevices) FindByTokenHash(_ context.Context, hash string) (auth.TrustedDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.m[hash]
	if !ok || !time.Now().Before(d.ExpiresAt) {
		return auth.TrustedDevice{}, auth.ErrNotFound
	}

	return d, nil
}

// Revoke implements auth.TrustedDeviceStore.
func (s *TrustedDevices) Revoke(_ context.Context, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, d := range s.m {
		if d.ID == id && d.UserID == userID {
			delete(s.m, hash)

			return nil
		}
	}

	return auth.ErrNotFound
}

// RevokeAllTrustedDevices implements auth.TrustedDeviceRevoker.
func (s *TrustedDevices) RevokeAllTrustedDevices(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, d := range s.m {
		if d.UserID == userID {
			delete(s.m, hash)
		}
	}

	return nil
}

// TouchTrustedDevice implements auth.TrustedDeviceToucher.
func (s *TrustedDevices) TouchTrustedDevice(_ context.Context, id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, d := range s.m {
		if d.ID == id {
			d.LastUsedAt = &now
			s.m[hash] = d

			return nil
		}
	}

	return auth.ErrNotFound
}

// ListTrustedDevices implements auth.TrustedDeviceLister, current devices first.
func (s *TrustedDevices) ListTrustedDevices(_ context.Context, userID string) ([]auth.TrustedDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]auth.TrustedDevice, 0, len(s.m))
	for _, d := range s.m {
		if d.UserID == userID && now.Before(d.ExpiresAt) {
			out = append(out, d)
		}
	}

	return out, nil
}
