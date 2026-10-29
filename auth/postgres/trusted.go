package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// TrustedDevices implements auth.TrustedDeviceStore and
// auth.TrustedDeviceRevoker.
var (
	_ auth.TrustedDeviceStore   = (*Store)(nil)
	_ auth.TrustedDeviceRevoker = (*Store)(nil)
)

// Save implements auth.TrustedDeviceStore.
func (s *Store) Save(ctx context.Context, d auth.TrustedDevice) error {
	appID, err := s.applicationFor(ctx, d.UserID, d.AppID)
	if err != nil {
		return err
	}
	err = s.q.SaveTrustedDevice(ctx, adb.SaveTrustedDeviceParams{
		ID: d.ID, UserID: d.UserID, TokenHash: d.TokenHash,
		UserAgent: d.UserAgent, Ip: d.IP,
		CreatedAt: pgtype.Timestamptz{Time: d.CreatedAt, Valid: true},
		ExpiresAt: pgtype.Timestamptz{Time: d.ExpiresAt, Valid: true},
		AppID:     appID,
		PoolID:    scope.Pool(ctx),
	})
	if err != nil {
		return fmt.Errorf("postgres: save trusted device: %w", err)
	}

	return nil
}

// FindByTokenHash implements auth.TrustedDeviceStore. The query filters expired
// rows, so a miss is ErrNotFound.
func (s *Store) FindByTokenHash(ctx context.Context, hash string) (auth.TrustedDevice, error) {
	row, err := s.q.FindTrustedDeviceByTokenHash(ctx, adb.FindTrustedDeviceByTokenHashParams{
		TokenHash: hash, PoolID: scope.Pool(ctx), AppID: applicationOn(ctx),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.TrustedDevice{}, auth.ErrNotFound
	}
	if err != nil {
		return auth.TrustedDevice{}, fmt.Errorf("postgres: find trusted device: %w", err)
	}
	d := auth.TrustedDevice{
		ID: row.ID, UserID: row.UserID, TokenHash: row.TokenHash,
		UserAgent: row.UserAgent, IP: row.Ip,
		CreatedAt: row.CreatedAt.Time, ExpiresAt: row.ExpiresAt.Time,
		PoolID: row.PoolID, AppID: row.AppID, Shared: row.Shared,
	}
	if row.LastUsedAt.Valid {
		t := row.LastUsedAt.Time
		d.LastUsedAt = &t
	}

	return d, nil
}

// Revoke implements auth.TrustedDeviceStore.
func (s *Store) Revoke(ctx context.Context, userID, id string) error {
	n, err := s.q.RevokeTrustedDevice(ctx, adb.RevokeTrustedDeviceParams{
		ID: id, UserID: userID, PoolID: scope.Pool(ctx), AppID: applicationOn(ctx),
	})
	if err != nil {
		return fmt.Errorf("postgres: revoke trusted device: %w", err)
	}
	if n == 0 {
		return auth.ErrNotFound
	}

	return nil
}

// RevokeAllTrustedDevices implements auth.TrustedDeviceRevoker.
func (s *Store) RevokeAllTrustedDevices(ctx context.Context, userID string) error {
	if err := s.q.RevokeAllTrustedDevices(ctx, adb.RevokeAllTrustedDevicesParams{
		UserID: userID, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: revoke trusted devices: %w", err)
	}

	return nil
}

// TouchTrustedDevice implements auth.TrustedDeviceToucher.
func (s *Store) TouchTrustedDevice(ctx context.Context, id string, now time.Time) error {
	n, err := s.q.TouchTrustedDevice(ctx, adb.TouchTrustedDeviceParams{
		Now: pgtype.Timestamptz{Time: now, Valid: true}, ID: id, PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return fmt.Errorf("postgres: touch trusted device: %w", err)
	}
	if n == 0 {
		return auth.ErrNotFound
	}

	return nil
}

// ListTrustedDevices implements auth.TrustedDeviceLister.
func (s *Store) ListTrustedDevices(ctx context.Context, userID string) ([]auth.TrustedDevice, error) {
	rows, err := s.q.ListTrustedDevices(ctx, adb.ListTrustedDevicesParams{
		UserID: userID, PoolID: scope.Pool(ctx), AppID: applicationOn(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list trusted devices: %w", err)
	}
	out := make([]auth.TrustedDevice, 0, len(rows))
	for _, row := range rows {
		d := auth.TrustedDevice{
			ID: row.ID, UserID: row.UserID, TokenHash: row.TokenHash,
			UserAgent: row.UserAgent, IP: row.Ip,
			CreatedAt: row.CreatedAt.Time, ExpiresAt: row.ExpiresAt.Time,
			PoolID: row.PoolID, AppID: row.AppID, Shared: row.Shared,
		}
		if row.LastUsedAt.Valid {
			t := row.LastUsedAt.Time
			d.LastUsedAt = &t
		}
		out = append(out, d)
	}

	return out, nil
}
