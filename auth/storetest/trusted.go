package storetest

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// TrustedDeviceStore is the trusted-device surface both adapters implement.
type TrustedDeviceStore interface {
	auth.TrustedDeviceStore
	trustedExtras
}

// trustedExtras groups the optional capabilities the suite exercises.
type trustedExtras interface {
	auth.TrustedDeviceLister
	auth.TrustedDeviceToucher
	auth.TrustedDeviceRevoker
}

// RunTrustedDevices holds a store to the remembered-device behavior. newUser
// creates the user row the Postgres store needs and returns its id.
func RunTrustedDevices(t *testing.T, store TrustedDeviceStore, newUser func() string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	user := newUser()
	device := auth.TrustedDevice{
		ID: uuid.New().String(), UserID: user, TokenHash: "hash-" + user,
		UserAgent: "ua", IP: "203.0.113.9", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := store.Save(ctx, device); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.FindByTokenHash(ctx, device.TokenHash)
	if err != nil || got.ID != device.ID || got.UserID != user {
		t.Fatalf("FindByTokenHash = %+v, %v", got, err)
	}
	if list, err := store.ListTrustedDevices(ctx, user); err != nil || len(list) != 1 {
		t.Fatalf("ListTrustedDevices = %d, %v; want 1", len(list), err)
	}

	// An expired device is a miss and is not listed.
	expired := auth.TrustedDevice{
		ID: uuid.New().String(), UserID: user, TokenHash: "expired-" + user,
		CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
	}
	if err := store.Save(ctx, expired); err != nil {
		t.Fatalf("Save expired: %v", err)
	}
	if _, err := store.FindByTokenHash(ctx, expired.TokenHash); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("expired find = %v, want ErrNotFound", err)
	}
	if list, _ := store.ListTrustedDevices(ctx, user); len(list) != 1 {
		t.Errorf("expired listed: %d", len(list))
	}

	if err := store.TouchTrustedDevice(ctx, device.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("Touch: %v", err)
	}
	if got, _ := store.FindByTokenHash(ctx, device.TokenHash); got.LastUsedAt == nil {
		t.Error("last_used_at not recorded")
	}

	if err := store.Revoke(ctx, uuid.New().String(), device.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("revoke another user = %v, want ErrNotFound", err)
	}
	if err := store.Revoke(ctx, user, device.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := store.FindByTokenHash(ctx, device.TokenHash); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("after revoke = %v, want ErrNotFound", err)
	}

	second := auth.TrustedDevice{
		ID: uuid.New().String(), UserID: user, TokenHash: "second-" + user,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := store.Save(ctx, second); err != nil {
		t.Fatalf("Save second: %v", err)
	}
	if err := store.RevokeAllTrustedDevices(ctx, user); err != nil {
		t.Fatalf("RevokeAll: %v", err)
	}
	if list, _ := store.ListTrustedDevices(ctx, user); len(list) != 0 {
		t.Errorf("after RevokeAll: %d", len(list))
	}
}

// RunTrustedDevicesPoolIsolation holds a remembered-device store to the pool
// boundary: a device saved in one pool is not found, listed, touched or revoked
// from another, even with row-level security off.
func RunTrustedDevicesPoolIsolation(
	t *testing.T, store TrustedDeviceStore, newPool func() string, newUserInPool func(pool string) string,
) {
	t.Helper()

	ctx := context.Background()
	poolA, poolB := newPool(), newPool()
	userA := newUserInPool(poolA)
	a, b := scope.WithPool(ctx, poolA), scope.WithPool(ctx, poolB)
	now := time.Now().UTC()
	device := auth.TrustedDevice{
		ID: uuid.New().String(), UserID: userA, TokenHash: "pool-" + uuid.New().String(),
		UserAgent: "ua", IP: "203.0.113.10", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := store.Save(a, device); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := store.FindByTokenHash(b, device.TokenHash); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("FindByTokenHash from another pool = %v, want ErrNotFound", err)
	}
	if list, err := store.ListTrustedDevices(b, userA); err != nil || len(list) != 0 {
		t.Errorf("ListTrustedDevices from another pool = %d, %v; want 0", len(list), err)
	}
	if err := store.TouchTrustedDevice(b, device.ID, now.Add(time.Minute)); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("TouchTrustedDevice from another pool = %v, want ErrNotFound", err)
	}
	if err := store.Revoke(b, userA, device.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("Revoke from another pool = %v, want ErrNotFound", err)
	}
	if err := store.RevokeAllTrustedDevices(b, userA); err != nil {
		t.Errorf("RevokeAllTrustedDevices from another pool = %v, want nil", err)
	}
	if _, err := store.FindByTokenHash(a, device.TokenHash); err != nil {
		t.Errorf("another pool removed the device: %v", err)
	}
	if err := store.Revoke(a, userA, device.ID); err != nil {
		t.Fatalf("Revoke in its pool: %v", err)
	}
}
