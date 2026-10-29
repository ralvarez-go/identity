package memory_test

import (
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/memory"
)

func TestTrustedDevices_RevokeSharedByPool(t *testing.T) {
	t.Parallel()

	const (
		poolA = "00000000-0000-7000-8000-00000000000e"
		poolB = "00000000-0000-7000-8000-00000000000f"
	)
	appA, appB := uuid.New().String(), uuid.New().String()
	user := uuid.New().String()
	store := memory.NewTrustedDevices()

	save := func(pool, app string, shared bool) string {
		t.Helper()
		hash := "td-" + uuid.New().String()
		if err := store.Save(revokeCtx(pool, app), auth.TrustedDevice{
			ID: uuid.New().String(), UserID: user, TokenHash: hash,
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Shared: shared,
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}

		return hash
	}
	sharedA := save(poolA, appA, true)
	privateA := save(poolA, appA, false)
	sharedB := save(poolB, appB, true)

	if err := store.RevokeSharedByPool(revokeCtx(poolA, appA), poolA); err != nil {
		t.Fatalf("RevokeSharedByPool: %v", err)
	}
	if _, err := store.FindByTokenHash(revokeCtx(poolA, appA), sharedA); err == nil {
		t.Error("a shared device of pool A is still found")
	}
	if _, err := store.FindByTokenHash(revokeCtx(poolA, appA), privateA); err != nil {
		t.Errorf("an application device of pool A was revoked: %v", err)
	}
	if _, err := store.FindByTokenHash(revokeCtx(poolB, appB), sharedB); err != nil {
		t.Errorf("a shared device of another pool was revoked: %v", err)
	}
}

func TestTrustedDevices_RevokeUserApplication(t *testing.T) {
	t.Parallel()

	const pool = "00000000-0000-7000-8000-000000000010"
	appX, appY := uuid.New().String(), uuid.New().String()
	user, other := uuid.New().String(), uuid.New().String()
	store := memory.NewTrustedDevices()

	save := func(app, owner string, shared bool) string {
		t.Helper()
		hash := "td-" + uuid.New().String()
		if err := store.Save(revokeCtx(pool, app), auth.TrustedDevice{
			ID: uuid.New().String(), UserID: owner, TokenHash: hash,
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Shared: shared,
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}

		return hash
	}
	atX := save(appX, user, false)
	shared := save(appX, user, true)
	atY := save(appY, user, false)
	otherAtX := save(appX, other, false)

	if err := store.RevokeUserApplication(revokeCtx(pool, appX), pool, user, appX); err != nil {
		t.Fatalf("RevokeUserApplication: %v", err)
	}
	if _, err := store.FindByTokenHash(revokeCtx(pool, appX), atX); err == nil {
		t.Error("the user's device of X is still found")
	}
	if _, err := store.FindByTokenHash(revokeCtx(pool, appX), shared); err == nil {
		t.Error("the user's shared device is still found")
	}
	if _, err := store.FindByTokenHash(revokeCtx(pool, appY), atY); err != nil {
		t.Errorf("the user's device of Y was revoked: %v", err)
	}
	if _, err := store.FindByTokenHash(revokeCtx(pool, appX), otherAtX); err != nil {
		t.Errorf("another user's device of X was revoked: %v", err)
	}
}
