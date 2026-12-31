// Package storetest holds the conformance suite shared by invitation/memory and
// invitation/postgres.
package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"go.ralva.dev/identity/v3/invitation"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/tokenhash"
)

func testTokenHash() string {
	return tokenhash.Sum(uuid.Must(uuid.NewV7()).String())
}

// Fixture provides a fresh store, its scoped context, and a test-created user
// ID for MarkAccepted.
type Fixture struct {
	Store  invitation.Repository
	Ctx    context.Context
	UserID string
	AppID  string
	RoleID string
}

// Run exercises the full invitation.Repository contract.
func Run(t *testing.T, newFixture func(t *testing.T) Fixture) {
	t.Helper()

	t.Run("create_get_list", func(t *testing.T) {
		f := newFixture(t)
		hash := testTokenHash()
		id := uuid.Must(uuid.NewV7()).String()
		now := time.Now().UTC()
		created, err := f.Store.Create(f.Ctx, invitation.CreateParams{
			ID:        id,
			AppID:     f.AppID,
			Email:     "  New.User@Example.COM ",
			Name:      "New User",
			TokenHash: hash,
			RoleIDs:   []string{f.RoleID},
			InvitedBy: f.UserID,
			ExpiresAt: now.Add(24 * time.Hour),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if created.Email != "new.user@example.com" {
			t.Fatalf("canonical email = %q, want new.user@example.com", created.Email)
		}
		if len(created.RoleIDs) != 1 || created.RoleIDs[0] != f.RoleID {
			t.Fatalf("RoleIDs = %v, want [%s]", created.RoleIDs, f.RoleID)
		}

		// Duplicate live invitation for the same email in the same app fails.
		hash2 := testTokenHash()
		_, err = f.Store.Create(f.Ctx, invitation.CreateParams{
			ID:        uuid.Must(uuid.NewV7()).String(),
			AppID:     f.AppID,
			Email:     "new.user@example.com",
			Name:      "Dup",
			TokenHash: hash2,
			ExpiresAt: now.Add(24 * time.Hour),
		})
		if !errors.Is(err, invitation.ErrAlreadyPending) {
			t.Fatalf("duplicate Create err = %v, want ErrAlreadyPending", err)
		}

		got, err := f.Store.GetByID(f.Ctx, id)
		if err != nil || got.ID != id {
			t.Fatalf("GetByID = %v, %v", got, err)
		}
		byHash, err := f.Store.GetByTokenHash(f.Ctx, hash)
		if err != nil || byHash.ID != id {
			t.Fatalf("GetByTokenHash = %v, %v", byHash, err)
		}
		pending, err := f.Store.GetPendingByEmail(f.Ctx, "NEW.USER@example.com")
		if err != nil || pending.ID != id {
			t.Fatalf("GetPendingByEmail = %v, %v", pending, err)
		}
		list, err := f.Store.List(f.Ctx, invitation.ListFilter{Status: invitation.StatusPending}, 10, now)
		if err != nil || len(list) != 1 {
			t.Fatalf("List pending = %d items, err=%v", len(list), err)
		}

		// RefreshToken rotates the hash and expiry.
		newHash := testTokenHash()
		refreshed, err := f.Store.RefreshToken(f.Ctx, invitation.RefreshTokenParams{
			ID:        id,
			TokenHash: newHash,
			ExpiresAt: now.Add(48 * time.Hour),
		})
		if err != nil || refreshed.TokenHash != newHash {
			t.Fatalf("RefreshToken = %v, %v", refreshed, err)
		}
		if _, err := f.Store.GetByTokenHash(f.Ctx, hash); !errors.Is(err, invitation.ErrNotFound) {
			t.Fatalf("old hash still found: err=%v", err)
		}
	})

	t.Run("accept_and_prevent_reuse", func(t *testing.T) {
		f := newFixture(t)
		hash := testTokenHash()
		now := time.Now().UTC()
		id := uuid.Must(uuid.NewV7()).String()
		_, err := f.Store.Create(f.Ctx, invitation.CreateParams{
			ID:        id,
			AppID:     f.AppID,
			Email:     "accept@example.com",
			Name:      "Accept Me",
			TokenHash: hash,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}

		if err := f.Store.MarkAccepted(f.Ctx, id, f.UserID, now); err != nil {
			t.Fatalf("MarkAccepted: %v", err)
		}
		if err := f.Store.MarkAccepted(f.Ctx, id, f.UserID, now); !errors.Is(err, invitation.ErrAlreadyAccepted) {
			t.Fatalf("second MarkAccepted = %v, want ErrAlreadyAccepted", err)
		}
		if err := f.Store.Revoke(f.Ctx, id, now); !errors.Is(err, invitation.ErrAlreadyAccepted) {
			t.Fatalf("Revoke accepted = %v, want ErrAlreadyAccepted", err)
		}
		hash2 := testTokenHash()
		if _, err := f.Store.RefreshToken(f.Ctx, invitation.RefreshTokenParams{
			ID: id, TokenHash: hash2, ExpiresAt: now.Add(time.Hour),
		}); !errors.Is(err, invitation.ErrAlreadyAccepted) {
			t.Fatalf("RefreshToken accepted = %v, want ErrAlreadyAccepted", err)
		}
	})

	t.Run("revoke_and_reinvite", func(t *testing.T) {
		f := newFixture(t)
		hash := testTokenHash()
		now := time.Now().UTC()
		id := uuid.Must(uuid.NewV7()).String()
		_, err := f.Store.Create(f.Ctx, invitation.CreateParams{
			ID:        id,
			AppID:     f.AppID,
			Email:     "revoke@example.com",
			Name:      "Revoke Me",
			TokenHash: hash,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := f.Store.Revoke(f.Ctx, id, now); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if err := f.Store.Revoke(f.Ctx, id, now); !errors.Is(err, invitation.ErrNotFound) {
			t.Fatalf("second Revoke = %v, want ErrNotFound", err)
		}
		if err := f.Store.MarkAccepted(f.Ctx, id, f.UserID, now); !errors.Is(err, invitation.ErrRevoked) {
			t.Fatalf("MarkAccepted revoked = %v, want ErrRevoked", err)
		}

		// Re-inviting after revocation succeeds.
		hash2 := testTokenHash()
		_, err = f.Store.Create(f.Ctx, invitation.CreateParams{
			ID:        uuid.Must(uuid.NewV7()).String(),
			AppID:     f.AppID,
			Email:     "revoke@example.com",
			Name:      "Revoke Me Again",
			TokenHash: hash2,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("re-invite Create: %v", err)
		}
	})

	t.Run("expired_cannot_accept", func(t *testing.T) {
		f := newFixture(t)
		hash := testTokenHash()
		now := time.Now().UTC()
		id := uuid.Must(uuid.NewV7()).String()
		_, err := f.Store.Create(f.Ctx, invitation.CreateParams{
			ID:        id,
			AppID:     f.AppID,
			Email:     "expired@example.com",
			Name:      "Expired",
			TokenHash: hash,
			ExpiresAt: now.Add(-time.Minute),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := f.Store.MarkAccepted(f.Ctx, id, f.UserID, now); !errors.Is(err, invitation.ErrExpired) {
			t.Fatalf("MarkAccepted expired = %v, want ErrExpired", err)
		}
		list, err := f.Store.List(f.Ctx, invitation.ListFilter{Status: invitation.StatusExpired}, 10, now)
		if err != nil || len(list) != 1 || list[0].ID != id {
			t.Fatalf("List expired = %v, err=%v", list, err)
		}
	})

	t.Run("pool_isolation", func(t *testing.T) {
		f := newFixture(t)
		hash := testTokenHash()
		now := time.Now().UTC()
		id := uuid.Must(uuid.NewV7()).String()
		_, err := f.Store.Create(f.Ctx, invitation.CreateParams{
			ID:        id,
			AppID:     f.AppID,
			Email:     "iso@example.com",
			Name:      "Iso",
			TokenHash: hash,
			ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		otherCtx := scope.WithPool(context.Background(), "00000000-0000-7000-8000-0000000000f9")
		if _, err := f.Store.GetByID(otherCtx, id); !errors.Is(err, invitation.ErrNotFound) {
			t.Fatalf("cross-pool GetByID = %v, want ErrNotFound", err)
		}
	})
}
