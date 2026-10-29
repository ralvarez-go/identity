package postgres

import (
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
)

//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_SessionsCodesAndAuditStayInTheirPool(t *testing.T) {
	ctx := t.Context()
	pool := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
	userA := testhelper.NewUser(t, testPool, poolA)
	testhelper.NewApplication(t, testPool, poolA)
	a, b := scope.WithPool(ctx, poolA), scope.WithPool(ctx, poolB)
	store := NewStore(pool, WithRowLevelSecurity())
	now := time.Now().UTC().Truncate(time.Microsecond)
	token := func() auth.RefreshToken {
		id := uuid.New().String()

		return auth.RefreshToken{
			ID:               id,
			UserID:           userA,
			Hash:             "h-" + id,
			CreatedAt:        now,
			ExpiresAt:        now.Add(time.Hour),
			SessionStartedAt: now,
		}
	}

	// Refresh tokens.
	own := token()
	if err := store.SaveRefreshToken(a, own); err != nil {
		t.Fatalf("SaveRefreshToken in the owning pool under row-level security: %v", err)
	}
	if _, err := store.FindRefreshTokenByHash(a, own.Hash); err != nil {
		t.Errorf("FindRefreshTokenByHash in the owning pool: %v", err)
	}
	if _, err := store.FindRefreshTokenByHash(b, own.Hash); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("FindRefreshTokenByHash from another pool = %v, want auth.ErrNotFound", err)
	}
	if got, _ := store.ListSessionsByUser(b, userA); len(got) != 0 {
		t.Errorf("ListSessionsByUser from another pool = %d sessions, want 0", len(got))
	}
	_ = store.RevokeRefreshToken(b, own.ID)
	_ = store.RevokeAllRefreshTokens(b, userA)
	if got, err := store.FindRefreshTokenByHash(a, own.Hash); err != nil || got.RevokedAt != nil {
		t.Errorf("the session was revoked from another pool: %+v, %v", got, err)
	}
	if err := store.SaveRefreshToken(b, token()); err == nil {
		t.Error("a session was saved for another pool's user, want the policy to refuse it")
	}

	// Backup codes: the write runs in a transaction that carries the pool.
	if err := store.SaveBackupCodes(a, userA, []string{"c1", "c2"}); err != nil {
		t.Fatalf("SaveBackupCodes in the owning pool: %v", err)
	}
	if _, err := store.FindBackupCodeByHash(a, userA, "c1"); err != nil {
		t.Errorf("FindBackupCodeByHash in the owning pool: %v", err)
	}
	if _, err := store.FindBackupCodeByHash(b, userA, "c1"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("FindBackupCodeByHash from another pool = %v, want auth.ErrNotFound", err)
	}
	_ = store.DeleteAllBackupCodes(b, userA)
	if _, err := store.FindBackupCodeByHash(a, userA, "c2"); err != nil {
		t.Errorf("the codes were deleted from another pool: %v", err)
	}
	if err := store.SaveBackupCodes(b, userA, []string{"x"}); err == nil {
		t.Error("codes were saved for another pool's user, want the policy to refuse it")
	}

	// Audit.
	if err := store.RecordAudit(a, auth.AuditEvent{Action: "auth.login", Outcome: auth.AuditSuccess}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	if got, _ := store.ListAudit(b, auth.AuditFilter{}); len(got) != 0 {
		t.Errorf("ListAudit from another pool = %d events, want 0", len(got))
	}
	if got, _ := store.ListAudit(a, auth.AuditFilter{}); len(got) != 1 {
		t.Errorf("ListAudit in the owning pool = %d events, want 1", len(got))
	}

	// A store that sets no pool is refused outright.
	if err := NewStore(pool).SaveRefreshToken(a, token()); err == nil {
		t.Error("a store that sets no pool saved a session under row-level security, want the policy to refuse it")
	}
}
