package db

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
)

func setupTokenTestDB(t *testing.T) pgx.Tx { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	return testhelper.BeginTx(t, testPool)
}

func TestSaveAccessToken(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "accesstoken@example.com")
	tokenID := uuid.New().String()
	expiresAt := pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true}

	err := queries.SaveAccessToken(ctx, SaveAccessTokenParams{
		PoolID:    scope.DefaultPoolID,
		ID:        tokenID,
		UserID:    userID,
		AppID:     scope.DefaultApplicationID,
		Hash:      "token_hash_123",
		ExpiresAt: expiresAt,
	})

	if err != nil {
		t.Fatalf("failed to save access token: %v", err)
	}
}

func TestIsAccessTokenActive(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "tokenactive@example.com")
	tokenID := uuid.New().String()
	expiresAt := pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true}

	err := queries.SaveAccessToken(ctx, SaveAccessTokenParams{
		PoolID:    scope.DefaultPoolID,
		ID:        tokenID,
		UserID:    userID,
		AppID:     scope.DefaultApplicationID,
		Hash:      "active_token_hash",
		ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatalf("failed to save access token: %v", err)
	}

	isActive, err := queries.IsAccessTokenActive(
		ctx,
		IsAccessTokenActiveParams{ID: tokenID, PoolID: scope.DefaultPoolID, AppID: ""},
	)
	if err != nil {
		t.Fatalf("failed to check if token is active: %v", err)
	}

	if !isActive {
		t.Error("expected token to be active")
	}
}

func TestSaveRefreshToken(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "refreshtoken@example.com")
	tokenID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	expiresAt := pgtype.Timestamptz{Time: time.Now().Add(30 * 24 * time.Hour), Valid: true}

	err := queries.SaveRefreshToken(ctx, SaveRefreshTokenParams{
		PoolID:    scope.DefaultPoolID,
		ID:        tokenID,
		UserID:    userID,
		AppID:     scope.DefaultApplicationID,
		Hash:      "refresh_token_hash",
		UserAgent: "Mozilla/5.0",
		Ip:        "192.168.1.1",
		CreatedAt: now,
		ExpiresAt: expiresAt,
	})

	if err != nil {
		t.Fatalf("failed to save refresh token: %v", err)
	}
}

func TestFindRefreshTokenByHash(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "findrefresh@example.com")
	tokenID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	expiresAt := pgtype.Timestamptz{Time: time.Now().Add(30 * 24 * time.Hour), Valid: true}
	tokenHash := "lookup_refresh_token"

	err := queries.SaveRefreshToken(ctx, SaveRefreshTokenParams{
		PoolID:    scope.DefaultPoolID,
		ID:        tokenID,
		UserID:    userID,
		AppID:     scope.DefaultApplicationID,
		Hash:      tokenHash,
		UserAgent: "Mozilla/5.0",
		Ip:        "192.168.1.1",
		CreatedAt: now,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatalf("failed to save refresh token: %v", err)
	}

	token, err := queries.FindRefreshTokenByHash(ctx, FindRefreshTokenByHashParams{
		Hash:   tokenHash,
		PoolID: scope.DefaultPoolID,
		AppID:  "",
	})
	if err != nil {
		t.Fatalf("failed to find refresh token by hash: %v", err)
	}

	if token.ID != tokenID {
		t.Errorf("expected token ID %s, got %s", tokenID, token.ID)
	}
}

func TestSaveOTT(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "ottuser@example.com")
	tokenID := uuid.New().String()
	expiresAt := pgtype.Timestamptz{Time: time.Now().Add(15 * time.Minute), Valid: true}

	err := queries.SaveOTT(ctx, SaveOTTParams{
		PoolID:    scope.DefaultPoolID,
		ID:        tokenID,
		UserID:    userID,
		AppID:     scope.DefaultApplicationID,
		Kind:      "email_verification",
		Hash:      "ott_hash_123",
		ExpiresAt: expiresAt,
	})

	if err != nil {
		t.Fatalf("failed to save OTT: %v", err)
	}
}

func TestFindOTTByHash(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "findott@example.com")
	tokenID := uuid.New().String()
	expiresAt := pgtype.Timestamptz{Time: time.Now().Add(15 * time.Minute), Valid: true}
	ottHash := "ott_lookup_hash"

	err := queries.SaveOTT(ctx, SaveOTTParams{
		PoolID:    scope.DefaultPoolID,
		ID:        tokenID,
		UserID:    userID,
		AppID:     scope.DefaultApplicationID,
		Kind:      "password_reset",
		Hash:      ottHash,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatalf("failed to save OTT: %v", err)
	}

	token, err := queries.FindOTTByHash(ctx, FindOTTByHashParams{
		Hash:   ottHash,
		Kind:   "password_reset",
		PoolID: scope.DefaultPoolID,
		AppID:  "",
	})
	if err != nil {
		t.Fatalf("failed to find OTT by hash: %v", err)
	}

	if token.ID != tokenID {
		t.Errorf("expected token ID %s, got %s", tokenID, token.ID)
	}

	if token.Kind != "password_reset" {
		t.Errorf("expected kind 'password_reset', got %s", token.Kind)
	}
}

func TestInsertBackupCode(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "backupcode@example.com")

	err := queries.InsertBackupCode(ctx, InsertBackupCodeParams{
		PoolID: scope.DefaultPoolID,
		ID:     uuid.New().String(),
		UserID: userID,
		Hash:   "backup_code_hash",
	})

	if err != nil {
		t.Fatalf("failed to insert backup code: %v", err)
	}
}

func TestFindBackupCodeByHash(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "findbackup@example.com")
	codeHash := "backup_code_lookup_hash"

	err := queries.InsertBackupCode(ctx, InsertBackupCodeParams{
		PoolID: scope.DefaultPoolID,
		ID:     uuid.New().String(),
		UserID: userID,
		Hash:   codeHash,
	})
	if err != nil {
		t.Fatalf("failed to insert backup code: %v", err)
	}

	code, err := queries.FindBackupCodeByHash(ctx, FindBackupCodeByHashParams{
		PoolID: scope.DefaultPoolID,
		Hash:   codeHash,
		UserID: userID,
	})
	if err != nil {
		t.Fatalf("failed to find backup code by hash: %v", err)
	}

	if code.Hash != codeHash {
		t.Errorf("expected hash %s, got %s", codeHash, code.Hash)
	}
}

func TestMarkBackupCodeUsed(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "markused@example.com")
	codeID := uuid.New().String()

	err := queries.InsertBackupCode(ctx, InsertBackupCodeParams{
		PoolID: scope.DefaultPoolID,
		ID:     codeID,
		UserID: userID,
		Hash:   "mark_used_hash",
	})
	if err != nil {
		t.Fatalf("failed to insert backup code: %v", err)
	}

	n, err := queries.MarkBackupCodeUsed(ctx, MarkBackupCodeUsedParams{ID: codeID, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to mark backup code as used: %v", err)
	}
	if n != 1 {
		t.Errorf("first mark affected %d rows, want 1", n)
	}
	if n, err = queries.MarkBackupCodeUsed(ctx, MarkBackupCodeUsedParams{
		ID: codeID, PoolID: scope.DefaultPoolID,
	}); err != nil || n != 0 {
		t.Errorf("second mark = (%d, %v), want (0, nil)", n, err)
	}
}

func TestDeleteBackupCodesForUser(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "deletebackup@example.com")

	// Insert multiple backup codes
	for range 3 {
		err := queries.InsertBackupCode(ctx, InsertBackupCodeParams{
			PoolID: scope.DefaultPoolID,
			ID:     uuid.New().String(),
			UserID: userID,
			Hash:   "hash_" + uuid.New().String()[:8],
		})
		if err != nil {
			t.Fatalf("failed to insert backup code: %v", err)
		}
	}

	// Delete all backup codes for user
	err := queries.DeleteBackupCodesForUser(ctx, DeleteBackupCodesForUserParams{
		UserID: userID, PoolID: scope.DefaultPoolID,
	})
	if err != nil {
		t.Fatalf("failed to delete backup codes: %v", err)
	}
}

func TestRevokeAccessToken(t *testing.T) {
	t.Parallel()
	tx := setupTokenTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "revokeaccess@example.com")
	tokenID := uuid.New().String()
	expiresAt := pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true}

	err := queries.SaveAccessToken(ctx, SaveAccessTokenParams{
		PoolID:    scope.DefaultPoolID,
		ID:        tokenID,
		UserID:    userID,
		AppID:     scope.DefaultApplicationID,
		Hash:      "revoke_token_hash",
		ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatalf("failed to save access token: %v", err)
	}

	err = queries.RevokeAccessToken(ctx, RevokeAccessTokenParams{ID: tokenID, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to revoke access token: %v", err)
	}

	// Verify token is revoked
	isActive, err := queries.IsAccessTokenActive(
		ctx,
		IsAccessTokenActiveParams{ID: tokenID, PoolID: scope.DefaultPoolID, AppID: ""},
	)
	if err != nil {
		t.Fatalf("failed to check if token is active: %v", err)
	}

	if isActive {
		t.Error("expected token to be revoked (inactive)")
	}
}
