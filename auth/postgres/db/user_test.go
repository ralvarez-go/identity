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

func setupTestDB(t *testing.T) pgx.Tx { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	return testhelper.BeginTx(t, testPool)
}

// Helper to insert a test user directly into the database
func insertTestUser(t *testing.T, tx DBTX, email string) string {
	t.Helper()
	userID := uuid.New().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `INSERT INTO users (id, email, password_hash, created_at, updated_at)
	          VALUES ($1, $2, $3, now(), now())`

	_, err := tx.Exec(ctx, query, userID, email, "hashed_password")
	if err != nil {
		t.Fatalf("failed to insert test user: %v", err)
	}

	return userID
}

func TestListSessionsByUser(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "sessions@example.com")
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	// Create some refresh tokens (sessions)
	for range 2 {
		err := queries.SaveRefreshToken(ctx, SaveRefreshTokenParams{
			PoolID:    scope.DefaultPoolID,
			ID:        uuid.New().String(),
			UserID:    userID,
			AppID:     scope.DefaultApplicationID,
			Hash:      "hash_" + uuid.New().String()[:8],
			UserAgent: "Mozilla/5.0",
			Ip:        "192.168.1.1",
			CreatedAt: now,
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(30 * 24 * time.Hour), Valid: true},
		})
		if err != nil {
			t.Fatalf("failed to save refresh token: %v", err)
		}
	}

	sessions, err := queries.ListSessionsByUser(ctx, ListSessionsByUserParams{
		UserID: userID, PoolID: scope.DefaultPoolID, AppID: "",
	})
	if err != nil {
		t.Fatalf("failed to list sessions: %v", err)
	}

	if len(sessions) != 2 {
		t.Errorf("expected 2 sessions, got %d", len(sessions))
	}

	for _, session := range sessions {
		if session.Ip != "192.168.1.0" && session.Ip != "192.168.1.1" {
			t.Errorf("expected valid IP, got %s", session.Ip)
		}
	}
}

func TestRevokeAllAccessTokensForUser(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "revoke@example.com")

	// Create some access tokens
	for range 3 {
		err := queries.SaveAccessToken(ctx, SaveAccessTokenParams{
			PoolID:    scope.DefaultPoolID,
			ID:        uuid.New().String(),
			UserID:    userID,
			AppID:     scope.DefaultApplicationID,
			Hash:      "access_hash_" + uuid.New().String()[:8],
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true},
		})
		if err != nil {
			t.Fatalf("failed to save access token: %v", err)
		}
	}

	// Revoke all tokens
	err := queries.RevokeAllAccessTokens(ctx, RevokeAllAccessTokensParams{UserID: userID, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to revoke all access tokens: %v", err)
	}
}

func TestRevokeAllRefreshTokensForUser(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, tx, "revokerefresh@example.com")
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	// Create some refresh tokens
	for range 3 {
		err := queries.SaveRefreshToken(ctx, SaveRefreshTokenParams{
			PoolID:    scope.DefaultPoolID,
			ID:        uuid.New().String(),
			UserID:    userID,
			AppID:     scope.DefaultApplicationID,
			Hash:      "refresh_hash_" + uuid.New().String()[:8],
			UserAgent: "Mozilla/5.0",
			Ip:        "192.168.1.1",
			CreatedAt: now,
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(30 * 24 * time.Hour), Valid: true},
		})
		if err != nil {
			t.Fatalf("failed to save refresh token: %v", err)
		}
	}

	// Revoke all tokens
	err := queries.RevokeAllRefreshTokens(ctx, RevokeAllRefreshTokensParams{
		UserID: userID, PoolID: scope.DefaultPoolID,
	})
	if err != nil {
		t.Fatalf("failed to revoke all refresh tokens: %v", err)
	}
}
