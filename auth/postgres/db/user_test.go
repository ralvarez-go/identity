package db

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/internal/testhelper"
)

func setupTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	cfg := testhelper.GetDBConfig()
	pool := testhelper.ConnectDB(t, cfg)
	testhelper.TruncateTables(t, pool, []string{
		"credentials",
		"backup_codes",
		"one_time_tokens",
		"refresh_tokens",
		"access_tokens",
		"role_permissions",
		"user_roles",
		"roles",
		"permissions",
		"users",
	})
	return pool
}

// Helper to insert a test user directly into the database
func insertTestUser(t *testing.T, pool *pgxpool.Pool, email string) string {
	t.Helper()
	userID := uuid.New().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `INSERT INTO users (id, email, password_hash, created_at, updated_at)
	          VALUES ($1, $2, $3, now(), now())`

	_, err := pool.Exec(ctx, query, userID, email, "hashed_password")
	if err != nil {
		t.Fatalf("failed to insert test user: %v", err)
	}

	return userID
}

func TestListSessionsByUser(t *testing.T) {
	t.Parallel()
	pool := setupTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	userID := insertTestUser(t, pool, "sessions@example.com")
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	// Create some refresh tokens (sessions)
	for range 2 {
		err := queries.SaveRefreshToken(ctx, SaveRefreshTokenParams{
			ID:        uuid.New().String(),
			UserID:    userID,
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

	sessions, err := queries.ListSessionsByUser(ctx, userID)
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
	pool := setupTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	userID := insertTestUser(t, pool, "revoke@example.com")

	// Create some access tokens
	for range 3 {
		err := queries.SaveAccessToken(ctx, SaveAccessTokenParams{
			ID:        uuid.New().String(),
			UserID:    userID,
			Hash:      "access_hash_" + uuid.New().String()[:8],
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true},
		})
		if err != nil {
			t.Fatalf("failed to save access token: %v", err)
		}
	}

	// Revoke all tokens
	err := queries.RevokeAllAccessTokens(ctx, userID)
	if err != nil {
		t.Fatalf("failed to revoke all access tokens: %v", err)
	}
}

func TestRevokeAllRefreshTokensForUser(t *testing.T) {
	t.Parallel()
	pool := setupTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	userID := insertTestUser(t, pool, "revokerefresh@example.com")
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	// Create some refresh tokens
	for range 3 {
		err := queries.SaveRefreshToken(ctx, SaveRefreshTokenParams{
			ID:        uuid.New().String(),
			UserID:    userID,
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
	err := queries.RevokeAllRefreshTokens(ctx, userID)
	if err != nil {
		t.Fatalf("failed to revoke all refresh tokens: %v", err)
	}
}
