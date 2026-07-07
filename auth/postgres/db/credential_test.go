package db

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/internal/testhelper"
)

func setupCredentialTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	cfg := testhelper.GetDBConfig()
	pool := testhelper.ConnectDB(t, cfg)
	testhelper.TruncateTables(t, pool, []string{
		"credentials",
		"users",
	})
	return pool
}

func TestSaveCredential(t *testing.T) {
	t.Parallel()
	pool := setupCredentialTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	userID := insertTestUser(t, pool, "cred@example.com")
	credID := uuid.New().String()

	err := queries.SaveCredential(ctx, SaveCredentialParams{
		ID:              credID,
		UserID:          userID,
		PublicKey:       []byte("publickey123"),
		AttestationType: "none",
		Transports:      "internal,usb",
		SignCount:       0,
	})

	if err != nil {
		t.Fatalf("failed to save credential: %v", err)
	}
}

func TestFindCredentialsByUserID(t *testing.T) {
	t.Parallel()
	pool := setupCredentialTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	userID := insertTestUser(t, pool, "findcred@example.com")

	// Create multiple credentials
	for range 3 {
		err := queries.SaveCredential(ctx, SaveCredentialParams{
			ID:              uuid.New().String(),
			UserID:          userID,
			PublicKey:       []byte("publickey" + uuid.New().String()[:8]),
			AttestationType: "none",
			Transports:      "internal",
			SignCount:       0,
		})
		if err != nil {
			t.Fatalf("failed to save credential: %v", err)
		}
	}

	creds, err := queries.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		t.Fatalf("failed to find credentials by user ID: %v", err)
	}

	if len(creds) != 3 {
		t.Errorf("expected 3 credentials, got %d", len(creds))
	}
}

func TestDeleteCredential(t *testing.T) {
	t.Parallel()
	pool := setupCredentialTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	userID := insertTestUser(t, pool, "delcred@example.com")
	credID := uuid.New().String()

	err := queries.SaveCredential(ctx, SaveCredentialParams{
		ID:              credID,
		UserID:          userID,
		PublicKey:       []byte("publickey123"),
		AttestationType: "none",
		Transports:      "internal",
		SignCount:       0,
	})
	if err != nil {
		t.Fatalf("failed to save credential: %v", err)
	}

	err = queries.DeleteCredential(ctx, DeleteCredentialParams{
		ID: credID,
	})
	if err != nil {
		t.Fatalf("failed to delete credential: %v", err)
	}

	creds, err := queries.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		t.Fatalf("failed to find credentials: %v", err)
	}

	if len(creds) != 0 {
		t.Errorf("expected 0 credentials after deletion, got %d", len(creds))
	}
}

func TestUpdateCredentialSignCount(t *testing.T) {
	t.Parallel()
	pool := setupCredentialTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	userID := insertTestUser(t, pool, "updatecred@example.com")
	credID := uuid.New().String()

	err := queries.SaveCredential(ctx, SaveCredentialParams{
		ID:              credID,
		UserID:          userID,
		PublicKey:       []byte("publickey123"),
		AttestationType: "none",
		Transports:      "internal",
		SignCount:       0,
	})
	if err != nil {
		t.Fatalf("failed to save credential: %v", err)
	}

	// Update sign count
	err = queries.UpdateCredentialSignCount(ctx, UpdateCredentialSignCountParams{
		ID:        credID,
		SignCount: 42,
	})
	if err != nil {
		t.Fatalf("failed to update credential sign count: %v", err)
	}
}
