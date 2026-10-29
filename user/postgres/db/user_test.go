package db

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/user"
)

func setupTestDB(t *testing.T) pgx.Tx { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	return testhelper.BeginTx(t, testPool)
}

// Helper to insert a test user directly via SaveUser and return its ID.
func insertTestUser(t *testing.T, queries *Queries, email string) string {
	t.Helper()
	userID := uuid.New().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	err := queries.SaveUser(ctx, SaveUserParams{
		PoolID:       scope.DefaultPoolID,
		ID:           userID,
		Email:        email,
		Name:         "Test User",
		PasswordHash: "hashed_password",
		Status:       user.StatusActive,
		CreatedAt:    now,
		UpdatedAt:    now,
	})
	if err != nil {
		t.Fatalf("failed to save test user: %v", err)
	}

	return userID
}

func TestSaveAndFindUserByID(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, queries, "findbyid@example.com")

	got, err := queries.FindUserByID(ctx, FindUserByIDParams{ID: userID, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to find user by id: %v", err)
	}
	if got.ID != userID {
		t.Errorf("expected id %q, got %q", userID, got.ID)
	}
	if got.Email != "findbyid@example.com" {
		t.Errorf("expected email findbyid@example.com, got %q", got.Email)
	}
}

func TestFindUserByEmail(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, queries, "findbyemail@example.com")

	got, err := queries.FindUserByEmail(
		ctx,
		FindUserByEmailParams{Email: "findbyemail@example.com", PoolID: scope.DefaultPoolID},
	)
	if err != nil {
		t.Fatalf("failed to find user by email: %v", err)
	}
	if got.ID != userID {
		t.Errorf("expected id %q, got %q", userID, got.ID)
	}
}

func TestFindUserByEmail_NotFound(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	_, err := queries.FindUserByEmail(
		ctx,
		FindUserByEmailParams{Email: "doesnotexist@example.com", PoolID: scope.DefaultPoolID},
	)
	if err == nil {
		t.Fatal("expected error for missing user, got nil")
	}
}

func TestFindUsersByIDs(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	id1 := insertTestUser(t, queries, "batch1@example.com")
	id2 := insertTestUser(t, queries, "batch2@example.com")
	insertTestUser(t, queries, "batch3@example.com") // not requested

	got, err := queries.FindUsersByIDs(ctx, FindUsersByIDsParams{Ids: []string{id1, id2}, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to find users by ids: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 users, got %d", len(got))
	}
}

func TestListUsers(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	for range 3 {
		insertTestUser(t, queries, uuid.New().String()+"@example.com")
	}

	got, err := queries.ListUsers(ctx, ListUsersParams{PageLimit: 2, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to list users: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 users (page limit), got %d", len(got))
	}
}

func TestListUsers_Cursor(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	for range 3 {
		insertTestUser(t, queries, uuid.New().String()+"@example.com")
	}

	first, err := queries.ListUsers(ctx, ListUsersParams{PageLimit: 2, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to list first page: %v", err)
	}
	if len(first) != 2 {
		t.Fatalf("expected 2 users on first page, got %d", len(first))
	}

	last := first[len(first)-1]
	parsedID, err := uuid.Parse(last.ID)
	if err != nil {
		t.Fatalf("failed to parse cursor id: %v", err)
	}
	second, err := queries.ListUsers(ctx, ListUsersParams{
		PoolID:         scope.DefaultPoolID,
		PageLimit:      2,
		AfterCreatedAt: last.CreatedAt,
		AfterID:        pgtype.UUID{Bytes: parsedID, Valid: true},
	})
	if err != nil {
		t.Fatalf("failed to list second page: %v", err)
	}
	if len(second) != 1 {
		t.Fatalf("expected 1 user on second page, got %d", len(second))
	}
	for _, u := range second {
		if u.ID == last.ID {
			t.Errorf("second page repeated user %q from first page", u.ID)
		}
	}
}

func TestSearchUsersByEmail(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	insertTestUser(t, queries, "search-match@example.com")
	insertTestUser(t, queries, "unrelated@other.com")

	got, err := queries.SearchUsersByEmail(ctx, SearchUsersByEmailParams{
		PoolID:       scope.DefaultPoolID,
		EmailPattern: "search-%",
		ResultLimit:  10,
	})
	if err != nil {
		t.Fatalf("failed to search users by email: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 matching user, got %d", len(got))
	}
	if got[0].Email != "search-match@example.com" {
		t.Errorf("expected search-match@example.com, got %q", got[0].Email)
	}
}

func TestUpdateUser(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, queries, "update@example.com")
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	err := queries.UpdateUser(ctx, UpdateUserParams{
		PoolID:       scope.DefaultPoolID,
		Email:        "updated@example.com",
		Name:         "Updated Name",
		PasswordHash: "new_hashed_password",
		TotpSecret:   "",
		TotpEnabled:  false,
		Status:       user.StatusSuspended,
		PendingEmail: pgtype.Text{},
		UpdatedAt:    now,
		DeletedAt:    pgtype.Timestamptz{},
		ID:           userID,
	})
	if err != nil {
		t.Fatalf("failed to update user: %v", err)
	}

	got, err := queries.FindUserByID(ctx, FindUserByIDParams{ID: userID, PoolID: scope.DefaultPoolID})
	if err != nil {
		t.Fatalf("failed to find updated user: %v", err)
	}
	if got.Email != "updated@example.com" {
		t.Errorf("expected updated email, got %q", got.Email)
	}
	if got.Name != "Updated Name" {
		t.Errorf("expected updated name, got %q", got.Name)
	}
	if got.Status != user.StatusSuspended {
		t.Errorf("expected status suspended, got %q", got.Status)
	}
}

func TestUpdateUser_SoftDeleteExcludesFromLookups(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	userID := insertTestUser(t, queries, "softdelete@example.com")
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	err := queries.UpdateUser(ctx, UpdateUserParams{
		PoolID:       scope.DefaultPoolID,
		Email:        "softdelete@example.com",
		Name:         "Test User",
		PasswordHash: "hashed_password",
		Status:       user.StatusDeleted,
		UpdatedAt:    now,
		DeletedAt:    now,
		ID:           userID,
	})
	if err != nil {
		t.Fatalf("failed to soft delete user: %v", err)
	}

	_, err = queries.FindUserByID(ctx, FindUserByIDParams{ID: userID, PoolID: scope.DefaultPoolID})
	if err == nil {
		t.Fatal("expected error looking up soft-deleted user, got nil")
	}
}

func TestCountUsers(t *testing.T) {
	t.Parallel()
	tx := setupTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	before, err := queries.CountUsers(ctx, scope.DefaultPoolID)
	if err != nil {
		t.Fatalf("failed to count users: %v", err)
	}

	for range 3 {
		insertTestUser(t, queries, uuid.New().String()+"@example.com")
	}

	after, err := queries.CountUsers(ctx, scope.DefaultPoolID)
	if err != nil {
		t.Fatalf("failed to count users after insert: %v", err)
	}
	if after != before+3 {
		t.Errorf("expected count to increase by 3, got before=%d after=%d", before, after)
	}
}
