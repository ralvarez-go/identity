package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/pat"
	patdb "github.com/ralvarezdev/identity/v2/pat/postgres/db"
)

// insertApplicationSQL seeds an application in a pool.
const insertApplicationSQL = `INSERT INTO applications (id, code, name, pool_id) VALUES ($1, $2, $2, $3)`

// insertPoolSQL seeds a user pool.
const insertPoolSQL = `INSERT INTO user_pools (id, code, name) VALUES ($1::uuid, $1::text, $1::text)`

// newTestStore returns a Store bound to a per-test transaction that is rolled
// back on cleanup, so parallel tests never see each other's rows.
func newTestStore(t *testing.T) (store *Store, tx pgx.Tx) { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	tx = testhelper.BeginTx(t, testPool)
	return &Store{q: patdb.New(tx)}, tx
}

// insertTestUser seeds a bare user row; personal_access_tokens FKs to users(id)
// and pins its pool to the user's. An empty pool uses the default one.
func insertTestUser(t *testing.T, tx pgx.Tx, pool string) string {
	t.Helper()
	id := uuid.New().String()
	var err error
	if pool == "" {
		_, err = tx.Exec(context.Background(),
			`INSERT INTO users (id, email, password_hash) VALUES ($1, $2, 'x')`,
			id, id+"@example.com")
	} else {
		_, err = tx.Exec(context.Background(),
			`INSERT INTO users (id, email, password_hash, pool_id) VALUES ($1, $2, 'x', $3)`,
			id, id+"@example.com", pool)
	}
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if pool != "" {
		ensureApplication(t, tx, pool)
	}
	return id
}

// insertApp seeds a live application in pool and returns its id.
func insertApp(t *testing.T, tx pgx.Tx, pool, code string) string {
	t.Helper()

	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(), insertApplicationSQL, id, code, pool); err != nil {
		t.Fatalf("seed application: %v", err)
	}

	return id
}

// ensureApplication seeds a live application in pool when it has none, so the
// credential binding has an application to point at. It returns the id.
func ensureApplication(t *testing.T, tx pgx.Tx, pool string) string {
	t.Helper()
	var id string
	err := tx.QueryRow(context.Background(),
		`SELECT id FROM applications WHERE pool_id = $1::uuid AND deleted_at IS NULL LIMIT 1`, pool).Scan(&id)
	if err == nil {
		return id
	}

	return insertApp(t, tx, pool, "app-"+uuid.New().String())
}

// insertTestPool seeds a user pool and returns its id.
func insertTestPool(t *testing.T, tx pgx.Tx) string {
	t.Helper()
	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(), insertPoolSQL, id); err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	ensureApplication(t, tx, id)

	return id
}

// insertPAT creates a token for userID and returns its stored record and hash.
func insertPAT(
	t *testing.T,
	s *Store,
	userID, name string,
	expiresAt *time.Time,
) (rec pat.PersonalAccessToken, hash string) {
	t.Helper()
	raw, hash, err := pat.GenerateToken("")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	rec, err = s.Insert(context.Background(), pat.InsertParams{
		ID:          uuid.New().String(),
		UserID:      userID,
		Name:        name,
		TokenHash:   hash,
		TokenPrefix: pat.DisplayPrefix(raw),
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		t.Fatalf("insert pat: %v", err)
	}
	return rec, hash
}

func TestStore_InsertAndGetByHash_RoundTrips(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	userID := insertTestUser(t, tx, "")
	exp := time.Now().Add(time.Hour).Truncate(time.Microsecond)

	inserted, hash := insertPAT(t, s, userID, "mcp-server", &exp)

	if inserted.ID == "" || inserted.CreatedAt.IsZero() {
		t.Fatalf("insert returned incomplete record: %+v", inserted)
	}
	got, err := s.GetByHash(ctx, hash)
	if err != nil {
		t.Fatalf("GetByHash: %v", err)
	}
	if got.ID != inserted.ID || got.UserID != userID || got.Name != "mcp-server" {
		t.Errorf("got %+v, want id=%s user=%s name=mcp-server", got, inserted.ID, userID)
	}
	if got.TokenHash != hash {
		t.Errorf("TokenHash = %q, want %q", got.TokenHash, hash)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, exp)
	}
	if got.RevokedAt != nil || got.LastUsedAt != nil {
		t.Errorf("fresh token has RevokedAt=%v LastUsedAt=%v, want nil", got.RevokedAt, got.LastUsedAt)
	}
}

func TestStore_Insert_NoExpiry_StoresNull(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	userID := insertTestUser(t, tx, "")

	rec, _ := insertPAT(t, s, userID, "forever", nil)
	if rec.ExpiresAt != nil {
		t.Errorf("ExpiresAt = %v, want nil", rec.ExpiresAt)
	}
}

func TestStore_Insert_DuplicateHash_Fails(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	userID := insertTestUser(t, tx, "")
	_, hash := insertPAT(t, s, userID, "first", nil)

	_, err := s.Insert(context.Background(), pat.InsertParams{
		ID: uuid.New().String(), UserID: userID, Name: "second", TokenHash: hash, TokenPrefix: "x",
	})
	if err == nil {
		t.Fatal("inserting a duplicate token_hash succeeded, want unique violation")
	}
}

func TestStore_Insert_UnknownUser_Fails(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)

	_, err := s.Insert(context.Background(), pat.InsertParams{
		ID: uuid.New().String(), UserID: uuid.New().String(), Name: "orphan", TokenHash: "h", TokenPrefix: "p",
	})
	if err == nil {
		t.Fatal("inserting for a nonexistent user succeeded, want FK violation")
	}
}

func TestStore_GetByHash_Unknown_ReturnsNotFound(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)

	_, err := s.GetByHash(context.Background(), "nonexistent-hash")
	if !errors.Is(err, pat.ErrNotFound) {
		t.Fatalf("err = %v, want pat.ErrNotFound", err)
	}
}

func TestStore_GetByHash_Revoked_ReturnsErrRevoked(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	userID := insertTestUser(t, tx, "")
	rec, hash := insertPAT(t, s, userID, "revoke-me", nil)

	if err := s.Revoke(ctx, rec.ID, userID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := s.GetByHash(ctx, hash); !errors.Is(err, pat.ErrRevoked) {
		t.Fatalf("err = %v, want pat.ErrRevoked", err)
	}
}

func TestStore_GetByHash_Expired_ReturnsErrExpired(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	past := time.Now().Add(-time.Hour)
	_, hash := insertPAT(t, s, insertTestUser(t, tx, ""), "expired", &past)

	if _, err := s.GetByHash(context.Background(), hash); !errors.Is(err, pat.ErrExpired) {
		t.Fatalf("err = %v, want pat.ErrExpired", err)
	}
}

func TestStore_Revoke_ForeignUser_ReturnsNotFoundAndLeavesTokenUsable(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	ownerID, otherID := insertTestUser(t, tx, ""), insertTestUser(t, tx, "")
	rec, hash := insertPAT(t, s, ownerID, "owner-token", nil)

	if err := s.Revoke(ctx, rec.ID, otherID); !errors.Is(err, pat.ErrNotFound) {
		t.Fatalf("revoke as foreign user: err = %v, want pat.ErrNotFound", err)
	}
	if _, err := s.GetByHash(ctx, hash); err != nil {
		t.Errorf("token must still authenticate after a foreign revoke attempt: %v", err)
	}
}

func TestStore_Revoke_AlreadyRevoked_ReturnsNotFound(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	userID := insertTestUser(t, tx, "")
	rec, _ := insertPAT(t, s, userID, "twice", nil)

	if err := s.Revoke(ctx, rec.ID, userID); err != nil {
		t.Fatalf("first Revoke: %v", err)
	}
	if err := s.Revoke(ctx, rec.ID, userID); !errors.Is(err, pat.ErrNotFound) {
		t.Fatalf("second Revoke: err = %v, want pat.ErrNotFound", err)
	}
}

func TestStore_TouchLastUsed_SetsTimestamp(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	rec, hash := insertPAT(t, s, insertTestUser(t, tx, ""), "touched", nil)

	if err := s.TouchLastUsed(ctx, rec.ID); err != nil {
		t.Fatalf("TouchLastUsed: %v", err)
	}
	got, err := s.GetByHash(ctx, hash)
	if err != nil {
		t.Fatalf("GetByHash: %v", err)
	}
	if got.LastUsedAt == nil {
		t.Fatal("LastUsedAt is nil after TouchLastUsed")
	}
}

func TestStore_ListByUser_ExcludesRevokedAndOtherUsers_NewestFirst(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	userID, otherID := insertTestUser(t, tx, ""), insertTestUser(t, tx, "")

	first, _ := insertPAT(t, s, userID, "first", nil)
	revoked, _ := insertPAT(t, s, userID, "revoked", nil)
	// created_at is now(), which is constant within a transaction; space the
	// rows out so newest-first ordering is actually exercised.
	const backdate = `UPDATE personal_access_tokens SET created_at = now() - interval '1 hour' WHERE id = $1`
	if _, err := tx.Exec(ctx, backdate, first.ID); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	last, _ := insertPAT(t, s, userID, "last", nil)
	insertPAT(t, s, otherID, "someone-elses", nil)
	if err := s.Revoke(ctx, revoked.ID, userID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	list, err := s.ListByUser(ctx, userID)
	if err != nil {
		t.Fatalf("ListByUser: %v", err)
	}
	if len(list) != 2 || list[0].ID != last.ID || list[1].ID != first.ID {
		t.Fatalf("list = %+v, want [last, first]", list)
	}
}

func TestStore_ListByUser_None_ReturnsEmpty(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)

	list, err := s.ListByUser(context.Background(), insertTestUser(t, tx, ""))
	if err != nil {
		t.Fatalf("ListByUser: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("list = %+v, want empty", list)
	}
}

func TestStore_RevokeAllForUser_RevokesOnlyThatUsersTokens(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	userID, otherID := insertTestUser(t, tx, ""), insertTestUser(t, tx, "")
	_, h1 := insertPAT(t, s, userID, "one", nil)
	_, h2 := insertPAT(t, s, userID, "two", nil)
	_, otherHash := insertPAT(t, s, otherID, "theirs", nil)

	if err := s.RevokeAllForUser(ctx, userID); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	for _, h := range []string{h1, h2} {
		if _, err := s.GetByHash(ctx, h); !errors.Is(err, pat.ErrRevoked) {
			t.Errorf("owner's token: err = %v, want pat.ErrRevoked", err)
		}
	}
	if _, err := s.GetByHash(ctx, otherHash); err != nil {
		t.Errorf("another user's token must stay usable: %v", err)
	}
}

func TestStore_RevokeAllForUser_IdempotentAndPreservesFirstRevocation(t *testing.T) {
	t.Parallel()
	s, tx := newTestStore(t)
	ctx := context.Background()
	userID := insertTestUser(t, tx, "")
	rec, hash := insertPAT(t, s, userID, "one", nil)
	if err := s.Revoke(ctx, rec.ID, userID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	var before time.Time
	if err := tx.QueryRow(ctx, `SELECT revoked_at FROM personal_access_tokens WHERE token_hash = $1`, hash).
		Scan(&before); err != nil {
		t.Fatalf("read revoked_at: %v", err)
	}

	for range 2 {
		if err := s.RevokeAllForUser(ctx, userID); err != nil {
			t.Fatalf("RevokeAllForUser: %v", err)
		}
	}
	var after time.Time
	if err := tx.QueryRow(ctx, `SELECT revoked_at FROM personal_access_tokens WHERE token_hash = $1`, hash).
		Scan(&after); err != nil {
		t.Fatalf("read revoked_at: %v", err)
	}
	if !after.Equal(before) {
		t.Errorf("revoked_at changed from %v to %v; an already-revoked token must be left alone", before, after)
	}
	if err := s.RevokeAllForUser(ctx, insertTestUser(t, tx, "")); err != nil {
		t.Errorf("user with no tokens: err = %v, want nil", err)
	}
}
