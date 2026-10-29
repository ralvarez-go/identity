package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/auth/storetest"
	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
)

// newTestStore returns a Store bound to a per-test transaction that is rolled
// back on cleanup, so parallel tests never see each other's rows.
func newTestStore(t *testing.T) (store *Store, tx pgx.Tx) { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	tx = testhelper.BeginTx(t, testPool)
	return &Store{q: adb.New(tx)}, tx
}

// insertTestUser seeds a bare user row that token tables can reference.
func insertTestUser(t *testing.T, tx pgx.Tx) string {
	t.Helper()
	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(),
		`INSERT INTO users (id, email, password_hash) VALUES ($1, $2, 'x')`,
		id, id+"@example.com"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return id
}

// insertTestUserInPool seeds a bare user row in pool.
func insertTestUserInPool(t *testing.T, tx pgx.Tx, pool string) string {
	t.Helper()
	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(),
		`INSERT INTO users (id, email, password_hash, pool_id) VALUES ($1, $2, 'x', $3)`,
		id, id+"@example.com", pool); err != nil {
		t.Fatalf("seed user in pool: %v", err)
	}
	ensureApplication(t, tx, pool)

	return id
}

func TestRefreshToken_RoundTripAndNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID := insertTestUser(t, tx)
	now := time.Now().UTC().Truncate(time.Microsecond)

	first := auth.RefreshToken{
		ID: uuid.New().String(), UserID: userID, Hash: "hash-" + uuid.New().String(),
		UserAgent: "ua", IP: "127.0.0.1", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := store.SaveRefreshToken(ctx, first); err != nil {
		t.Fatalf("save first: %v", err)
	}
	got, err := store.FindRefreshTokenByHash(ctx, first.Hash)
	if err != nil {
		t.Fatalf("find first: %v", err)
	}
	if got.RotatedFromID != nil || got.RevokedAt != nil {
		t.Errorf("first: RotatedFromID=%v RevokedAt=%v, want both nil", got.RotatedFromID, got.RevokedAt)
	}

	second := first
	second.ID, second.Hash = uuid.New().String(), "hash-"+uuid.New().String()
	second.RotatedFromID = &first.ID
	if err := store.SaveRefreshToken(ctx, second); err != nil {
		t.Fatalf("save second: %v", err)
	}
	got, err = store.FindRefreshTokenByHash(ctx, second.Hash)
	if err != nil {
		t.Fatalf("find second: %v", err)
	}
	if got.RotatedFromID == nil || *got.RotatedFromID != first.ID {
		t.Errorf("second RotatedFromID = %v, want %q", got.RotatedFromID, first.ID)
	}

	if err := store.RevokeRefreshToken(ctx, second.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if got, _ = store.FindRefreshTokenByHash(ctx, second.Hash); got.RevokedAt == nil {
		t.Error("RevokedAt is nil after revoke, want a time")
	}

	if _, err := store.FindRefreshTokenByHash(ctx, "missing"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown hash: err = %v, want auth.ErrNotFound", err)
	}
}

func TestOTT_UsedAtAndNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID := insertTestUser(t, tx)

	ott := auth.OneTimeToken{
		ID: uuid.New().String(), UserID: userID, Kind: auth.OTTPasswordReset,
		Hash: "hash-" + uuid.New().String(), ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := store.SaveOTT(ctx, ott); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := store.FindOTTByHash(ctx, ott.Hash, ott.Kind)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if got.UsedAt != nil {
		t.Errorf("UsedAt = %v before use, want nil", got.UsedAt)
	}
	if err := store.MarkOTTUsed(ctx, ott.ID); err != nil {
		t.Fatalf("mark used: %v", err)
	}
	if got, _ = store.FindOTTByHash(ctx, ott.Hash, ott.Kind); got.UsedAt == nil {
		t.Error("UsedAt is nil after MarkOTTUsed, want a time")
	}

	if _, err := store.FindOTTByHash(ctx, "missing", auth.OTTPasswordReset); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown hash: err = %v, want auth.ErrNotFound", err)
	}
	if _, err := store.FindBackupCodeByHash(ctx, userID, "missing"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown backup code: err = %v, want auth.ErrNotFound", err)
	}
}

func TestRole_DescriptionRoundTripAndNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)

	desc := "can do things"
	withDesc, err := store.CreateRole(
		ctx,
		auth.Role{ID: uuid.New().String(), Code: "r-" + uuid.New().String(), Name: "A", Description: &desc},
	)
	if err != nil {
		t.Fatalf("create with description: %v", err)
	}
	if withDesc.Description == nil || *withDesc.Description != desc {
		t.Errorf("Description = %v, want %q", withDesc.Description, desc)
	}
	noDesc, err := store.CreateRole(
		ctx,
		auth.Role{ID: uuid.New().String(), Code: "r-" + uuid.New().String(), Name: "B"},
	)
	if err != nil {
		t.Fatalf("create without description: %v", err)
	}
	if noDesc.Description != nil {
		t.Errorf("Description = %q, want nil", *noDesc.Description)
	}

	if got, err := store.GetRoleByCode(ctx, withDesc.Code); err != nil || got.ID != withDesc.ID {
		t.Errorf("GetRoleByCode = (%v, %v), want role %s", got, err, withDesc.ID)
	}
	if _, err := store.GetRoleByID(ctx, uuid.New().String()); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("GetRoleByID unknown: err = %v, want auth.ErrRoleNotFound", err)
	}
	if _, err := store.GetRoleByCode(ctx, "missing"); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Errorf("GetRoleByCode unknown: err = %v, want auth.ErrRoleNotFound", err)
	}
	if _, err := store.UpdateRole(
		ctx,
		auth.Role{ID: uuid.New().String(), Code: "x", Name: "x"},
	); !errors.Is(
		err,
		auth.ErrRoleNotFound,
	) {
		t.Errorf("UpdateRole unknown: err = %v, want auth.ErrRoleNotFound", err)
	}
}

func TestPermission_DescriptionRoundTripAndNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)

	desc := "read things"
	created, err := store.CreatePermission(
		ctx,
		auth.Permission{ID: uuid.New().String(), Code: "p:" + uuid.New().String(), Description: &desc},
	)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := store.GetPermissionByCode(ctx, created.Code)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Description == nil || *got.Description != desc {
		t.Errorf("Description = %v, want %q", got.Description, desc)
	}
	if _, err := store.GetPermissionByCode(ctx, "missing"); !errors.Is(err, auth.ErrPermissionNotFound) {
		t.Errorf("unknown code: err = %v, want auth.ErrPermissionNotFound", err)
	}
}

func TestMarkOTTUsed_SecondCallIsErrTokenUsed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID := insertTestUser(t, tx)

	ott := auth.OneTimeToken{
		ID: uuid.New().String(), UserID: userID, Kind: auth.OTTPasswordReset,
		Hash: "hash-" + uuid.New().String(), ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := store.SaveOTT(ctx, ott); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := store.MarkOTTUsed(ctx, ott.ID); err != nil {
		t.Fatalf("first mark: %v", err)
	}
	if err := store.MarkOTTUsed(ctx, ott.ID); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("second mark = %v, want auth.ErrTokenUsed", err)
	}
	if err := store.MarkOTTUsed(ctx, uuid.New().String()); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("mark of unknown id = %v, want auth.ErrTokenUsed", err)
	}
}

// committedUser seeds a user outside any transaction (SaveBackupCodes opens
// its own) and removes it, with its backup codes, when the test ends.
func committedUser(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	id := uuid.New().String()
	if _, err := testPool.Exec(ctx,
		`INSERT INTO users (id, email, password_hash) VALUES ($1, $2, 'x')`,
		id, id+"@example.com"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(ctx, `DELETE FROM backup_codes WHERE user_id = $1`, id)
		_, _ = testPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	})
	return id
}

func TestBackupCodes_SaveReplacesAndMarkIsAtomic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewStore(testPool)
	userID := committedUser(t)

	if err := store.SaveBackupCodes(ctx, userID, []string{"old-1", "old-2"}); err != nil {
		t.Fatalf("save first set: %v", err)
	}
	if err := store.SaveBackupCodes(ctx, userID, []string{"new-1", "new-2", "new-3"}); err != nil {
		t.Fatalf("save second set: %v", err)
	}

	var n int
	row := testPool.QueryRow(ctx, `SELECT count(*) FROM backup_codes WHERE user_id = $1`, userID)
	if err := row.Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 3 {
		t.Errorf("stored codes = %d, want 3 (the second set replaces the first)", n)
	}
	if _, err := store.FindBackupCodeByHash(ctx, userID, "old-1"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("old code lookup = %v, want auth.ErrNotFound", err)
	}

	code, err := store.FindBackupCodeByHash(ctx, userID, "new-1")
	if err != nil {
		t.Fatalf("find new code: %v", err)
	}
	if err := store.MarkBackupCodeUsed(ctx, code.ID); err != nil {
		t.Fatalf("first mark: %v", err)
	}
	if err := store.MarkBackupCodeUsed(ctx, code.ID); !errors.Is(err, auth.ErrBackupCodeInvalid) {
		t.Errorf("second mark = %v, want auth.ErrBackupCodeInvalid", err)
	}
}

func TestSessions_LastUsedAtFallsBackToCreatedAtThenTracksRotation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID := insertTestUser(t, tx)
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)

	first := auth.RefreshToken{
		ID: uuid.New().String(), UserID: userID, Hash: "hash-" + uuid.New().String(),
		CreatedAt: created, ExpiresAt: created.Add(24 * time.Hour),
	}
	if err := store.SaveRefreshToken(ctx, first); err != nil {
		t.Fatalf("save: %v", err)
	}
	sessions, err := store.ListSessionsByUser(ctx, userID)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("list = %v, %v; want one session", sessions, err)
	}
	if !sessions[0].LastUsedAt.Equal(created) {
		t.Errorf("never-rotated LastUsedAt = %v, want created_at %v", sessions[0].LastUsedAt, created)
	}

	second := first
	second.ID, second.Hash = uuid.New().String(), "hash-"+uuid.New().String()
	second.RotatedFromID = &first.ID
	if err := store.RotateRefreshToken(ctx, first.Hash, second); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	sessions, err = store.ListSessionsByUser(ctx, userID)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("list after rotate = %v, %v; want one session", sessions, err)
	}
	if !sessions[0].LastUsedAt.After(created.Add(30 * time.Minute)) {
		t.Errorf("rotated LastUsedAt = %v, want a recent time (created_at is %v)", sessions[0].LastUsedAt, created)
	}
}

func TestRefreshToken_RotatedFlagAndSessionStart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID := insertTestUser(t, tx)
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)

	first := auth.RefreshToken{
		ID: uuid.New().String(), UserID: userID, Hash: "hash-" + uuid.New().String(),
		CreatedAt: created, ExpiresAt: created.Add(24 * time.Hour),
	}
	if err := store.SaveRefreshToken(ctx, first); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := store.FindRefreshTokenByHash(ctx, first.Hash)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if got.Rotated || !got.SessionStartedAt.Equal(created) {
		t.Errorf(
			"fresh token: Rotated=%v SessionStartedAt=%v, want false and created_at",
			got.Rotated,
			got.SessionStartedAt,
		)
	}

	// A token revoked by logout has no child: not Rotated.
	if err = store.RevokeRefreshToken(ctx, first.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if got, _ = store.FindRefreshTokenByHash(ctx, first.Hash); got.Rotated {
		t.Error("explicitly revoked token must not report Rotated")
	}

	second := auth.RefreshToken{
		ID: uuid.New().String(), UserID: userID, Hash: "hash-" + uuid.New().String(),
		CreatedAt: time.Now().UTC(), ExpiresAt: created.Add(48 * time.Hour),
		RotatedFromID: &first.ID, SessionStartedAt: created,
	}
	third := second
	third.ID, third.Hash = uuid.New().String(), "hash-"+uuid.New().String()
	if err = store.SaveRefreshToken(ctx, second); err != nil {
		t.Fatalf("save second: %v", err)
	}
	third.RotatedFromID = &second.ID
	if err = store.RotateRefreshToken(ctx, second.Hash, third); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	got, _ = store.FindRefreshTokenByHash(ctx, second.Hash)
	if !got.Rotated {
		t.Error("rotated token must report Rotated")
	}
	got, _ = store.FindRefreshTokenByHash(ctx, third.Hash)
	if !got.SessionStartedAt.Equal(created) {
		t.Errorf("session start not carried across rotation: %v, want %v", got.SessionStartedAt, created)
	}
}

func TestRevokeOTTsByUser_OnlyUnusedOfKindAndUser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID, otherID := insertTestUser(t, tx), insertTestUser(t, tx)

	save := func(user string, kind auth.OTTKind) auth.OneTimeToken {
		t.Helper()
		ott := auth.OneTimeToken{
			ID: uuid.New().String(), UserID: user, Kind: kind,
			Hash: "hash-" + uuid.New().String(), ExpiresAt: time.Now().Add(time.Hour),
		}
		if err := store.SaveOTT(ctx, ott); err != nil {
			t.Fatalf("save: %v", err)
		}
		return ott
	}
	target := save(userID, auth.OTTPasswordReset)
	sameKindOtherUser := save(otherID, auth.OTTPasswordReset)
	otherKind := save(userID, auth.OTTEmailVerification)

	if err := store.RevokeOTTsByUser(ctx, userID, auth.OTTPasswordReset); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	used := func(o auth.OneTimeToken) bool {
		got, err := store.FindOTTByHash(ctx, o.Hash, o.Kind)
		if err != nil {
			t.Fatalf("find: %v", err)
		}
		return got.UsedAt != nil
	}
	if !used(target) {
		t.Error("target OTT still unused")
	}
	if used(sameKindOtherUser) {
		t.Error("another user's OTT was revoked")
	}
	if used(otherKind) {
		t.Error("another kind's OTT was revoked")
	}
	if err := store.RevokeOTTsByUser(ctx, userID, auth.OTTPasswordReset); err != nil {
		t.Errorf("idempotent revoke: %v", err)
	}
}

func TestUpdateCredentialSignCount_OnlyMovesForward(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID := insertTestUser(t, tx)
	id := "cred-" + uuid.New().String()
	if err := store.SaveCredential(ctx, auth.Credential{ID: id, UserID: userID, PublicKey: []byte("k")}); err != nil {
		t.Fatalf("save: %v", err)
	}
	count := func() uint32 {
		t.Helper()
		creds, err := store.FindCredentialsByUserID(ctx, userID)
		if err != nil || len(creds) != 1 {
			t.Fatalf("find: %v (%d creds)", err, len(creds))
		}
		return creds[0].SignCount
	}
	steps := []struct{ set, want uint32 }{
		{0, 0}, // always-zero authenticator keeps working
		{5, 5}, // forward
		{3, 5}, // stale/replayed value must not roll back
		{5, 5}, // equal is not an advance
		{0, 5}, // zero must not reset a non-zero counter
		{9, 9}, // forward again
	}
	for _, st := range steps {
		if err := store.UpdateCredentialSignCount(ctx, id, st.set); err != nil {
			t.Fatalf("update(%d): %v", st.set, err)
		}
		if got := count(); got != st.want {
			t.Fatalf("after update(%d): sign_count = %d, want %d", st.set, got, st.want)
		}
	}
}

// seedPoolUser seeds a user in the pool, creating the pool row when it is new.
func seedPoolUser(t *testing.T, tx pgx.Tx, poolID, email string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := tx.Exec(ctx,
		`INSERT INTO user_pools (id, code, name) VALUES ($1, $2, 'p') ON CONFLICT (id) DO NOTHING`,
		poolID, "pool-"+poolID); err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	id := uuid.New().String()
	if _, err := tx.Exec(ctx,
		`INSERT INTO users (id, email, password_hash, pool_id) VALUES ($1, $2, 'x', $3)`,
		id, email, poolID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	ensureApplication(t, tx, poolID)
	return id
}

// ensureApplication seeds a live application in pool when it has none.
func ensureApplication(t *testing.T, tx pgx.Tx, pool string) string {
	t.Helper()
	var id string
	err := tx.QueryRow(context.Background(),
		`SELECT id FROM applications WHERE pool_id = $1::uuid AND deleted_at IS NULL LIMIT 1`, pool).Scan(&id)
	if err == nil {
		return id
	}

	return newAppInPool(t, tx, pool, "app-"+uuid.New().String())
}

func seedSession(t *testing.T, store *Store, pool, userID string) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	id := uuid.New().String()
	if err := store.SaveRefreshToken(scope.WithPool(context.Background(), pool), auth.RefreshToken{
		ID: id, UserID: userID, Hash: "hash-" + id, UserAgent: "agent", IP: "203.0.113.1",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	return id
}

func TestPoolSessions_ListCountRevokeStayInsideThePool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	poolA, poolB := uuid.New().String(), uuid.New().String()
	ann := seedPoolUser(t, tx, poolA, "ann@example.com")
	bob := seedPoolUser(t, tx, poolA, "bob@example.com")
	eve := seedPoolUser(t, tx, poolB, "eve@example.com")
	annOne, annTwo := seedSession(t, store, poolA, ann), seedSession(t, store, poolA, ann)
	bobOne := seedSession(t, store, poolA, bob)
	eveOne := seedSession(t, store, poolB, eve)

	if n, err := store.CountSessionsByPool(ctx, poolA); err != nil || n != 3 {
		t.Fatalf("count A = %d, %v; want 3", n, err)
	}

	first, err := store.ListSessionsByPool(ctx, poolA, "", 2)
	if err != nil || len(first) != 2 {
		t.Fatalf("first page = %v, %v; want 2", first, err)
	}
	rest, err := store.ListSessionsByPool(ctx, poolA, first[1].ID, 10)
	if err != nil || len(rest) != 1 {
		t.Fatalf("second page = %v, %v; want 1", rest, err)
	}
	seen := map[string]string{}
	for _, s := range append(first, rest...) {
		seen[s.ID] = s.Email
	}
	if len(seen) != 3 || seen[annOne] != "ann@example.com" || seen[annTwo] != "ann@example.com" ||
		seen[bobOne] != "bob@example.com" {
		t.Errorf("sessions = %v, want ann x2 and bob, no gaps or repeats", seen)
	}
	if _, leaked := seen[eveOne]; leaked {
		t.Error("a session of another pool was listed")
	}

	if _, err := store.RevokeSessionInPool(ctx, poolA, eveOne); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("revoking another pool's session = %v, want ErrNotFound", err)
	}
	if userID, err := store.RevokeSessionInPool(ctx, poolA, bobOne); err != nil || userID != bob {
		t.Errorf("revoke = %q, %v; want bob", userID, err)
	}
	if _, err := store.RevokeSessionInPool(ctx, poolA, bobOne); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("revoking twice = %v, want ErrNotFound", err)
	}

	users, err := store.RevokeSessionsByPool(ctx, poolA)
	if err != nil || len(users) != 2 {
		t.Fatalf("revoke pool = %v, %v; want ann's two sessions", users, err)
	}
	if n, _ := store.CountSessionsByPool(ctx, poolA); n != 0 {
		t.Errorf("count A after = %d, want 0", n)
	}
	if n, _ := store.CountSessionsByPool(ctx, poolB); n != 1 {
		t.Errorf("count B after = %d, want 1 (untouched)", n)
	}
}

func TestPruneTokens_DropsOnlyWhatExpiredBeforeTheCutoffAndKeepsTheChainsIntact(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	userID := insertTestUser(t, tx)
	now := time.Now().UTC().Truncate(time.Microsecond)
	old, recent, live := now.Add(-90*24*time.Hour), now.Add(-time.Hour), now.Add(24*time.Hour)

	saveAccess := func(expires time.Time) string {
		id := uuid.New().String()
		if _, err := tx.Exec(ctx,
			`INSERT INTO access_tokens (id, user_id, hash, created_at, expires_at, pool_id, app_id)
			 VALUES ($1, $2, $3, $4, $5, (SELECT pool_id FROM users WHERE id = $2),
			         (SELECT a.id FROM applications a WHERE a.pool_id = (SELECT pool_id FROM users WHERE id = $2)
			           AND a.deleted_at IS NULL ORDER BY a.created_at, a.id LIMIT 1))`,
			id, userID, "h-"+id, expires.Add(-15*time.Minute), expires); err != nil {
			t.Fatalf("seed access token: %v", err)
		}
		return id
	}
	saveOTT := func(expires time.Time) string {
		id := uuid.New().String()
		if _, err := tx.Exec(ctx,
			`INSERT INTO one_time_tokens (id, user_id, kind, hash, created_at, expires_at, pool_id, app_id)
			 VALUES ($1, $2, 'password_reset', $3, $4, $5, (SELECT pool_id FROM users WHERE id = $2),
			         (SELECT a.id FROM applications a WHERE a.pool_id = (SELECT pool_id FROM users WHERE id = $2)
			           AND a.deleted_at IS NULL ORDER BY a.created_at, a.id LIMIT 1))`,
			id, userID, "h-"+id, expires.Add(-time.Hour), expires); err != nil {
			t.Fatalf("seed one-time token: %v", err)
		}
		return id
	}
	saveRefresh := func(expires time.Time, parent *string) string {
		id := uuid.New().String()
		if err := store.SaveRefreshToken(ctx, auth.RefreshToken{
			ID: id, UserID: userID, Hash: "h-" + id, RotatedFromID: parent,
			CreatedAt: expires.Add(-24 * time.Hour), ExpiresAt: expires,
		}); err != nil {
			t.Fatalf("seed refresh token: %v", err)
		}
		return id
	}
	exists := func(table, id string) bool {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE id = $1`, id).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n == 1
	}

	oldAccess, recentAccess, liveAccess := saveAccess(old), saveAccess(recent), saveAccess(live)
	oldOTT, liveOTT := saveOTT(old), saveOTT(live)

	// A chain whose head expired long ago but whose tail is still live (a session
	// in use), a fully expired chain, a lone expired token, and a recent expiry.
	headOld := saveRefresh(old, nil)
	midOld := saveRefresh(old.Add(time.Hour), &headOld)
	tailLive := saveRefresh(live, &midOld)
	deadHead := saveRefresh(old, nil)
	deadTail := saveRefresh(old.Add(time.Hour), &deadHead)
	lone := saveRefresh(old, nil)
	recentRefresh := saveRefresh(recent, nil)

	// A batch of one forces the detach to work across statements.
	result, err := store.PruneTokens(ctx, now.Add(-30*24*time.Hour), 1)
	if err != nil {
		t.Fatalf("PruneTokens: %v", err)
	}
	if result.AccessTokens != 1 || result.OneTimeTokens != 1 || result.RefreshTokens != 5 {
		t.Errorf("result = %+v, want 1 access, 1 one-time, 5 refresh", result)
	}

	for table, ids := range map[string]map[string]bool{
		"access_tokens":   {oldAccess: false, recentAccess: true, liveAccess: true},
		"one_time_tokens": {oldOTT: false, liveOTT: true},
		"refresh_tokens":  {headOld: false, midOld: false, tailLive: true, deadHead: false, deadTail: false, lone: false, recentRefresh: true},
	} {
		for id, want := range ids {
			if got := exists(table, id); got != want {
				t.Errorf("%s %s: present = %v, want %v", table, id, got, want)
			}
		}
	}

	// The live tail survived its expired ancestors and still works as a session token.
	tail, err := store.FindRefreshTokenByHash(ctx, "h-"+tailLive)
	if err != nil {
		t.Fatalf("the live tail is gone: %v", err)
	}
	if tail.RotatedFromID != nil {
		t.Errorf("the live tail still points at %q, a token that no longer exists", *tail.RotatedFromID)
	}

	again, err := store.PruneTokens(ctx, now.Add(-30*24*time.Hour), 1)
	if err != nil || again.Total() != 0 {
		t.Errorf("a second pass = %+v, %v; want nothing left to remove", again, err)
	}
}

func TestStore_TrustedDevices(t *testing.T) {
	t.Parallel()
	store, tx := newTestStore(t)
	storetest.RunTrustedDevices(t, store, func() string { return insertTestUser(t, tx) })
	storetest.RunTrustedDevicesPoolIsolation(
		t,
		store,
		func() string { return insertTestPool(t, tx) },
		func(pool string) string { return insertTestUserInPool(t, tx, pool) },
	)
}
