package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/user"
	udb "github.com/ralvarezdev/identity/v2/user/postgres/db"
)

// newTestStore returns a Store bound to a per-test transaction that is rolled
// back on cleanup, so parallel tests never see each other's rows.
func newTestStore(t *testing.T) (store *Store, tx pgx.Tx) { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	tx = testhelper.BeginTx(t, testPool)
	return &Store{q: udb.New(tx)}, tx
}

func newUser(t *testing.T, createdAt time.Time) user.User {
	t.Helper()
	id := uuid.New().String()
	email, err := user.NewEmail(id + "@example.com")
	if err != nil {
		t.Fatalf("email: %v", err)
	}
	return user.User{
		ID: id, Email: email, Name: "Test", PasswordHash: "x",
		Status: user.StatusActive, CreatedAt: createdAt, UpdatedAt: createdAt,
	}
}

func TestStore_UpdateNullableFieldsRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	u := newUser(t, now)
	if err := store.Save(ctx, u); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := store.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if got.PendingEmail != nil || got.DeletedAt != nil {
		t.Errorf("fresh user: PendingEmail=%v DeletedAt=%v, want both nil", got.PendingEmail, got.DeletedAt)
	}

	pending := "new-" + u.Email.String()
	u.PendingEmail = &pending
	if err := store.Update(ctx, u); err != nil {
		t.Fatalf("set pending email: %v", err)
	}
	if got, err = store.FindByEmail(ctx, u.Email.String()); err != nil {
		t.Fatalf("find by email: %v", err)
	}
	if got.PendingEmail == nil || *got.PendingEmail != pending {
		t.Errorf("PendingEmail = %v, want %q", got.PendingEmail, pending)
	}

	// Lookups hide soft-deleted users, so read deleted_at back directly.
	deleted := now.Add(time.Minute)
	u.DeletedAt = &deleted
	if err := store.Update(ctx, u); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	var stored *time.Time
	if err := tx.QueryRow(ctx, `SELECT deleted_at FROM users WHERE id = $1`, u.ID).Scan(&stored); err != nil {
		t.Fatalf("read deleted_at: %v", err)
	}
	if stored == nil || !stored.Equal(deleted) {
		t.Errorf("stored deleted_at = %v, want %v", stored, deleted)
	}
	if _, err := store.FindByID(ctx, u.ID); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("soft-deleted user: err = %v, want user.ErrNotFound", err)
	}

	u.PendingEmail, u.DeletedAt = nil, nil
	if err := store.Update(ctx, u); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if got, err = store.FindByID(ctx, u.ID); err != nil {
		t.Fatalf("find after clear: %v", err)
	}
	if got.PendingEmail != nil || got.DeletedAt != nil {
		t.Errorf("after clear: PendingEmail=%v DeletedAt=%v, want both nil", got.PendingEmail, got.DeletedAt)
	}
}

func TestStore_FindNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)

	if _, err := store.FindByID(ctx, uuid.New().String()); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("FindByID: err = %v, want user.ErrNotFound", err)
	}
	if _, err := store.FindByEmail(ctx, "nobody@example.com"); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("FindByEmail: err = %v, want user.ErrNotFound", err)
	}
}

func TestStore_ListUsersAfterCursor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)
	base := time.Now().UTC().Truncate(time.Microsecond).Add(24 * time.Hour)

	older, newer := newUser(t, base), newUser(t, base.Add(time.Second))
	for _, u := range []user.User{older, newer} {
		if err := store.Save(ctx, u); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	// Pages run newest first and the cursor is exclusive.
	page, err := store.ListUsers(ctx, 10, user.Cursor{CreatedAt: base.Add(time.Minute), ID: newer.ID})
	if err != nil {
		t.Fatalf("list from a later cursor: %v", err)
	}
	if len(page) < 2 || page[0].ID != newer.ID || page[1].ID != older.ID {
		t.Errorf("page = %v, want newer then older first", ids(page))
	}

	page, err = store.ListUsers(ctx, 10, user.Cursor{CreatedAt: newer.CreatedAt, ID: newer.ID})
	if err != nil {
		t.Fatalf("list after newer: %v", err)
	}
	if len(page) == 0 || page[0].ID != older.ID {
		t.Errorf("page after newer = %v, want older first", ids(page))
	}
	for _, u := range page {
		if u.ID == newer.ID {
			t.Error("cursor at newer still returned newer")
		}
	}
}

func ids(users []user.User) []string {
	out := make([]string, len(users))
	for i, u := range users {
		out[i] = u.ID
	}
	return out
}

func TestStore_UpdateEmailCollisionIsErrEmailTaken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	first, second := newUser(t, now), newUser(t, now)
	for _, u := range []user.User{first, second} {
		if err := store.Save(ctx, u); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	second.Email = first.Email
	if err := store.Update(ctx, second); !errors.Is(err, user.ErrEmailTaken) {
		t.Errorf("Update to a taken email = %v, want user.ErrEmailTaken", err)
	}
}

func TestStore_FieldUpdater_TargetedWritesPreserveOtherFields(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	u := newUser(t, now)
	if err := store.Save(ctx, u); err != nil {
		t.Fatalf("save: %v", err)
	}

	// Suspend via the guarded status write, then a password write that was
	// computed from the stale (active) row must not revive the account.
	if err := store.SetStatus(ctx, u.ID, user.StatusActive, user.StatusSuspended, now); err != nil {
		t.Fatalf("SetStatus: %v", err)
	}
	if err := store.SetPasswordHash(ctx, u.ID, "new-hash", now); err != nil {
		t.Fatalf("SetPasswordHash: %v", err)
	}
	got, err := store.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if got.Status != user.StatusSuspended || got.PasswordHash != "new-hash" {
		t.Errorf("status=%s hash=%s, want suspended/new-hash", got.Status, got.PasswordHash)
	}

	// The status write is compare-and-set on the expected status.
	if err := store.SetStatus(
		ctx,
		u.ID,
		user.StatusActive,
		user.StatusDeleted,
		now,
	); !errors.Is(
		err,
		user.ErrStateConflict,
	) {
		t.Errorf("stale SetStatus = %v, want ErrStateConflict", err)
	}
}

func TestStore_FieldUpdater_TOTPGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	u := newUser(t, now)
	if err := store.Save(ctx, u); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := store.EnableTOTP(ctx, u.ID, now); !errors.Is(err, user.ErrStateConflict) {
		t.Errorf("EnableTOTP without secret = %v, want ErrStateConflict", err)
	}
	if err := store.SetTOTPSecret(ctx, u.ID, "SECRET", now); err != nil {
		t.Fatalf("SetTOTPSecret: %v", err)
	}
	if err := store.EnableTOTP(ctx, u.ID, now); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}
	if err := store.SetTOTPSecret(ctx, u.ID, "OTHER", now); !errors.Is(err, user.ErrStateConflict) {
		t.Errorf("SetTOTPSecret while enabled = %v, want ErrStateConflict", err)
	}
	if err := store.ClearTOTP(ctx, u.ID, now); err != nil {
		t.Fatalf("ClearTOTP: %v", err)
	}
	got, _ := store.FindByID(ctx, u.ID)
	if got.TOTPEnabled || got.TOTPSecret != "" {
		t.Errorf("after ClearTOTP: enabled=%v secret=%q", got.TOTPEnabled, got.TOTPSecret)
	}
	if err := store.ClearTOTP(ctx, uuid.New().String(), now); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("ClearTOTP unknown = %v, want ErrNotFound", err)
	}
}

func TestStore_FieldUpdater_EmailChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	u := newUser(t, now)
	if err := store.Save(ctx, u); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := store.ConfirmPendingEmail(ctx, u.ID, now); !errors.Is(err, user.ErrStateConflict) {
		t.Errorf("confirm with nothing pending = %v, want ErrStateConflict", err)
	}
	newAddr := "new-" + u.Email.String()
	if err := store.SetPendingEmail(ctx, u.ID, newAddr, now); err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}
	if err := store.ConfirmPendingEmail(ctx, u.ID, now); err != nil {
		t.Fatalf("ConfirmPendingEmail: %v", err)
	}
	got, _ := store.FindByID(ctx, u.ID)
	if got.Email.String() != newAddr || got.PendingEmail != nil {
		t.Errorf("email=%s pending=%v, want swapped and cleared", got.Email, got.PendingEmail)
	}
	if err := store.SetName(ctx, u.ID, "Renamed", now); err != nil {
		t.Fatalf("SetName: %v", err)
	}
}

func TestStore_SetDeleted_ScrubsAndGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	u := newUser(t, now)
	u.Status = user.StatusPending
	if err := store.Save(ctx, u); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := store.SetDeleted(ctx, u.ID, now); err != nil {
		t.Fatalf("SetDeleted pending: %v", err)
	}
	if _, err := store.FindByID(ctx, u.ID); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("find after delete = %v, want ErrNotFound", err)
	}
	if err := store.SetDeleted(ctx, u.ID, now); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("second SetDeleted = %v, want ErrNotFound (deleted_at IS NULL guard)", err)
	}
}

func TestStore_FindByIDsMatchesByUUIDAndIgnoresWhatIsNotOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	first, second := newUser(t, now), newUser(t, now.Add(time.Second))
	for _, u := range []user.User{first, second} {
		if err := store.Save(ctx, u); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	got, err := store.FindByIDs(ctx, []string{first.ID, "not-a-uuid", uuid.New().String(), second.ID})
	if err != nil {
		t.Fatalf("find by ids: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("found %d users, want the 2 that exist", len(got))
	}

	none, err := store.FindByIDs(ctx, []string{"not-a-uuid", ""})
	if err != nil || len(none) != 0 {
		t.Fatalf("malformed ids: users=%d err=%v, want none and no error", len(none), err)
	}
}

func TestStore_CountUsersWithRole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)
	roleID := uuid.New().String()
	if _, err := tx.Exec(
		ctx, `INSERT INTO roles (id, code, name, pool_id) VALUES ($1, $2, 'R', $3)`,
		roleID, "r-"+roleID, tenancy.DefaultPoolID,
	); err != nil {
		t.Fatalf("insert role: %v", err)
	}
	mk := func(status string, deleted bool) {
		t.Helper()
		u := newUser(t, time.Now())
		if err := store.Save(ctx, u); err != nil {
			t.Fatalf("save user: %v", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET status = $2::user_status,
			deleted_at = CASE WHEN $3 THEN now() END WHERE id = $1`, u.ID, status, deleted); err != nil {
			t.Fatalf("set status: %v", err)
		}
		if _, err := tx.Exec(
			ctx, `INSERT INTO user_roles (user_id, role_id, granted_by, pool_id)
			   VALUES ($1, $2, $1, (SELECT pool_id FROM roles WHERE id = $2))`, u.ID, roleID,
		); err != nil {
			t.Fatalf("assign: %v", err)
		}
	}
	mk("active", false)
	mk("active", false)
	mk("suspended", false)
	mk("pending", false)
	mk("active", true)

	n, err := store.CountUsersWithRole(ctx, roleID)
	if err != nil {
		t.Fatalf("CountUsersWithRole: %v", err)
	}
	if n != 2 {
		t.Errorf("CountUsersWithRole = %d, want 2 (active, not deleted)", n)
	}
	if n, err = store.CountUsersWithRole(ctx, uuid.New().String()); err != nil || n != 0 {
		t.Errorf("unknown role = %d, %v; want 0, nil", n, err)
	}
}
