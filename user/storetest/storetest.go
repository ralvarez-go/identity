// Package storetest is the behavioral suite every user store must pass. The
// in-memory and Postgres adapters run it, so the double that consumers test
// against cannot drift from the store they deploy. A third-party adapter can
// run it too.
package storetest

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/user"
)

// listed and searchLimit size the paging and search cases.
const (
	listed      = 5
	pageSize    = 2
	searchLimit = 10
	// filterLimit sizes the ListFiltered case.
	filterLimit = 10
)

// ctx is the unscoped context: it acts in the default pool.
var ctx = context.Background()

// Store is the full surface the suite exercises.
//
//nolint:interfacebloat // a pure aggregation of the store ports one adapter implements
type Store interface {
	user.Store
	capabilities
	user.PasswordHashCounter
	user.PlaintextTOTPSecretCounter
}

// capabilities are the optional store surfaces the suite exercises besides the
// required ports.
type capabilities interface {
	fieldUpdaters
	user.SuspensionSweeper
	user.FilteredLister
}

// fieldUpdaters are the targeted writes a store implements besides the basics.
//
//nolint:interfacebloat // an aggregate of the optional capabilities, not a port
type fieldUpdaters interface {
	user.FieldUpdater
	user.DeleteFieldUpdater
	user.SuspensionFieldUpdater
	user.PasswordRecheckStore
}

// Harness is one isolated store for one test. A write that violates a
// constraint can abort the transaction a Postgres harness runs in, so a test
// makes such a write its last step.
type Harness struct {
	// Store starts empty as far as the test can see.
	Store Store
	// NewPool creates a user pool and returns its id, for the tests that need
	// an email namespace of their own.
	NewPool func() string
}

// suiteCase is one named test function in the store suite.
type suiteCase struct {
	fn   func(t *testing.T, h Harness)
	name string
}

// suspensionCase is a user expected to stay suspended, and whether it lives in
// another pool.
type suspensionCase struct {
	user user.User
	pool bool
}

// writeCase is a named store write expected to fail in another pool.
type writeCase struct {
	fn   func() error
	name string
}

// Run executes the suite. newHarness is called once per test and must return
// an isolated store: a fresh instance, or one inside a rolled-back
// transaction.
func Run(t *testing.T, newHarness func(t *testing.T) Harness) {
	t.Helper()

	cases := []suiteCase{
		{saveAndFind, "SaveAndFind"},
		{emailUniquePerPool, "EmailUniquePerPool"},
		{deletedUsersAreInvisible, "DeletedUsersAreInvisible"},
		{updateRoundTrip, "UpdateRoundTrip"},
		{findByIDs, "FindByIDs"},
		{listUsersPages, "ListUsersPages"},
		{searchByEmail, "SearchByEmail"},
		{passwordSwap, "PasswordSwap"},
		{passwordRecheck, "PasswordRecheck"},
		{plaintextTOTPSecrets, "PlaintextTOTPSecrets"},
		{statusGuard, "StatusGuard"},
		{pendingEmail, "PendingEmail"},
		{guardedPendingEmail, "GuardedPendingEmail"},
		{totpFlow, "TOTPFlow"},
		{setDeletedScrubs, "SetDeletedScrubs"},
		{suspensionDetails, "SuspensionDetails"},
		{expiredSuspensionsSweep, "ExpiredSuspensionsSweep"},
		{listFiltered, "ListFiltered"},
		{countPasswordHashes, "CountPasswordHashes"},
		{missingUser, "MissingUser"},
		{otherPoolIsolation, "OtherPoolIsolation"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.fn(t, newHarness(t))
		})
	}
}

func now() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond)
}

func newUser(t *testing.T, email string, createdAt time.Time) user.User {
	t.Helper()
	e, err := user.NewEmail(email)
	if err != nil {
		t.Fatalf("email %q: %v", email, err)
	}

	return user.User{
		ID: uuid.New().String(), Email: e, Name: "Test", PasswordHash: "hash",
		Status: user.StatusActive, CreatedAt: createdAt, UpdatedAt: createdAt,
	}
}

func mustSave(t *testing.T, h Harness, c context.Context, u user.User) { //nolint:revive // c is the scoped context
	t.Helper()
	if err := h.Store.Save(c, u); err != nil {
		t.Fatalf("save %s: %v", u.Email, err)
	}
}

func wantErr(t *testing.T, op string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s = %v, want %v", op, got, want)
	}
}

func saveAndFind(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	byID, err := h.Store.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("FindByID: %v", err)
	}
	if byID.Email != u.Email || byID.Name != u.Name || byID.PasswordHash != u.PasswordHash ||
		byID.Status != u.Status || !byID.CreatedAt.Equal(u.CreatedAt) {
		t.Errorf("FindByID = %+v, want the saved fields of %+v", byID, u)
	}
	if byID.PendingEmail != nil || byID.DeletedAt != nil || byID.TOTPEnabled || byID.TOTPSecret != "" {
		t.Errorf("a fresh user has nullable or TOTP state: %+v", byID)
	}
	byEmail, err := h.Store.FindByEmail(ctx, u.Email.String())
	if err != nil || byEmail.ID != u.ID {
		t.Errorf("FindByEmail = %+v, %v; want user %s", byEmail, err, u.ID)
	}
	_, err = h.Store.FindByID(ctx, uuid.New().String())
	wantErr(t, "FindByID unknown", err, user.ErrNotFound)
	_, err = h.Store.FindByEmail(ctx, "nobody-"+uuid.New().String()+"@example.com")
	wantErr(t, "FindByEmail unknown", err, user.ErrNotFound)
}

func emailUniquePerPool(t *testing.T, h Harness) {
	t.Helper()
	email := uuid.New().String() + "@example.com"
	a := newUser(t, email, now())
	mustSave(t, h, ctx, a)

	other := scope.WithPool(ctx, h.NewPool())
	b := newUser(t, email, now())
	mustSave(t, h, other, b)

	got, err := h.Store.FindByEmail(other, email)
	if err != nil || got.ID != b.ID {
		t.Errorf("FindByEmail in the other pool = %+v, %v; want %s", got, err, b.ID)
	}
	got, err = h.Store.FindByEmail(ctx, email)
	if err != nil || got.ID != a.ID {
		t.Errorf("FindByEmail in the default pool = %+v, %v; want %s", got, err, a.ID)
	}

	// Last step: a constraint violation aborts a Postgres transaction.
	wantErr(t, "Save duplicate email", h.Store.Save(ctx, newUser(t, email, now())), user.ErrEmailTaken)
}

func deletedUsersAreInvisible(t *testing.T, h Harness) {
	t.Helper()
	email := uuid.New().String() + "@example.com"
	u := newUser(t, email, now())
	mustSave(t, h, ctx, u)

	at := now()
	u.Status, u.DeletedAt, u.UpdatedAt = user.StatusDeleted, &at, at
	if err := h.Store.Update(ctx, u); err != nil {
		t.Fatalf("Update to deleted: %v", err)
	}
	_, err := h.Store.FindByID(ctx, u.ID)
	wantErr(t, "FindByID deleted", err, user.ErrNotFound)
	_, err = h.Store.FindByEmail(ctx, email)
	wantErr(t, "FindByEmail deleted", err, user.ErrNotFound)

	// The address is free again.
	mustSave(t, h, ctx, newUser(t, email, now()))
}

func updateRoundTrip(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	pending := "new-" + u.Email.String()
	u.PendingEmail = &pending
	u.Name, u.TOTPSecret, u.TOTPEnabled = "Renamed", "secret", true
	u.UpdatedAt = now()
	if err := h.Store.Update(ctx, u); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got, err := h.Store.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("FindByID: %v", err)
	}
	if got.PendingEmail == nil || *got.PendingEmail != pending || got.Name != "Renamed" ||
		got.TOTPSecret != "secret" || !got.TOTPEnabled {
		t.Errorf("after Update = %+v", got)
	}

	u.PendingEmail = nil
	if err := h.Store.Update(ctx, u); err != nil {
		t.Fatalf("Update clearing pending: %v", err)
	}
	if got, _ = h.Store.FindByID(ctx, u.ID); got.PendingEmail != nil {
		t.Errorf("PendingEmail = %q, want nil", *got.PendingEmail)
	}

	taken := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, taken)
	u.Email = taken.Email
	wantErr(t, "Update onto a taken email", h.Store.Update(ctx, u), user.ErrEmailTaken)
}

func findByIDs(t *testing.T, h Harness) {
	t.Helper()
	a := newUser(t, uuid.New().String()+"@example.com", now())
	b := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, a)
	mustSave(t, h, ctx, b)

	got, err := h.Store.FindByIDs(ctx, []string{a.ID, b.ID, uuid.New().String()})
	if err != nil || len(got) != 2 {
		t.Fatalf("FindByIDs = %d users, %v; want 2", len(got), err)
	}
	got, err = h.Store.FindByIDs(ctx, nil)
	if err != nil || len(got) != 0 {
		t.Errorf("FindByIDs(nil) = %d users, %v; want none", len(got), err)
	}
}

func listUsersPages(t *testing.T, h Harness) {
	t.Helper()
	c := scope.WithPool(ctx, h.NewPool())
	base := now().Add(-time.Hour)
	all := make([]user.User, 0, listed)
	for i := range listed {
		u := newUser(t, uuid.New().String()+"@example.com", base.Add(time.Duration(i)*time.Second))
		mustSave(t, h, c, u)
		all = append(all, u)
	}

	if n, err := h.Store.CountUsers(c); err != nil || n != listed {
		t.Fatalf("CountUsers = %d, %v; want %d", n, err, listed)
	}
	if n, _ := h.Store.CountUsers(scope.WithPool(ctx, h.NewPool())); n != 0 {
		t.Errorf("CountUsers in an empty pool = %d, want 0", n)
	}

	var seen []string
	var cur user.Cursor
	for range 3 {
		page, err := h.Store.ListUsers(c, pageSize, cur)
		if err != nil {
			t.Fatalf("ListUsers: %v", err)
		}
		for _, u := range page {
			seen = append(seen, u.ID)
		}
		if len(page) < pageSize {
			break
		}
		last := page[len(page)-1]
		cur = user.Cursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	if len(seen) != listed {
		t.Fatalf("paging saw %d users, want %d", len(seen), listed)
	}
	for i, id := range seen { // newest first
		if want := all[len(all)-1-i].ID; id != want {
			t.Errorf("position %d = %s, want %s", i, id, want)
		}
	}
}

func searchByEmail(t *testing.T, h Harness) {
	t.Helper()
	c := scope.WithPool(ctx, h.NewPool())
	for _, e := range []string{"alice@example.com", "Alicia@example.com", "bob@example.com", "al_ice@example.com"} {
		mustSave(t, h, c, newUser(t, e, now()))
	}

	got, err := h.Store.SearchByEmail(c, "ali", searchLimit)
	if err != nil || len(got) != 2 {
		t.Fatalf("SearchByEmail(ali) = %d, %v; want 2 (case-insensitive prefix)", len(got), err)
	}
	if got, _ = h.Store.SearchByEmail(c, "al_", searchLimit); len(got) != 1 {
		t.Errorf("SearchByEmail(al_) = %d, want 1: _ is not a wildcard", len(got))
	}
	if got, _ = h.Store.SearchByEmail(c, "", 3); len(got) != 3 {
		t.Errorf("SearchByEmail limit = %d, want 3", len(got))
	}
}

func passwordSwap(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	if err := h.Store.SwapPasswordHash(ctx, u.ID, "hash", "rehash", now()); err != nil {
		t.Fatalf("SwapPasswordHash: %v", err)
	}
	wantErr(t, "stale swap", h.Store.SwapPasswordHash(ctx, u.ID, "hash", "other", now()), user.ErrStateConflict)
	if err := h.Store.SetPasswordHash(ctx, u.ID, "final", now()); err != nil {
		t.Fatalf("SetPasswordHash: %v", err)
	}
	if got, _ := h.Store.FindByID(ctx, u.ID); got.PasswordHash != "final" {
		t.Errorf("PasswordHash = %q, want final", got.PasswordHash)
	}
	wantErr(t, "SetPasswordHash unknown",
		h.Store.SetPasswordHash(ctx, uuid.New().String(), "x", now()), user.ErrNotFound)
}

func plaintextTOTPSecrets(t *testing.T, h Harness) {
	t.Helper()
	now := now()
	plain := newUser(t, uuid.New().String()+"@example.com", now)
	sealed := newUser(t, uuid.New().String()+"@example.com", now)
	mustSave(t, h, ctx, plain)
	mustSave(t, h, ctx, sealed)
	for _, u := range []user.User{plain, sealed} {
		secret := "JBSWY3DPEHPK3PXP" //nolint:gosec // static RFC 6238 test fixture
		if u.ID == sealed.ID {
			secret = "enc:v1:" + secret
		}
		if err := h.Store.SetTOTPSecret(ctx, u.ID, secret, now); err != nil {
			t.Fatalf("SetTOTPSecret: %v", err)
		}
		if err := h.Store.EnableTOTP(ctx, u.ID, now); err != nil {
			t.Fatalf("EnableTOTP: %v", err)
		}
	}
	n, err := h.Store.CountPlaintextTOTPSecrets(ctx)
	if err != nil || n != 1 {
		t.Fatalf("CountPlaintextTOTPSecrets = %d, %v; want 1", n, err)
	}
}

func passwordRecheck(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	checkedAt := now()
	if err := h.Store.SetPasswordRecheck(ctx, u.ID, checkedAt, true); err != nil {
		t.Fatalf("SetPasswordRecheck: %v", err)
	}
	got, err := h.Store.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("FindByID: %v", err)
	}
	if !got.MustChangePassword || got.PasswordRecheckedAt == nil ||
		!got.PasswordRecheckedAt.Equal(checkedAt) {
		t.Fatalf("after the check: must_change=%v at=%v", got.MustChangePassword, got.PasswordRecheckedAt)
	}

	// A rehash of the same password keeps the flag: it is still the flagged one.
	if err = h.Store.SwapPasswordHash(ctx, u.ID, u.PasswordHash, "rehash", now()); err != nil {
		t.Fatalf("SwapPasswordHash: %v", err)
	}
	if got, _ = h.Store.FindByID(ctx, u.ID); !got.MustChangePassword {
		t.Error("a rehash cleared the flag")
	}

	// A new password clears it.
	if err = h.Store.SetPasswordHash(ctx, u.ID, "new", now()); err != nil {
		t.Fatalf("SetPasswordHash: %v", err)
	}
	if got, _ = h.Store.FindByID(ctx, u.ID); got.MustChangePassword {
		t.Error("SetPasswordHash did not clear the flag")
	}
	wantErr(t, "SetPasswordRecheck unknown",
		h.Store.SetPasswordRecheck(ctx, uuid.New().String(), now(), true), user.ErrNotFound)
}

func statusGuard(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	if err := h.Store.SetStatus(ctx, u.ID, user.StatusActive, user.StatusSuspended, now()); err != nil {
		t.Fatalf("SetStatus: %v", err)
	}
	wantErr(t, "SetStatus from a stale status",
		h.Store.SetStatus(ctx, u.ID, user.StatusActive, user.StatusDeleted, now()), user.ErrStateConflict)
	if got, _ := h.Store.FindByID(ctx, u.ID); got.Status != user.StatusSuspended {
		t.Errorf("Status = %s, want suspended", got.Status)
	}
}

func pendingEmail(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)
	wantErr(t, "Confirm with nothing pending", h.Store.ConfirmPendingEmail(ctx, u.ID, now()), user.ErrStateConflict)

	next := uuid.New().String() + "@example.com"
	if err := h.Store.SetPendingEmail(ctx, u.ID, next, now()); err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}
	if err := h.Store.ConfirmPendingEmail(ctx, u.ID, now()); err != nil {
		t.Fatalf("ConfirmPendingEmail: %v", err)
	}
	got, _ := h.Store.FindByID(ctx, u.ID)
	if got.Email.String() != next || got.PendingEmail != nil {
		t.Errorf("after confirm: email %q pending %v, want %q and nil", got.Email, got.PendingEmail, next)
	}

	// Another user takes the address while the change is pending.
	v := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, v)
	if err := h.Store.SetPendingEmail(ctx, u.ID, v.Email.String(), now()); err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}
	wantErr(t, "Confirm onto a taken address", h.Store.ConfirmPendingEmail(ctx, u.ID, now()), user.ErrEmailTaken)
}

// guardedPendingEmail covers user.PendingEmailFieldUpdater on a store that
// implements it.
func guardedPendingEmail(t *testing.T, h Harness) {
	t.Helper()
	guarded, ok := any(h.Store).(user.PendingEmailFieldUpdater)
	if !ok {
		t.Skip("the store has no guarded email-change writes")
	}
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	next := uuid.New().String() + "@example.com"
	if err := h.Store.SetPendingEmail(ctx, u.ID, next, now()); err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}
	wantErr(t, "Confirm another address",
		guarded.ConfirmPendingEmailIf(ctx, u.ID, "other@example.com", now()), user.ErrStateConflict)
	if err := guarded.ConfirmPendingEmailIf(ctx, u.ID, next, now()); err != nil {
		t.Fatalf("ConfirmPendingEmailIf: %v", err)
	}

	if err := h.Store.SetPendingEmail(ctx, u.ID, "later@example.com", now()); err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}
	for range 2 {
		if err := guarded.ClearPendingEmail(ctx, u.ID, now()); err != nil {
			t.Fatalf("ClearPendingEmail: %v", err)
		}
	}
	got, err := h.Store.FindByID(ctx, u.ID)
	if err != nil || got.Email.String() != next || got.PendingEmail != nil {
		t.Errorf("after clear: email %q pending %v err %v, want %q and nil", got.Email, got.PendingEmail, err, next)
	}
	wantErr(t, "Clear a missing user",
		guarded.ClearPendingEmail(ctx, uuid.New().String(), now()), user.ErrNotFound)
}

func totpFlow(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	wantErr(t, "Enable without a secret", h.Store.EnableTOTP(ctx, u.ID, now()), user.ErrStateConflict)
	if err := h.Store.SetTOTPSecret(ctx, u.ID, "s1", now()); err != nil {
		t.Fatalf("SetTOTPSecret: %v", err)
	}
	if err := h.Store.EnableTOTP(ctx, u.ID, now()); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}
	wantErr(t, "SetTOTPSecret while enabled", h.Store.SetTOTPSecret(ctx, u.ID, "s2", now()), user.ErrStateConflict)
	if got, _ := h.Store.FindByID(ctx, u.ID); !got.TOTPEnabled || got.TOTPSecret != "s1" {
		t.Errorf("after enable = %+v", got)
	}
	if err := h.Store.ClearTOTP(ctx, u.ID, now()); err != nil {
		t.Fatalf("ClearTOTP: %v", err)
	}
	if got, _ := h.Store.FindByID(ctx, u.ID); got.TOTPEnabled || got.TOTPSecret != "" {
		t.Errorf("after clear = %+v", got)
	}
}

func setDeletedScrubs(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)

	if err := h.Store.SetPasswordRecheck(ctx, u.ID, now(), true); err != nil {
		t.Fatalf("SetPasswordRecheck: %v", err)
	}
	if err := h.Store.SetDeleted(ctx, u.ID, now()); err != nil {
		t.Fatalf("SetDeleted: %v", err)
	}
	_, err := h.Store.FindByID(ctx, u.ID)
	wantErr(t, "FindByID after SetDeleted", err, user.ErrNotFound)
	wantErr(t, "second SetDeleted", h.Store.SetDeleted(ctx, u.ID, now()), user.ErrNotFound)
	mustSave(t, h, ctx, newUser(t, u.Email.String(), now())) // the address is free
}

func missingUser(t *testing.T, h Harness) {
	t.Helper()
	id := uuid.New().String()
	wantErr(t, "SetName", h.Store.SetName(ctx, id, "x", now()), user.ErrNotFound)
	wantErr(t, "SetPendingEmail", h.Store.SetPendingEmail(ctx, id, "a@example.com", now()), user.ErrNotFound)
	wantErr(t, "ClearTOTP", h.Store.ClearTOTP(ctx, id, now()), user.ErrNotFound)
	wantErr(t, "SetTOTPSecret", h.Store.SetTOTPSecret(ctx, id, "s", now()), user.ErrStateConflict)
	wantErr(t, "SetStatus",
		h.Store.SetStatus(ctx, id, user.StatusActive, user.StatusSuspended, now()), user.ErrStateConflict)
}

func suspensionDetails(t *testing.T, h Harness) {
	t.Helper()
	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, u)
	if got, _ := h.Store.FindByID(ctx, u.ID); got.Suspension != nil {
		t.Fatalf("a fresh user has suspension details: %+v", got.Suspension)
	}

	// Suspend with details: status and details land together.
	until := now().Add(time.Hour)
	if err := h.Store.SetSuspension(
		ctx,
		u.ID,
		user.Suspension{Until: &until, Reason: "spam", By: "admin-1"},
		now(),
	); err != nil {
		t.Fatalf("SetSuspension: %v", err)
	}
	got, err := h.Store.FindByID(ctx, u.ID)
	if err != nil || got.Status != user.StatusSuspended || got.Suspension == nil {
		t.Fatalf("after SetSuspension: %+v, %v", got, err)
	}
	if sp := got.Suspension; sp.Reason != "spam" || sp.By != "admin-1" || sp.Until == nil ||
		!sp.Until.Equal(until) || sp.At.IsZero() {
		t.Errorf("suspension = %+v, want the reason, actor, end and a start time", sp)
	}

	// Replace the details of a suspension: an open-ended one this time.
	if err = h.Store.SetSuspension(ctx, u.ID, user.Suspension{Reason: "again", By: "admin-2"}, now()); err != nil {
		t.Fatalf("SetSuspension on a suspended user: %v", err)
	}
	got, _ = h.Store.FindByID(ctx, u.ID)
	if got.Suspension == nil || got.Suspension.Reason != "again" || got.Suspension.Until != nil {
		t.Errorf("replaced suspension = %+v, want an open-ended one", got.Suspension)
	}

	// Update round-trips the details like any other field.
	got.Suspension.Reason = "edited"
	if err = h.Store.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if again, _ := h.Store.FindByID(ctx, u.ID); again.Suspension == nil || again.Suspension.Reason != "edited" {
		t.Errorf("Update lost the details: %+v", again.Suspension)
	}

	// Lifting the suspension drops them.
	if err = h.Store.SetStatus(ctx, u.ID, user.StatusSuspended, user.StatusActive, now()); err != nil {
		t.Fatal(err)
	}
	if lifted, _ := h.Store.FindByID(ctx, u.ID); lifted.Status != user.StatusActive || lifted.Suspension != nil {
		t.Errorf("after reactivation: %s, %+v, want active with no details", lifted.Status, lifted.Suspension)
	}

	// Only an active or suspended user can be suspended; deleting scrubs the details.
	pending := newUser(t, uuid.New().String()+"@example.com", now())
	pending.Status = user.StatusPending
	mustSave(t, h, ctx, pending)
	wantErr(t, "SetSuspension on a pending user",
		h.Store.SetSuspension(ctx, pending.ID, user.Suspension{Reason: "x"}, now()), user.ErrStateConflict)
	if err = h.Store.SetSuspension(ctx, u.ID, user.Suspension{Reason: "gone soon"}, now()); err != nil {
		t.Fatal(err)
	}
	if err = h.Store.SetDeleted(ctx, u.ID, now()); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "SetSuspension on a deleted user",
		h.Store.SetSuspension(ctx, u.ID, user.Suspension{Reason: "x"}, now()), user.ErrStateConflict)
}

// suspendWith stores u as suspended with until (nil for open-ended), through
// the targeted write so the status and the details land together.
func suspendWith(t *testing.T, h Harness, u user.User, until *time.Time) {
	t.Helper()
	mustSave(t, h, ctx, u)
	if err := h.Store.SetSuspension(
		ctx, u.ID, user.Suspension{Until: until, Reason: "test", By: "admin"},
		now(),
	); err != nil {
		t.Fatalf("SetSuspension %s: %v", u.Email, err)
	}
}

func expiredSuspensionsSweep(t *testing.T, h Harness) {
	t.Helper()

	elapsed := now().Add(-time.Hour)
	later := now().Add(time.Hour)
	expired := newUser(t, uuid.New().String()+"@example.com", now())
	suspendWith(t, h, expired, &elapsed)
	upcoming := newUser(t, uuid.New().String()+"@example.com", now())
	suspendWith(t, h, upcoming, &later)
	open := newUser(t, uuid.New().String()+"@example.com", now())
	suspendWith(t, h, open, nil)
	other := newUser(t, uuid.New().String()+"@example.com", now())
	otherCtx := scope.WithPool(ctx, h.NewPool())
	mustSave(t, h, otherCtx, other)
	if err := h.Store.SetSuspension(
		otherCtx, other.ID, user.Suspension{Until: &elapsed, Reason: "other pool"}, now(),
	); err != nil {
		t.Fatalf("SetSuspension in another pool: %v", err)
	}

	n, err := h.Store.ReactivateExpired(ctx, now())
	if err != nil {
		t.Fatalf("ReactivateExpired: %v", err)
	}
	if n != 1 {
		t.Fatalf("ReactivateExpired lifted %d, want 1", n)
	}
	got, err := h.Store.FindByID(ctx, expired.ID)
	if err != nil || got.Status != user.StatusActive || got.Suspension != nil {
		t.Errorf("elapsed suspension: %s, %+v, %v; want active with no details", got.Status, got.Suspension, err)
	}
	for _, c := range []suspensionCase{{upcoming, false}, {open, false}, {other, true}} {
		at := ctx
		if c.pool {
			at = otherCtx
		}
		if again, err := h.Store.FindByID(at, c.user.ID); err != nil || again.Status != user.StatusSuspended {
			t.Errorf("%s: %s, %v; want still suspended", c.user.Email, again.Status, err)
		}
	}

	// A second sweep finds nothing: the write is idempotent.
	if n, err = h.Store.ReactivateExpired(ctx, now()); err != nil || n != 0 {
		t.Errorf("second ReactivateExpired = %d, %v; want 0, nil", n, err)
	}
}

func listFiltered(t *testing.T, h Harness) {
	t.Helper()

	active := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, ctx, active)
	later := now().Add(time.Hour)
	upcoming := newUser(t, uuid.New().String()+"@example.com", now())
	suspendWith(t, h, upcoming, &later)
	elapsed := now().Add(-time.Hour)
	expired := newUser(t, uuid.New().String()+"@example.com", now())
	suspendWith(t, h, expired, &elapsed)

	wantIDs := func(op string, filter user.ListFilter, want ...string) {
		t.Helper()
		got, err := h.Store.ListFiltered(ctx, filter, filterLimit, user.Cursor{})
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		ids := map[string]bool{}
		for _, u := range got {
			ids[u.ID] = true
		}
		if len(got) != len(want) {
			t.Fatalf("%s returned %d users, want %d", op, len(got), len(want))
		}
		for _, id := range want {
			if !ids[id] {
				t.Errorf("%s is missing %s", op, id)
			}
		}
	}

	wantIDs("no filter", user.ListFilter{}, active.ID, upcoming.ID, expired.ID)
	wantIDs("suspended", user.ListFilter{Status: user.StatusSuspended}, upcoming.ID, expired.ID)
	wantIDs("active", user.ListFilter{Status: user.StatusActive}, active.ID)
	wantIDs("none", user.ListFilter{Status: user.StatusPending})
	wantIDs("expired", user.ListFilter{ExpiredSuspensions: true}, expired.ID)
}

func countPasswordHashes(t *testing.T, h Harness) {
	t.Helper()

	argon := newUser(t, uuid.New().String()+"@example.com", now())
	argon.PasswordHash = "$argon2id$v=19$m=65536,t=1,p=1$c2FsdA$aGFzaA"
	bcryptUser := newUser(t, uuid.New().String()+"@example.com", now())
	bcryptUser.PasswordHash = "$2b$10$abcdefghijklmnopqrstuv"
	empty := newUser(t, uuid.New().String()+"@example.com", now())
	empty.PasswordHash = ""
	for _, u := range []user.User{argon, bcryptUser, empty} {
		mustSave(t, h, ctx, u)
	}
	// Another pool is not counted.
	other := newUser(t, uuid.New().String()+"@example.com", now())
	other.PasswordHash = "$2b$10$abcdefghijklmnopqrstuv"
	mustSave(t, h, scope.WithPool(ctx, h.NewPool()), other)

	got, err := h.Store.CountPasswordHashes(ctx)
	if err != nil {
		t.Fatalf("CountPasswordHashes: %v", err)
	}
	want := user.PasswordHashReport{Argon2id: 1, Bcrypt: 1, Other: 1}
	if got != want {
		t.Errorf("CountPasswordHashes = %+v, want %+v", got, want)
	}
}

// otherPoolIsolation proves a call scoped to one pool neither reads nor changes
// a user that lives in another, even with the user's id in hand. A write by id
// that forgets the pool would let one tenant alter another's account.
func otherPoolIsolation(t *testing.T, h Harness) {
	t.Helper()
	owner := scope.WithPool(ctx, h.NewPool())
	other := scope.WithPool(ctx, h.NewPool())

	u := newUser(t, uuid.New().String()+"@example.com", now())
	mustSave(t, h, owner, u)

	// Reads from the other pool see nothing.
	_, err := h.Store.FindByID(other, u.ID)
	wantErr(t, "FindByID from another pool", err, user.ErrNotFound)
	_, err = h.Store.FindByEmail(other, u.Email.String())
	wantErr(t, "FindByEmail from another pool", err, user.ErrNotFound)
	if got, _ := h.Store.FindByIDs(other, []string{u.ID}); len(got) != 0 {
		t.Errorf("FindByIDs from another pool = %d users, want 0", len(got))
	}
	if n, _ := h.Store.CountUsers(other); n != 0 {
		t.Errorf("CountUsers from another pool = %d, want 0", n)
	}
	if got, _ := h.Store.ListUsers(other, listed, user.Cursor{}); len(got) != 0 {
		t.Errorf("ListUsers from another pool = %d users, want 0", len(got))
	}
	if got, _ := h.Store.SearchByEmail(other, u.Email.String()[:3], searchLimit); len(got) != 0 {
		t.Errorf("SearchByEmail from another pool = %d users, want 0", len(got))
	}
	if got, _ := h.Store.ListFiltered(other, user.ListFilter{}, listed, user.Cursor{}); len(got) != 0 {
		t.Errorf("ListFiltered from another pool = %d users, want 0", len(got))
	}

	// Writes by id from the other pool must fail and leave the user untouched.
	at := now()
	writes := []writeCase{
		{func() error { return h.Store.SetName(other, u.ID, "hijacked", at) }, "SetName"},
		{func() error { return h.Store.SetPasswordHash(other, u.ID, "hijacked", at) }, "SetPasswordHash"},
		{
			func() error { return h.Store.SwapPasswordHash(other, u.ID, u.PasswordHash, "hijacked", at) },
			"SwapPasswordHash",
		},
		{func() error {
			return h.Store.SetStatus(other, u.ID, user.StatusActive, user.StatusSuspended, at)
		}, "SetStatus"},
		{func() error { return h.Store.SetPendingEmail(other, u.ID, "evil@example.com", at) }, "SetPendingEmail"},
		{func() error { return h.Store.ConfirmPendingEmail(other, u.ID, at) }, "ConfirmPendingEmail"},
		{func() error { return h.Store.SetTOTPSecret(other, u.ID, "hijacked", at) }, "SetTOTPSecret"},
		{func() error { return h.Store.EnableTOTP(other, u.ID, at) }, "EnableTOTP"},
		{func() error { return h.Store.ClearTOTP(other, u.ID, at) }, "ClearTOTP"},
		{func() error { return h.Store.SetPasswordRecheck(other, u.ID, at, true) }, "SetPasswordRecheck"},
		{func() error {
			return h.Store.SetSuspension(other, u.ID, user.Suspension{Reason: "hijacked"}, at)
		}, "SetSuspension"},
		{func() error { return h.Store.SetDeleted(other, u.ID, at) }, "SetDeleted"},
	}
	// Update, like an UPDATE that matches no row, reports nothing; the check
	// below proves it changed nothing.
	c := u
	c.Name = "hijacked"
	_ = h.Store.Update(other, c)
	for _, w := range writes {
		if err := w.fn(); err == nil {
			t.Errorf("%s from another pool succeeded, want an error", w.name)
		}
	}

	got, err := h.Store.FindByID(owner, u.ID)
	if err != nil {
		t.Fatalf("FindByID in the owning pool: %v", err)
	}
	if got.Name != u.Name || got.PasswordHash != u.PasswordHash || got.Status != user.StatusActive ||
		got.TOTPEnabled || got.TOTPSecret != "" || got.PendingEmail != nil {
		t.Errorf("user changed by another pool: %+v", got)
	}
}
