package user

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrStateConflict is returned by FieldUpdater methods whose guard no longer
	// holds when the write executes — e.g. the user's status changed between the
	// read and the write. The caller may re-read and retry.
	ErrStateConflict = errors.New("user: concurrent state change")

	// ErrNoPendingEmail is returned by ConfirmEmailChange when the user has no
	// email change in progress.
	ErrNoPendingEmail = errors.New("user: no pending email change")
)

// FieldUpdater is an optional UserStore capability: targeted single-purpose
// writes that touch only the columns they own, so concurrent mutations of
// different fields (a login rehash racing a Suspend, say) cannot overwrite
// each other the way a read-modify-write of the whole row can.
//
// Service uses it automatically when its store implements it and falls back to
// FindByID + Update otherwise. user/postgres.Store implements it. now is the
// value written to updated_at.
type FieldUpdater interface {
	AccountFieldUpdater
	ProfileFieldUpdater
	TOTPFieldUpdater
}

// AccountFieldUpdater writes the password hash and lifecycle status.
type AccountFieldUpdater interface {
	// SetPasswordHash replaces the password hash. Returns ErrNotFound when the
	// user is absent or deleted.
	SetPasswordHash(ctx context.Context, id, hash string, now time.Time) error

	// SwapPasswordHash replaces the password hash only while it still equals
	// expected. Returns ErrStateConflict when it changed (or the user is gone).
	SwapPasswordHash(ctx context.Context, id, expected, hash string, now time.Time) error

	// SetStatus moves the user from status from to status to only while the
	// stored status still equals from. Returns ErrStateConflict otherwise.
	SetStatus(ctx context.Context, id string, from, to Status, now time.Time) error
}

// ProfileFieldUpdater writes the display name and the pending-email change.
type ProfileFieldUpdater interface {
	// SetName replaces the display name. Returns ErrNotFound when the user is
	// absent or deleted.
	SetName(ctx context.Context, id, name string, now time.Time) error

	// SetPendingEmail records a pending email change, replacing any earlier one.
	// Returns ErrNotFound when the user is absent or deleted.
	SetPendingEmail(ctx context.Context, id, pending string, now time.Time) error

	// ConfirmPendingEmail atomically swaps the pending email into the live one
	// and clears the pending field. Returns ErrStateConflict when nothing is
	// pending, and ErrEmailTaken when the address is now in use.
	ConfirmPendingEmail(ctx context.Context, id string, now time.Time) error
}

// PendingEmailFieldUpdater is an optional UserStore capability for the guarded
// writes of an email change. Service requires it of a FieldUpdater store to
// confirm a change for one address (ConfirmEmailChangeTo). user/postgres.Store
// and user/memory.Store implement it.
type PendingEmailFieldUpdater interface {
	// ConfirmPendingEmailIf is ConfirmPendingEmail only while the pending address
	// still equals expected. Returns ErrStateConflict otherwise, and
	// ErrEmailTaken when the address is now in use.
	ConfirmPendingEmailIf(ctx context.Context, id, expected string, now time.Time) error

	// ClearPendingEmail drops a pending change; with none pending it does
	// nothing. Returns ErrNotFound when the user is absent or deleted.
	ClearPendingEmail(ctx context.Context, id string, now time.Time) error
}

// TOTPFieldUpdater writes the TOTP secret and enablement flag.
type TOTPFieldUpdater interface {
	// SetTOTPSecret stores a not-yet-active secret while TOTP is disabled.
	// Returns ErrStateConflict when TOTP is already enabled or the user is gone.
	SetTOTPSecret(ctx context.Context, id, secret string, now time.Time) error

	// EnableTOTP activates TOTP only while a secret is stored. Returns
	// ErrStateConflict otherwise.
	EnableTOTP(ctx context.Context, id string, now time.Time) error

	// ClearTOTP removes the secret and disables TOTP. Returns ErrNotFound when
	// the user is absent or deleted.
	ClearTOTP(ctx context.Context, id string, now time.Time) error
}

// DeleteFieldUpdater is an optional UserStore capability: a targeted
// soft-delete that scrubs the PII columns and stamps status/deleted_at without
// rewriting (and so without overwriting concurrent writes to) the rest of the
// row. Service uses it for Delete when the store implements it.
type DeleteFieldUpdater interface {
	// SetDeleted soft-deletes the user: status deleted, email/name/password
	// hash/TOTP secret cleared, TOTP disabled, pending email dropped, and
	// updated_at/deleted_at set to now. It writes only while the user is not
	// already deleted and returns ErrNotFound otherwise.
	SetDeleted(ctx context.Context, id string, now time.Time) error
}

// PasswordSwapper is implemented by UserService values that can replace a
// password hash conditionally. It lets a caller that hashed a password it just
// verified (login rehash) avoid overwriting a password changed in the
// meantime. Service implements it.
type PasswordSwapper interface {
	// SwapPasswordHash stores hash only while the stored hash still equals
	// expected; otherwise it returns ErrStateConflict.
	SwapPasswordHash(ctx context.Context, id, expected, hash string) error
}

// PasswordRecheckStore is an optional Store capability: one targeted write of
// the outcome of the background breach re-check, so a login does not rewrite
// the whole row. Both shipped stores implement it. Service falls back to a
// read-modify-write of the row when the store does not, and a hash write clears
// the flag on its own.
type PasswordRecheckStore interface {
	// SetPasswordRecheck records that the stored password was checked at
	// recheckedAt and sets must_change_password to compromised.
	SetPasswordRecheck(ctx context.Context, id string, recheckedAt time.Time, compromised bool) error
}

// PasswordRecheckRecorder is an optional capability of Accounts: recording the
// outcome of a background breach check. user.Service implements it; the root
// package returns ErrUnsupported when the configured Accounts does not.
type PasswordRecheckRecorder interface {
	// SetPasswordRecheck records the outcome of one breach check of the stored
	// password (see PasswordRecheckStore).
	SetPasswordRecheck(ctx context.Context, id string, recheckedAt time.Time, compromised bool) error
}

// SuspensionFieldUpdater is an optional UserStore capability: a targeted write
// of the suspension details together with the status, so a suspension and its
// reason land in one statement. Service uses it for SuspendWith when the store
// implements it. SetStatus clears the details, so a reactivation drops them.
type SuspensionFieldUpdater interface {
	// SetSuspension suspends the user with s, or replaces the details of one
	// already suspended, and writes now as updated_at and as the suspension's
	// start. It returns ErrStateConflict when the user is neither active nor
	// suspended (or is gone).
	SetSuspension(ctx context.Context, id string, s Suspension, now time.Time) error
}

// SuspensionManager is an optional capability of Accounts: suspending with a
// reason and an end. Service implements it; the root package returns
// auth.ErrUnsupported when the configured Accounts does not.
type SuspensionManager interface {
	// SuspendWith suspends the user with details s (see User.SuspendWith).
	SuspendWith(ctx context.Context, id string, s Suspension) error
}

// SuspensionSweeper lifts every suspension of the pool whose end has passed, in
// one write, for the accounts nobody signs in to (the login and refresh lookups
// only settle one when its owner comes back). A store may implement it; Service
// implements it for Accounts and returns ErrUnsupported when the store does not.
type SuspensionSweeper interface {
	// ReactivateExpired sets every suspended user of the pool whose Until is at
	// or before now back to active, clearing the suspension details and bumping
	// updated_at, and returns how many accounts it lifted. Open-ended suspensions
	// and the ones still in the future stay put.
	ReactivateExpired(ctx context.Context, now time.Time) (int, error)
}
