// Package user owns the user account bounded context: who a user is, their
// lifecycle (pending → active → suspended → deleted), and their identity
// attributes. It contains no authentication logic — password hashing and
// token management belong to the auth package.
package user

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/ralvarezdev/email"
)

const (
	// StatusPending is the initial state after registration; the user has not
	// yet confirmed their email address.
	StatusPending Status = "pending"

	// StatusActive means the user's email is confirmed and the account is in
	// good standing.
	StatusActive Status = "active"

	// StatusSuspended means the account has been administratively disabled;
	// authentication is rejected but the account is recoverable.
	StatusSuspended Status = "suspended"

	// StatusDeleted means the account has been soft-deleted and PII has been
	// scrubbed. The row is retained for referential integrity.
	StatusDeleted Status = "deleted"

	// MaxSuspensionReasonLen bounds a suspension's reason, in bytes.
	MaxSuspensionReasonLen = 500

	// MaxSuspensionByLen bounds a suspension's actor, in bytes.
	MaxSuspensionByLen = 200
)

var (
	// ErrNotFound is returned by UserStore when no user matches the query.
	ErrNotFound = errors.New("user: not found")

	// ErrEmailTaken is returned by UserStore.Save and UserStore.Update when
	// the email address is already registered to another account.
	ErrEmailTaken = errors.New("user: email already taken")

	// ErrInvalidEmail is returned by NewEmail when the raw address fails the
	// format validation regex.
	ErrInvalidEmail = errors.New("user: invalid email address")

	// ErrInvalidTransition is returned when a state mutation would violate the
	// allowed lifecycle graph (e.g. pending → suspended is not permitted).
	ErrInvalidTransition = errors.New("user: invalid status transition")

	// ErrInvalidSuspension is returned when a suspension's details are not
	// acceptable: an Until that is not in the future, or a reason or actor that is
	// too long.
	ErrInvalidSuspension = errors.New("user: invalid suspension")

	// ErrUnsupported is returned by the optional Service operations whose store
	// does not implement the capability they need (a sweep or a filtered list).
	ErrUnsupported = errors.New("user: operation not supported by the configured store")

	emailRE = regexp.MustCompile(`(?i)^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`)
)

// Status is the account lifecycle state. Legal transitions are:
//
//	pending   → active    | deleted
//	active    → suspended | deleted
//	suspended → active   | deleted
//
// Possible values are StatusPending, StatusActive, StatusSuspended, and StatusDeleted.
type Status string

// Email is a validated email address value object. The zero value is invalid;
// always construct with NewEmail.
type Email struct {
	value string
}

// Cursor identifies a position in the newest-first user listing, as the
// (CreatedAt, ID) of the last row seen. The zero value starts from the
// first page.
type Cursor struct {
	CreatedAt time.Time
	ID        string
}

// Suspension records why and until when an account is suspended. A suspension
// made without details (Service.Suspend) has none, and is open-ended.
type Suspension struct {
	// At is when the suspension was recorded.
	At time.Time
	// Until is when it ends; nil is open-ended. An elapsed Until is honored the
	// next time the account signs in or refreshes (see Expired).
	Until *time.Time
	// Reason is free text for administrators. It is never shown to the user by
	// identity: a suspended account is told only that it is inactive.
	Reason string
	// By identifies who suspended the account (an administrator's user id, say).
	By string
}

// User is the user account entity. It owns its state transitions and never
// calls a crypto library — password hashing is delegated to auth.PasswordHasher.
type User struct {
	UpdatedAt    time.Time
	CreatedAt    time.Time
	DeletedAt    *time.Time
	PendingEmail *string // non-nil while an email-change flow is in progress
	// PasswordRecheckedAt is when the stored password was last checked against
	// the breach policy (identity.WithPasswordRecheck); nil when it never was or
	// the password has been replaced since.
	PasswordRecheckedAt *time.Time
	// Suspension holds the details of a suspension made with them; nil for an
	// account that is not suspended and for one suspended without details.
	Suspension   *Suspension
	Email        Email
	ID           string
	Name         string
	PasswordHash string
	// PoolID is the user pool the user belongs to; email is unique within it.
	PoolID     string
	TOTPSecret string
	Status     Status
	// MustChangePassword is set when a background re-check found the stored
	// password in the breach corpus. The sign-in succeeds and carries the flag
	// so the application asks for a new password; setting one clears it.
	MustChangePassword bool
	TOTPEnabled        bool
}

// Expired reports whether the suspension has an end that is not after now.
func (s Suspension) Expired(now time.Time) bool {
	return s.Until != nil && !now.Before(*s.Until)
}

// Validate reports ErrInvalidSuspension for an Until not after now or text over
// the bounds.
func (s Suspension) Validate(now time.Time) error {
	switch {
	case s.Until != nil && !s.Until.After(now):
		return fmt.Errorf("%w: until is not in the future", ErrInvalidSuspension)
	case len(s.Reason) > MaxSuspensionReasonLen:
		return fmt.Errorf("%w: reason is over %d bytes", ErrInvalidSuspension, MaxSuspensionReasonLen)
	case len(s.By) > MaxSuspensionByLen:
		return fmt.Errorf("%w: by is over %d bytes", ErrInvalidSuspension, MaxSuspensionByLen)
	}

	return nil
}

// IsZero reports whether c is the zero value (i.e. the first page).
func (c Cursor) IsZero() bool {
	return c.CreatedAt.IsZero() && c.ID == ""
}

// String returns the string representation of the status, matching the value
// stored in the database.
func (s Status) String() string {
	return string(s)
}

// canTransitionTo reports whether the move from s to next is legal.
func (s Status) canTransitionTo(next Status) bool {
	// Map defines legal transitions: current status → set of allowed next statuses.
	legalTransitions := map[Status]map[Status]bool{
		StatusPending: {
			StatusActive:  true,
			StatusDeleted: true,
		},
		StatusActive: {
			StatusSuspended: true,
			StatusDeleted:   true,
		},
		StatusSuspended: {
			StatusActive:  true,
			StatusDeleted: true,
		},
	}

	allowedNextStatuses, exists := legalTransitions[s]
	return exists && allowedNextStatuses[next]
}

// NewEmail returns an Email, or ErrInvalidEmail if raw fails format validation.
//
// The stored form is email.CanonicalAddress's: surrounding whitespace dropped,
// Unicode composed (NFC), the domain in ASCII (an internationalized one becomes
// its punycode form) and everything lower-cased, so two spellings of one address
// do not become two accounts and a token or a response carries the same string.
// The format check is identity's own and stricter than the kit's parser — a bare
// address, an ASCII local part, a dotted domain with a 2+ letter suffix, no
// display name — because this address is the account's key, not just a
// recipient. Provider-specific rewriting (Gmail's dots and +tags) is
// deliberately not done: it would merge addresses some domains keep distinct.
func NewEmail(raw string) (Email, error) {
	canonical, err := email.CanonicalAddress(raw)
	if err != nil || !emailRE.MatchString(canonical) {
		return Email{}, fmt.Errorf("%w: %q", ErrInvalidEmail, raw)
	}
	return Email{value: canonical}, nil
}

func (e Email) String() string {
	return e.value
}

// IsZero reports whether the Email is the zero value (unset / scrubbed).
func (e Email) IsZero() bool {
	return e.value == ""
}

// Activate transitions the user from pending → active (email verified).
//
// Only a pending user can be activated: a suspended account must go through
// Reactivate so a stale verification link cannot lift a suspension.
func (u *User) Activate(now time.Time) error {
	if u.Status != StatusPending {
		return fmt.Errorf("%w: %s → %s", ErrInvalidTransition, u.Status, StatusActive)
	}
	if err := u.transition(StatusActive); err != nil {
		return err
	}
	u.UpdatedAt = now
	return nil
}

// Suspend transitions the user from active → suspended.
func (u *User) Suspend(now time.Time) error {
	if err := u.transition(StatusSuspended); err != nil {
		return err
	}
	u.UpdatedAt = now
	return nil
}

// SuspendWith suspends the user with details. Unlike Suspend it is also legal
// for a user who is already suspended, and then replaces the earlier details
// (to extend a suspension or change its reason). It rejects invalid details with
// ErrInvalidSuspension, and a pending or deleted user with ErrInvalidTransition.
func (u *User) SuspendWith(now time.Time, s Suspension) error {
	if err := s.Validate(now); err != nil {
		return err
	}
	if u.Status != StatusSuspended {
		if err := u.transition(StatusSuspended); err != nil {
			return err
		}
	}
	s.At = now
	u.Suspension = &s
	u.UpdatedAt = now

	return nil
}

// SuspensionExpired reports whether the user is suspended with details whose end
// has passed, so the account should be treated as active again.
func (u User) SuspensionExpired(now time.Time) bool {
	return u.Status == StatusSuspended && u.Suspension != nil && u.Suspension.Expired(now)
}

// Reactivate transitions the user from suspended → active and drops the
// suspension details.
//
// Only a suspended user can be reactivated; a pending one must verify its email.
func (u *User) Reactivate(now time.Time) error {
	if u.Status != StatusSuspended {
		return fmt.Errorf("%w: %s → %s", ErrInvalidTransition, u.Status, StatusActive)
	}
	if err := u.transition(StatusActive); err != nil {
		return err
	}
	u.Suspension = nil
	u.UpdatedAt = now
	return nil
}

// Delete soft-deletes the user, scrubs PII fields, and records DeletedAt. It is
// legal from pending (an unverified account can be erased), active and
// suspended.
// This satisfies GDPR erasure while preserving the row for referential integrity.
func (u *User) Delete(now time.Time) error {
	if err := u.transition(StatusDeleted); err != nil {
		return err
	}
	u.scrapePII()
	u.DeletedAt = &now
	u.UpdatedAt = now
	return nil
}

// scrapePII removes personally identifiable information from the user record.
// Called during account deletion to satisfy GDPR erasure requirements.
func (u *User) scrapePII() {
	u.Email = Email{}
	u.Name = ""
	u.PasswordHash = ""
	u.TOTPSecret = ""
	u.TOTPEnabled = false
	u.PendingEmail = nil
}

func (u *User) transition(next Status) error {
	if !u.Status.canTransitionTo(next) {
		return fmt.Errorf("%w: %s → %s", ErrInvalidTransition, u.Status, next)
	}
	u.Status = next
	return nil
}
