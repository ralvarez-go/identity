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
)

// Sentinel errors.
var (
	ErrNotFound          = errors.New("user: not found")
	ErrEmailTaken        = errors.New("user: email already taken")
	ErrInvalidEmail      = errors.New("user: invalid email address")
	ErrInvalidTransition = errors.New("user: invalid status transition")
)

// UserStatus is the account lifecycle state. Legal transitions are:
//
//	pending  → active
//	active   → suspended | deleted
//	suspended → active   | deleted
type UserStatus string

const (
	StatusPending   UserStatus = "pending"
	StatusActive    UserStatus = "active"
	StatusSuspended UserStatus = "suspended"
	StatusDeleted   UserStatus = "deleted"
)

func (s UserStatus) String() string { return string(s) }

// canTransitionTo reports whether the move from s to next is legal.
func (s UserStatus) canTransitionTo(next UserStatus) bool {
	switch s {
	case StatusPending:
		return next == StatusActive
	case StatusActive:
		return next == StatusSuspended || next == StatusDeleted
	case StatusSuspended:
		return next == StatusActive || next == StatusDeleted
	default:
		return false
	}
}

// Email is a validated email address value object. The zero value is invalid;
// always construct with NewEmail.
type Email struct {
	value string
}

var emailRE = regexp.MustCompile(`(?i)^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`)

// NewEmail returns an Email, or ErrInvalidEmail if raw fails format validation.
func NewEmail(raw string) (Email, error) {
	if !emailRE.MatchString(raw) {
		return Email{}, fmt.Errorf("%w: %q", ErrInvalidEmail, raw)
	}
	return Email{value: raw}, nil
}

func (e Email) String() string { return e.value }

// IsZero reports whether the Email is the zero value (unset / scrubbed).
func (e Email) IsZero() bool { return e.value == "" }

// User is the user account entity. It owns its state transitions and never
// calls a crypto library — password hashing is delegated to auth.PasswordHasher.
type User struct {
	ID           string
	Email        Email
	Name         string
	PasswordHash string
	TOTPSecret   string
	TOTPEnabled  bool
	Status       UserStatus
	PendingEmail *string // non-nil while an email-change flow is in progress
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DeletedAt    *time.Time
}

// Activate transitions the user from pending → active (email verified).
func (u *User) Activate(now time.Time) error {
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

// Reactivate transitions the user from suspended → active.
func (u *User) Reactivate(now time.Time) error {
	if err := u.transition(StatusActive); err != nil {
		return err
	}
	u.UpdatedAt = now
	return nil
}

// Delete soft-deletes the user, scrubs PII fields, and records DeletedAt.
// This satisfies GDPR erasure while preserving the row for referential integrity.
func (u *User) Delete(now time.Time) error {
	if err := u.transition(StatusDeleted); err != nil {
		return err
	}
	u.Email = Email{}
	u.Name = ""
	u.PasswordHash = ""
	u.TOTPSecret = ""
	u.TOTPEnabled = false
	u.PendingEmail = nil
	u.DeletedAt = &now
	u.UpdatedAt = now
	return nil
}

func (u *User) transition(next UserStatus) error {
	if !u.Status.canTransitionTo(next) {
		return fmt.Errorf("%w: %s → %s", ErrInvalidTransition, u.Status, next)
	}
	u.Status = next
	return nil
}
