package user

import (
	"context"
	"fmt"
	"time"
	"uuid"
)

// Getter retrieves individual users.
type Getter interface {
	// GetByID retrieves a non-deleted user.
	// Returns ErrNotFound when absent.
	GetByID(ctx context.Context, id string) (User, error)

	// GetByEmail retrieves a non-deleted user by email.
	// Returns ErrNotFound when absent.
	GetByEmail(ctx context.Context, email string) (User, error)

	// GetByIDs retrieves the non-deleted users whose IDs are in ids. Missing IDs
	// are absent from the result; order is unspecified.
	GetByIDs(ctx context.Context, ids []string) ([]User, error)
}

// Browser lists, counts, and searches the user collection.
type Browser interface {
	// List returns up to limit non-deleted users ordered newest-first,
	// starting after the given cursor. A zero-value cursor starts from the
	// first page.
	List(ctx context.Context, limit int, after Cursor) ([]User, error)

	// Count returns the total number of non-deleted users.
	Count(ctx context.Context) (int, error)

	// SearchByEmail returns non-deleted users whose email starts with the given
	// case-insensitive prefix, capped at limit.
	SearchByEmail(ctx context.Context, prefix string, limit int) ([]User, error)
}

// Queries groups every read-only user operation.
type Queries interface {
	Getter
	Browser
}

// ProfileWriter creates users and updates non-lifecycle profile fields.
//
// Password hashing belongs to auth.PasswordHasher — this service stores and
// retrieves the already-computed hash and never calls a crypto library.
type ProfileWriter interface {
	// Create registers a new user in StatusPending.
	// Returns ErrEmailTaken when the address is already registered.
	Create(ctx context.Context, email Email, passwordHash, name string) (User, error)

	// UpdateProfile updates non-credential profile fields (name, etc.).
	UpdateProfile(ctx context.Context, id, name string) error

	// SetPasswordHash replaces the stored password hash.
	// Called by auth after a successful password change or reset.
	SetPasswordHash(ctx context.Context, id, hash string) error
}

// Verifier confirms a user's email address.
type Verifier interface {
	// MarkVerified transitions the user from pending → active (email confirmed).
	MarkVerified(ctx context.Context, id string) error
}

// StatusManager transitions a user through the account lifecycle
// (suspend, reactivate, delete).
type StatusManager interface {
	// Suspend transitions the user from active → suspended.
	Suspend(ctx context.Context, id string) error

	// Reactivate transitions the user from suspended → active.
	Reactivate(ctx context.Context, id string) error

	// Delete soft-deletes the user and scrubs PII.
	Delete(ctx context.Context, id string) error
}

// Mutations groups every user create/update/lifecycle operation.
type Mutations interface {
	ProfileWriter
	Verifier
	StatusManager
}

// EmailChangeManager drives the email-address change flow.
type EmailChangeManager interface {
	// RequestEmailChange records newEmail as a pending change.
	// The caller must send a verification OTT before calling ConfirmEmailChange.
	RequestEmailChange(ctx context.Context, id, newEmail string) error

	// ConfirmEmailChange swaps the live email with the pending email and
	// clears the pending field.
	ConfirmEmailChange(ctx context.Context, id string) error
}

// TOTPManager stores and clears a user's TOTP secret and enablement flag.
// TOTP code generation/validation itself is auth.TOTPPort's concern.
type TOTPManager interface {
	// SetTOTPSecret stores the TOTP secret. The secret is stored but not
	// activated until EnableTOTP is called with a valid first code.
	SetTOTPSecret(ctx context.Context, id, secret string) error

	// EnableTOTP activates TOTP for the user.
	EnableTOTP(ctx context.Context, id string) error

	// ClearTOTP removes the TOTP secret and disables 2FA.
	// Called by app/totp.go after password confirmation.
	ClearTOTP(ctx context.Context, id string) error
}

// PendingEmailManager is what an Accounts adds so an email change can be
// confirmed for one address and canceled. It is separate from Accounts to keep
// that port unchanged; *Service implements it, and identity refuses to start or
// confirm a change with an Accounts that does not.
type PendingEmailManager interface {
	// ConfirmEmailChangeTo confirms the pending change only while the pending
	// address is expected. Returns ErrStateConflict otherwise.
	ConfirmEmailChangeTo(ctx context.Context, id, expected string) error

	// CancelEmailChange drops a pending change, if any.
	CancelEmailChange(ctx context.Context, id string) error
}

// SecurityCredentials groups the email-change and TOTP-credential flows.
type SecurityCredentials interface {
	EmailChangeManager
	TOTPManager
}

// Accounts is the user account management port. Single-domain operations
// live here; cross-domain flows (register, reset password) live in app/.
type Accounts interface {
	Queries
	Mutations
	SecurityCredentials
}

// poolRequirer is the capability a store has when it refuses a call whose context carries no pool.
type poolRequirer interface {
	RequiresPool() bool
}

// Service is the concrete implementation of UserService. It also implements
// PasswordSwapper.
type Service struct {
	store   Store
	fields  FieldUpdater // non-nil when store implements FieldUpdater	// deleter is non-nil when the store implements DeleteFieldUpdater.
	deleter DeleteFieldUpdater
	// suspender is non-nil when the store implements SuspensionFieldUpdater.
	suspender SuspensionFieldUpdater
	// sweeper is non-nil when the store implements SuspensionSweeper.
	sweeper SuspensionSweeper
	// filterer is non-nil when the store implements FilteredLister.
	filterer FilteredLister
	// counter is non-nil when the store implements PasswordHashCounter.
	counter PasswordHashCounter
	// roleMembers is non-nil when the store implements RoleMemberCounter.
	roleMembers RoleMemberCounter
	// rechecker is non-nil when the store implements PasswordRecheckStore.
	rechecker PasswordRecheckStore
	// totpSecrets is non-nil when the store implements
	// PlaintextTOTPSecretCounter.
	totpSecrets PlaintextTOTPSecretCounter
}

// RequiresPool reports whether the underlying store refuses a call whose
// context carries no pool. identity.New checks it in multi-pool mode, so a
// forgotten scope.WithPool fails closed instead of reading the default pool.
func (s *Service) RequiresPool() bool {
	r, ok := s.store.(poolRequirer)

	return ok && r.RequiresPool()
}

// NewService constructs a Service backed by the given UserStore. When the store
// also implements FieldUpdater, single-field mutations use its targeted writes
// instead of a read-modify-write of the whole row.
func NewService(store Store) *Service {
	s := &Service{store: store}
	if f, ok := store.(FieldUpdater); ok {
		s.fields = f
	}
	if d, ok := store.(DeleteFieldUpdater); ok {
		s.deleter = d
	}
	if su, ok := store.(SuspensionFieldUpdater); ok {
		s.suspender = su
	}
	if sw, ok := store.(SuspensionSweeper); ok {
		s.sweeper = sw
	}
	if fl, ok := store.(FilteredLister); ok {
		s.filterer = fl
	}
	if pc, ok := store.(PasswordHashCounter); ok {
		s.counter = pc
	}
	if rm, ok := store.(RoleMemberCounter); ok {
		s.roleMembers = rm
	}
	if pr, ok := store.(PasswordRecheckStore); ok {
		s.rechecker = pr
	}
	if pc, ok := store.(PlaintextTOTPSecretCounter); ok {
		s.totpSecrets = pc
	}
	return s
}

// Create registers a new user in StatusPending.
// Returns ErrEmailTaken when the address is already registered.
func (s *Service) Create(ctx context.Context, em Email, passwordHash, name string) (User, error) {
	id := uuid.NewV7()
	now := time.Now()
	u := User{
		ID:           id.String(),
		Email:        em,
		Name:         name,
		PasswordHash: passwordHash,
		Status:       StatusPending,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.store.Save(ctx, u); err != nil {
		return User{}, fmt.Errorf("user: save user: %w", err)
	}
	return u, nil
}

// GetByID retrieves a non-deleted user.
// Returns ErrNotFound when absent.
func (s *Service) GetByID(ctx context.Context, id string) (User, error) {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return User{}, fmt.Errorf("user: find by id: %w", err)
	}
	return u, nil
}

// GetByEmail retrieves a non-deleted user by email.
// Returns ErrNotFound when absent.
func (s *Service) GetByEmail(ctx context.Context, email string) (User, error) {
	u, err := s.store.FindByEmail(ctx, email)
	if err != nil {
		return User{}, fmt.Errorf("user: find by email: %w", err)
	}
	return u, nil
}

// GetByIDs retrieves the non-deleted users whose IDs are in ids. Missing IDs
// are absent from the result; order is unspecified.
func (s *Service) GetByIDs(ctx context.Context, ids []string) ([]User, error) {
	users, err := s.store.FindByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("user: find by ids: %w", err)
	}
	return users, nil
}

// List returns up to limit non-deleted users ordered newest-first, starting
// after the given cursor.
func (s *Service) List(ctx context.Context, limit int, after Cursor) ([]User, error) {
	users, err := s.store.ListUsers(ctx, limit, after)
	if err != nil {
		return nil, fmt.Errorf("user: list users: %w", err)
	}
	return users, nil
}

// ListFiltered is List narrowed by filter. It returns ErrUnsupported when the
// store cannot filter.
func (s *Service) ListFiltered(
	ctx context.Context, filter ListFilter, limit int, after Cursor,
) ([]User, error) {
	if s.filterer == nil {
		return nil, ErrUnsupported
	}
	users, err := s.filterer.ListFiltered(ctx, filter, limit, after)
	if err != nil {
		return nil, fmt.Errorf("user: list users filtered: %w", err)
	}
	return users, nil
}

// Count returns the total number of non-deleted users.
func (s *Service) Count(ctx context.Context) (int, error) {
	count, err := s.store.CountUsers(ctx)
	if err != nil {
		return 0, fmt.Errorf("user: count users: %w", err)
	}
	return count, nil
}

// CountUsersWithRole counts the active, non-deleted users holding roleID. It
// returns ErrUnsupported when the store cannot count them.
func (s *Service) CountUsersWithRole(ctx context.Context, roleID string) (int, error) {
	if s.roleMembers == nil {
		return 0, ErrUnsupported
	}
	n, err := s.roleMembers.CountUsersWithRole(ctx, roleID)
	if err != nil {
		return 0, fmt.Errorf("user: count users with role: %w", err)
	}

	return n, nil
}

// CountPasswordHashes counts the stored password hashes of the pool by
// algorithm. It returns ErrUnsupported when the store cannot count them.
func (s *Service) CountPasswordHashes(ctx context.Context) (PasswordHashReport, error) {
	if s.counter == nil {
		return PasswordHashReport{}, ErrUnsupported
	}
	report, err := s.counter.CountPasswordHashes(ctx)
	if err != nil {
		return PasswordHashReport{}, fmt.Errorf("user: count password hashes: %w", err)
	}
	return report, nil
}

// SearchByEmail returns non-deleted users whose email starts with the given
// case-insensitive prefix, capped at limit.
func (s *Service) SearchByEmail(ctx context.Context, prefix string, limit int) ([]User, error) {
	users, err := s.store.SearchByEmail(ctx, prefix, limit)
	if err != nil {
		return nil, fmt.Errorf("user: search by email: %w", err)
	}
	return users, nil
}

// MarkVerified transitions the user from pending → active (email confirmed).
func (s *Service) MarkVerified(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: mark verified: find user: %w", err)
	}
	from := u.Status
	if err := u.Activate(time.Now()); err != nil {
		return fmt.Errorf("user: mark verified: activate: %w", err)
	}
	if err := s.persistStatus(ctx, u, from); err != nil {
		return fmt.Errorf("user: mark verified: update: %w", err)
	}
	return nil
}

// SetPasswordHash replaces the stored password hash.
// Called by auth after a successful password change or reset.
func (s *Service) SetPasswordHash(ctx context.Context, id, hash string) error {
	if s.fields != nil {
		if err := s.fields.SetPasswordHash(ctx, id, hash, time.Now()); err != nil {
			return fmt.Errorf("user: set password hash: %w", err)
		}
		return nil
	}
	now := time.Now()
	return s.mutateUser(ctx, id, "set password hash", now, func(u *User) {
		u.PasswordHash = hash
		// A new password is no longer the one the breach check flagged.
		u.MustChangePassword = false
	})
}

// mutateUser is the fallback for a store without the targeted write a
// capability wants: load the row, apply fn, stamp UpdatedAt and write it back.
// op names the caller's error prefix.
func (s *Service) mutateUser(ctx context.Context, id, op string, now time.Time, fn func(*User)) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: %s: find user: %w", op, err)
	}
	fn(&u)
	u.UpdatedAt = now
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: %s: update: %w", op, err)
	}
	return nil
}

// CountPlaintextTOTPSecrets reports how many enabled TOTP secrets are stored
// without the enc:v<N>: sealing. It returns ErrUnsupported when the store cannot
// count them.
func (s *Service) CountPlaintextTOTPSecrets(ctx context.Context) (int, error) {
	if s.totpSecrets == nil {
		return 0, ErrUnsupported
	}
	n, err := s.totpSecrets.CountPlaintextTOTPSecrets(ctx)
	if err != nil {
		return 0, fmt.Errorf("user: count plaintext totp secrets: %w", err)
	}
	return n, nil
}

// SetPasswordRecheck records the outcome of one background breach check of the
// stored password. It implements PasswordRecheckRecorder: with a store that
// offers PasswordRecheckStore it is one targeted write, otherwise it is a
// read-modify-write of the row.
func (s *Service) SetPasswordRecheck(
	ctx context.Context,
	id string,
	recheckedAt time.Time,
	compromised bool,
) error {
	if s.rechecker != nil {
		if err := s.rechecker.SetPasswordRecheck(ctx, id, recheckedAt, compromised); err != nil {
			return fmt.Errorf("user: set password recheck: %w", err)
		}
		return nil
	}
	return s.mutateUser(ctx, id, "set password recheck", recheckedAt, func(u *User) {
		u.PasswordRecheckedAt = &recheckedAt
		u.MustChangePassword = compromised
	})
}

// SwapPasswordHash stores hash only while the stored hash still equals
// expected, returning ErrStateConflict otherwise. It is atomic when the store
// implements FieldUpdater and check-then-write otherwise.
func (s *Service) SwapPasswordHash(ctx context.Context, id, expected, hash string) error {
	if s.fields != nil {
		if err := s.fields.SwapPasswordHash(ctx, id, expected, hash, time.Now()); err != nil {
			return fmt.Errorf("user: swap password hash: %w", err)
		}
		return nil
	}
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: swap password hash: find user: %w", err)
	}
	if u.PasswordHash != expected {
		return fmt.Errorf("user: swap password hash: %w", ErrStateConflict)
	}
	u.PasswordHash = hash
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: swap password hash: update: %w", err)
	}
	return nil
}

// RequestEmailChange records newEmail as a pending change.
// The caller must send a verification OTT before calling ConfirmEmailChange.
func (s *Service) RequestEmailChange(ctx context.Context, id, newEmail string) error {
	if s.fields != nil {
		if err := s.fields.SetPendingEmail(ctx, id, newEmail, time.Now()); err != nil {
			return fmt.Errorf("user: request email change: %w", err)
		}
		return nil
	}
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: request email change: find user: %w", err)
	}
	u.PendingEmail = &newEmail
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: request email change: update: %w", err)
	}
	return nil
}

// ConfirmEmailChange swaps the live email with the pending email and
// clears the pending field.
func (s *Service) ConfirmEmailChange(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: confirm email change: find user: %w", err)
	}

	// Validate pending email exists and convert to Email value object.
	if err := s.applyPendingEmailChange(&u); err != nil {
		return fmt.Errorf("user: confirm email change: apply: %w", err)
	}

	if s.fields != nil {
		if err := s.fields.ConfirmPendingEmail(ctx, id, time.Now()); err != nil {
			return fmt.Errorf("user: confirm email change: update: %w", err)
		}
		return nil
	}
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: confirm email change: update: %w", err)
	}
	return nil
}

// ConfirmEmailChangeTo is ConfirmEmailChange only while the pending address is
// still expected, so a token mailed to one address cannot confirm another. It
// returns ErrStateConflict when the pending address differs or there is none, and
// ErrUnsupported when the store is a FieldUpdater without
// PendingEmailFieldUpdater. A plain Store is check-then-write.
func (s *Service) ConfirmEmailChangeTo(ctx context.Context, id, expected string) error {
	if guarded, ok := s.store.(PendingEmailFieldUpdater); ok {
		if err := guarded.ConfirmPendingEmailIf(ctx, id, expected, time.Now()); err != nil {
			return fmt.Errorf("user: confirm email change: update: %w", err)
		}
		return nil
	}
	if s.fields != nil {
		return fmt.Errorf("user: confirm email change: %w", ErrUnsupported)
	}
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: confirm email change: find user: %w", err)
	}
	if u.PendingEmail == nil || *u.PendingEmail != expected {
		return fmt.Errorf("user: confirm email change: %w", ErrStateConflict)
	}
	if err := s.applyPendingEmailChange(&u); err != nil {
		return fmt.Errorf("user: confirm email change: apply: %w", err)
	}
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: confirm email change: update: %w", err)
	}
	return nil
}

// CancelEmailChange drops a pending email change; with none pending it does
// nothing.
func (s *Service) CancelEmailChange(ctx context.Context, id string) error {
	now := time.Now()
	if guarded, ok := s.store.(PendingEmailFieldUpdater); ok {
		if err := guarded.ClearPendingEmail(ctx, id, now); err != nil {
			return fmt.Errorf("user: cancel email change: %w", err)
		}
		return nil
	}
	return s.mutateUser(ctx, id, "cancel email change", now, func(u *User) {
		u.PendingEmail = nil
	})
}

// applyPendingEmailChange validates the pending email exists and swaps it into the live field.
func (s *Service) applyPendingEmailChange(u *User) error {
	if u.PendingEmail == nil {
		return fmt.Errorf("%w for %s", ErrNoPendingEmail, u.ID)
	}
	em, err := NewEmail(*u.PendingEmail)
	if err != nil {
		return fmt.Errorf("user: apply pending email: new email: %w", err)
	}
	u.Email = em
	u.PendingEmail = nil
	return nil
}

// UpdateProfile updates non-credential profile fields (name, etc.).
func (s *Service) UpdateProfile(ctx context.Context, id, name string) error {
	if s.fields != nil {
		if err := s.fields.SetName(ctx, id, name, time.Now()); err != nil {
			return fmt.Errorf("user: update profile: %w", err)
		}
		return nil
	}
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: update profile: find user: %w", err)
	}
	u.Name = name
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: update profile: update: %w", err)
	}
	return nil
}

// SetTOTPSecret stores the TOTP secret. The secret is stored but not
// activated until EnableTOTP is called with a valid first code.
func (s *Service) SetTOTPSecret(ctx context.Context, id, secret string) error {
	if s.fields != nil {
		if _, err := s.store.FindByID(ctx, id); err != nil {
			return fmt.Errorf("user: set totp secret: find user: %w", err)
		}
		if err := s.fields.SetTOTPSecret(ctx, id, secret, time.Now()); err != nil {
			return fmt.Errorf("user: set totp secret: %w", err)
		}
		return nil
	}
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: set totp secret: find user: %w", err)
	}
	u.TOTPSecret = secret
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: set totp secret: update: %w", err)
	}
	return nil
}

// EnableTOTP activates TOTP for the user.
func (s *Service) EnableTOTP(ctx context.Context, id string) error {
	if s.fields != nil {
		if _, err := s.store.FindByID(ctx, id); err != nil {
			return fmt.Errorf("user: enable totp: find user: %w", err)
		}
		if err := s.fields.EnableTOTP(ctx, id, time.Now()); err != nil {
			return fmt.Errorf("user: enable totp: %w", err)
		}
		return nil
	}
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: enable totp: find user: %w", err)
	}
	u.TOTPEnabled = true
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: enable totp: update: %w", err)
	}
	return nil
}

// ClearTOTP removes the TOTP secret and disables 2FA.
// Called by app/totp.go after password confirmation.
func (s *Service) ClearTOTP(ctx context.Context, id string) error {
	if s.fields != nil {
		if err := s.fields.ClearTOTP(ctx, id, time.Now()); err != nil {
			return fmt.Errorf("user: clear totp: %w", err)
		}
		return nil
	}
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: clear totp: find user: %w", err)
	}
	u.TOTPSecret = ""
	u.TOTPEnabled = false
	u.UpdatedAt = time.Now()
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: clear totp: update: %w", err)
	}
	return nil
}

// Suspend transitions the user from active → suspended.
func (s *Service) Suspend(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: suspend: find user: %w", err)
	}
	from := u.Status
	if err := u.Suspend(time.Now()); err != nil {
		return fmt.Errorf("user: suspend: suspend: %w", err)
	}
	if err := s.persistStatus(ctx, u, from); err != nil {
		return fmt.Errorf("user: suspend: update: %w", err)
	}
	return nil
}

// SuspendWith suspends the user with a reason and an optional end, or replaces
// the details of an account already suspended. It implements SuspensionManager.
func (s *Service) SuspendWith(ctx context.Context, id string, details Suspension) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: suspend: find user: %w", err)
	}
	if err := u.SuspendWith(time.Now(), details); err != nil {
		return fmt.Errorf("user: suspend: %w", err)
	}
	if s.suspender != nil {
		if err := s.suspender.SetSuspension(ctx, id, *u.Suspension, u.UpdatedAt); err != nil {
			return fmt.Errorf("user: suspend: set suspension: %w", err)
		}

		return nil
	}
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: suspend: update: %w", err)
	}

	return nil
}

// Reactivate transitions the user from suspended → active.
func (s *Service) Reactivate(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: reactivate: find user: %w", err)
	}
	from := u.Status
	if err := u.Reactivate(time.Now()); err != nil {
		return fmt.Errorf("user: reactivate: reactivate: %w", err)
	}
	if err := s.persistStatus(ctx, u, from); err != nil {
		return fmt.Errorf("user: reactivate: update: %w", err)
	}
	return nil
}

// ReactivateExpired lifts every suspension of the pool whose end has passed and
// returns how many accounts it reactivated. It returns ErrUnsupported when the
// store cannot sweep.
func (s *Service) ReactivateExpired(ctx context.Context, now time.Time) (int, error) {
	if s.sweeper == nil {
		return 0, ErrUnsupported
	}
	n, err := s.sweeper.ReactivateExpired(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("user: reactivate expired: %w", err)
	}
	return n, nil
}

// Delete soft-deletes the user and scrubs PII.
func (s *Service) Delete(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return fmt.Errorf("user: delete: find user: %w", err)
	}
	if err := u.Delete(time.Now()); err != nil {
		return fmt.Errorf("user: delete: delete: %w", err)
	}
	if s.deleter != nil {
		if err := s.deleter.SetDeleted(ctx, id, *u.DeletedAt); err != nil {
			return fmt.Errorf("user: delete: set deleted: %w", err)
		}
		return nil
	}
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("user: delete: update: %w", err)
	}
	return nil
}

// persistStatus stores u after a lifecycle transition out of from. With a
// FieldUpdater it writes only the status, guarded on from, so a concurrent
// change to any other field is preserved and a concurrent status change yields
// ErrStateConflict instead of a silent overwrite; otherwise it writes the row.
func (s *Service) persistStatus(ctx context.Context, u User, from Status) error {
	if s.fields != nil {
		if err := s.fields.SetStatus(ctx, u.ID, from, u.Status, u.UpdatedAt); err != nil {
			return fmt.Errorf("set status: %w", err)
		}
		return nil
	}
	if err := s.store.Update(ctx, u); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	return nil
}
