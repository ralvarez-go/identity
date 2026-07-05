package user

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// UserService is the user account management port. Single-domain operations
// live here; cross-domain flows (register, reset password) live in app/.
//
// Password hashing belongs to auth.PasswordHasher — this service stores and
// retrieves the already-computed hash and never calls a crypto library.
type UserService interface {
	// Create registers a new user in StatusPending.
	// Returns ErrEmailTaken when the address is already registered.
	Create(ctx context.Context, email Email, passwordHash, name string) (User, error)

	// GetByID retrieves a non-deleted user.
	// Returns ErrNotFound when absent.
	GetByID(ctx context.Context, id string) (User, error)

	// GetByEmail retrieves a non-deleted user by email.
	// Returns ErrNotFound when absent.
	GetByEmail(ctx context.Context, email string) (User, error)

	// GetByIDs retrieves the non-deleted users whose IDs are in ids. Missing IDs
	// are absent from the result; order is unspecified.
	GetByIDs(ctx context.Context, ids []string) ([]User, error)

	// List returns non-deleted users ordered newest-first, paginated by limit
	// and offset.
	List(ctx context.Context, limit, offset int) ([]User, error)

	// Count returns the total number of non-deleted users.
	Count(ctx context.Context) (int, error)

	// SearchByEmail returns non-deleted users whose email starts with the given
	// case-insensitive prefix, capped at limit.
	SearchByEmail(ctx context.Context, prefix string, limit int) ([]User, error)

	// MarkVerified transitions the user from pending → active (email confirmed).
	MarkVerified(ctx context.Context, id string) error

	// SetPasswordHash replaces the stored password hash.
	// Called by auth after a successful password change or reset.
	SetPasswordHash(ctx context.Context, id, hash string) error

	// RequestEmailChange records newEmail as a pending change.
	// The caller must send a verification OTT before calling ConfirmEmailChange.
	RequestEmailChange(ctx context.Context, id, newEmail string) error

	// ConfirmEmailChange swaps the live email with the pending email and
	// clears the pending field.
	ConfirmEmailChange(ctx context.Context, id string) error

	// UpdateProfile updates non-credential profile fields (name, etc.).
	UpdateProfile(ctx context.Context, id, name string) error

	// SetTOTPSecret stores the TOTP secret. The secret is stored but not
	// activated until EnableTOTP is called with a valid first code.
	SetTOTPSecret(ctx context.Context, id, secret string) error

	// EnableTOTP activates TOTP for the user.
	EnableTOTP(ctx context.Context, id string) error

	// ClearTOTP removes the TOTP secret and disables 2FA.
	// Called by app/totp.go after password confirmation.
	ClearTOTP(ctx context.Context, id string) error

	// Suspend transitions the user from active → suspended.
	Suspend(ctx context.Context, id string) error

	// Reactivate transitions the user from suspended → active.
	Reactivate(ctx context.Context, id string) error

	// Delete soft-deletes the user and scrubs PII.
	Delete(ctx context.Context, id string) error
}

// Service is the concrete implementation of UserService.
type Service struct {
	store UserStore
}

// NewService constructs a Service backed by the given UserStore.
func NewService(store UserStore) *Service {
	return &Service{store: store}
}

// Create registers a new user in StatusPending.
// Returns ErrEmailTaken when the address is already registered.
func (s *Service) Create(ctx context.Context, em Email, passwordHash, name string) (User, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return User{}, fmt.Errorf("user: generate id: %w", err)
	}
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
		return User{}, err
	}
	return u, nil
}

// GetByID retrieves a non-deleted user.
// Returns ErrNotFound when absent.
func (s *Service) GetByID(ctx context.Context, id string) (User, error) {
	return s.store.FindByID(ctx, id)
}

// GetByEmail retrieves a non-deleted user by email.
// Returns ErrNotFound when absent.
func (s *Service) GetByEmail(ctx context.Context, email string) (User, error) {
	return s.store.FindByEmail(ctx, email)
}

// GetByIDs retrieves the non-deleted users whose IDs are in ids. Missing IDs
// are absent from the result; order is unspecified.
func (s *Service) GetByIDs(ctx context.Context, ids []string) ([]User, error) {
	return s.store.FindByIDs(ctx, ids)
}

// List returns non-deleted users ordered newest-first, paginated by limit
// and offset.
func (s *Service) List(ctx context.Context, limit, offset int) ([]User, error) {
	return s.store.ListUsers(ctx, limit, offset)
}

// Count returns the total number of non-deleted users.
func (s *Service) Count(ctx context.Context) (int, error) {
	return s.store.CountUsers(ctx)
}

// SearchByEmail returns non-deleted users whose email starts with the given
// case-insensitive prefix, capped at limit.
func (s *Service) SearchByEmail(ctx context.Context, prefix string, limit int) ([]User, error) {
	return s.store.SearchByEmail(ctx, prefix, limit)
}

// MarkVerified transitions the user from pending → active (email confirmed).
func (s *Service) MarkVerified(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	if err := u.Activate(time.Now()); err != nil {
		return err
	}
	return s.store.Update(ctx, u)
}

// SetPasswordHash replaces the stored password hash.
// Called by auth after a successful password change or reset.
func (s *Service) SetPasswordHash(ctx context.Context, id, hash string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	u.PasswordHash = hash
	u.UpdatedAt = time.Now()
	return s.store.Update(ctx, u)
}

// RequestEmailChange records newEmail as a pending change.
// The caller must send a verification OTT before calling ConfirmEmailChange.
func (s *Service) RequestEmailChange(ctx context.Context, id, newEmail string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	u.PendingEmail = &newEmail
	u.UpdatedAt = time.Now()
	return s.store.Update(ctx, u)
}

// ConfirmEmailChange swaps the live email with the pending email and
// clears the pending field.
func (s *Service) ConfirmEmailChange(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}

	// Validate pending email exists and convert to Email value object.
	if err := s.applyPendingEmailChange(&u); err != nil {
		return err
	}

	u.UpdatedAt = time.Now()
	return s.store.Update(ctx, u)
}

// applyPendingEmailChange validates the pending email exists and swaps it into the live field.
func (s *Service) applyPendingEmailChange(u *User) error {
	if u.PendingEmail == nil {
		return fmt.Errorf("user: no pending email change for %s", u.ID)
	}
	em, err := NewEmail(*u.PendingEmail)
	if err != nil {
		return err
	}
	u.Email = em
	u.PendingEmail = nil
	return nil
}

// UpdateProfile updates non-credential profile fields (name, etc.).
func (s *Service) UpdateProfile(ctx context.Context, id, name string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	u.Name = name
	u.UpdatedAt = time.Now()
	return s.store.Update(ctx, u)
}

// SetTOTPSecret stores the TOTP secret. The secret is stored but not
// activated until EnableTOTP is called with a valid first code.
func (s *Service) SetTOTPSecret(ctx context.Context, id, secret string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	u.TOTPSecret = secret
	u.UpdatedAt = time.Now()
	return s.store.Update(ctx, u)
}

// EnableTOTP activates TOTP for the user.
func (s *Service) EnableTOTP(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	u.TOTPEnabled = true
	u.UpdatedAt = time.Now()
	return s.store.Update(ctx, u)
}

// ClearTOTP removes the TOTP secret and disables 2FA.
// Called by app/totp.go after password confirmation.
func (s *Service) ClearTOTP(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	u.TOTPSecret = ""
	u.TOTPEnabled = false
	u.UpdatedAt = time.Now()
	return s.store.Update(ctx, u)
}

// Suspend transitions the user from active → suspended.
func (s *Service) Suspend(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	if err := u.Suspend(time.Now()); err != nil {
		return err
	}
	return s.store.Update(ctx, u)
}

// Reactivate transitions the user from suspended → active.
func (s *Service) Reactivate(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	if err := u.Reactivate(time.Now()); err != nil {
		return err
	}
	return s.store.Update(ctx, u)
}

// Delete soft-deletes the user and scrubs PII.
func (s *Service) Delete(ctx context.Context, id string) error {
	u, err := s.store.FindByID(ctx, id)
	if err != nil {
		return err
	}
	if err := u.Delete(time.Now()); err != nil {
		return err
	}
	return s.store.Update(ctx, u)
}
