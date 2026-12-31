package invitation

import (
	"context"
	"time"
)

// CreateParams carries the fields required to insert a new invitation.
type CreateParams struct {
	ExpiresAt time.Time
	ID        string
	AppID     string
	Email     string
	Name      string
	TokenHash string
	InvitedBy string
	RoleIDs   []string
}

// RefreshTokenParams replaces an invitation's token hash and expiry on resend.
type RefreshTokenParams struct {
	ExpiresAt time.Time
	ID        string
	TokenHash string
}

// Writer is the mutating half of the invitation persistence port.
type Writer interface {
	// Create persists a new invitation. Returns ErrAlreadyPending if an active
	// (unaccepted, unrevoked) invitation already exists for the same email and app.
	Create(ctx context.Context, p CreateParams) (Invitation, error)

	// RefreshToken rotates the token hash and extends ExpiresAt for a pending
	// invitation. Returns ErrNotFound, ErrAlreadyAccepted, or ErrRevoked.
	RefreshToken(ctx context.Context, p RefreshTokenParams) (Invitation, error)

	// MarkAccepted atomically stamps accepted_at and accepted_user_id on an
	// unaccepted, unrevoked, unexpired invitation. Returns ErrNotFound,
	// ErrAlreadyAccepted, ErrRevoked, or ErrExpired.
	MarkAccepted(ctx context.Context, id, userID string, now time.Time) error

	// Revoke marks an unaccepted invitation as revoked. Returns ErrNotFound if
	// missing or already revoked, ErrAlreadyAccepted if already accepted.
	Revoke(ctx context.Context, id string, now time.Time) error
}

// Reader is the query half of the invitation persistence port.
type Reader interface {
	// GetByID fetches an invitation in the scoped pool and application.
	GetByID(ctx context.Context, id string) (Invitation, error)

	// GetByTokenHash looks up an invitation by the SHA-256 hash of its raw token.
	// Unlike pat.Reader.GetByHash, it returns the row even when expired, revoked,
	// or accepted so callers can inspect status explicitly before mutating.
	GetByTokenHash(ctx context.Context, tokenHash string) (Invitation, error)

	// GetPendingByEmail returns the active (unaccepted, unrevoked) invitation
	// for email in the scoped pool and application, or ErrNotFound.
	GetPendingByEmail(ctx context.Context, email string) (Invitation, error)

	// List returns invitations in the scoped pool and application, newest first.
	List(ctx context.Context, filter ListFilter, limit int, now time.Time) ([]Invitation, error)
}

// Repository is the full invitation persistence port.
type Repository interface {
	Writer
	Reader
}
