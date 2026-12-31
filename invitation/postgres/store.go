// Package postgres implements invitation.Repository backed by PostgreSQL.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/invitation"
	invdb "go.ralva.dev/identity/v3/invitation/postgres/db"
	"go.ralva.dev/identity/v3/scope"
)

var _ invitation.Repository = (*Store)(nil)

// Store implements invitation.Repository.
type Store struct {
	q        *invdb.Queries
	settings []postgres.Setting
	required bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, instead of acting in scope.DefaultPoolID.
func WithRequiredPool() Option { return func(s *Store) { s.required = true } }

// WithRowLevelSecurity makes the store set the pool and tenant parameters read
// by the identity/migrations/rls policies.
func WithRowLevelSecurity() Option {
	return func(s *Store) { s.settings = []postgres.Setting{scope.PoolSetting, scope.TenantSetting} }
}

// RequiresPool reports whether the store refuses unscoped calls.
func (s *Store) RequiresPool() bool { return s.required }

// NewStore constructs a Store backed by pool.
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.q = invdb.New(postgres.NewContextDB(pool, s.settings...))

	return s
}

func (s *Store) pool(ctx context.Context) (string, error) {
	if s.required {
		return scope.RequirePool(ctx) //nolint:wrapcheck // caller matches scope.ErrNoPool
	}

	return scope.Pool(ctx), nil
}

func applicationOn(ctx context.Context) string {
	if scope.HasApplication(ctx) {
		return scope.ApplicationID(ctx)
	}

	return ""
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Create implements invitation.Writer.
func (s *Store) Create(ctx context.Context, p invitation.CreateParams) (invitation.Invitation, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}
	appID := p.AppID
	if appID == "" && scope.HasApplication(ctx) {
		appID = scope.ApplicationID(ctx)
	}
	if appID == "" {
		appID, err = s.q.PickApplicationForInvitationPool(ctx, poolID)
		if err != nil {
			return invitation.Invitation{}, fmt.Errorf("postgres: pick application for invitation: %w", err)
		}
	}
	roleIDs := p.RoleIDs
	if roleIDs == nil {
		roleIDs = []string{}
	}
	row, err := s.q.CreateInvitation(ctx, invdb.CreateInvitationParams{
		ID:        p.ID,
		PoolID:    poolID,
		AppID:     appID,
		Email:     invitation.CanonicalEmail(p.Email),
		Name:      p.Name,
		TokenHash: p.TokenHash,
		RoleIds:   roleIDs,
		InvitedBy: p.InvitedBy,
		ExpiresAt: postgres.Timestamptz(p.ExpiresAt.UTC()),
	})
	if err != nil {
		if isUniqueViolation(err) {
			return invitation.Invitation{}, invitation.ErrAlreadyPending
		}
		return invitation.Invitation{}, fmt.Errorf("postgres: create invitation: %w", err)
	}

	return toInvitation(
		row.ID, row.PoolID, row.AppID, row.Email, row.Name, row.TokenHash, row.RoleIds,
		row.InvitedBy, row.ExpiresAt, row.AcceptedAt, row.AcceptedUserID, row.RevokedAt,
		row.CreatedAt, row.UpdatedAt,
	), nil
}

// GetByID implements invitation.Reader.
func (s *Store) GetByID(ctx context.Context, id string) (invitation.Invitation, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}
	row, err := s.q.GetInvitationByID(ctx, invdb.GetInvitationByIDParams{
		ID: id, PoolID: poolID, AppID: applicationOn(ctx),
	})
	if err != nil {
		return invitation.Invitation{}, postgres.MapNoRows(err, invitation.ErrNotFound, "postgres: get invitation by id")
	}

	return toInvitation(
		row.ID, row.PoolID, row.AppID, row.Email, row.Name, row.TokenHash, row.RoleIds,
		row.InvitedBy, row.ExpiresAt, row.AcceptedAt, row.AcceptedUserID, row.RevokedAt,
		row.CreatedAt, row.UpdatedAt,
	), nil
}

// GetByTokenHash implements invitation.Reader.
func (s *Store) GetByTokenHash(ctx context.Context, tokenHash string) (invitation.Invitation, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}
	row, err := s.q.GetInvitationByTokenHash(ctx, invdb.GetInvitationByTokenHashParams{
		TokenHash: tokenHash, PoolID: poolID, AppID: applicationOn(ctx),
	})
	if err != nil {
		return invitation.Invitation{}, postgres.MapNoRows(
			err, invitation.ErrNotFound, "postgres: get invitation by token hash",
		)
	}

	return toInvitation(
		row.ID, row.PoolID, row.AppID, row.Email, row.Name, row.TokenHash, row.RoleIds,
		row.InvitedBy, row.ExpiresAt, row.AcceptedAt, row.AcceptedUserID, row.RevokedAt,
		row.CreatedAt, row.UpdatedAt,
	), nil
}

// GetPendingByEmail implements invitation.Reader.
func (s *Store) GetPendingByEmail(ctx context.Context, email string) (invitation.Invitation, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}
	appID := applicationOn(ctx)
	if appID == "" {
		appID, err = s.q.PickApplicationForInvitationPool(ctx, poolID)
		if err != nil {
			return invitation.Invitation{}, fmt.Errorf("postgres: pick application for invitation lookup: %w", err)
		}
	}
	row, err := s.q.GetPendingInvitationByEmail(ctx, invdb.GetPendingInvitationByEmailParams{
		PoolID: poolID, AppID: appID, Email: invitation.CanonicalEmail(email),
	})
	if err != nil {
		return invitation.Invitation{}, postgres.MapNoRows(
			err, invitation.ErrNotFound, "postgres: get pending invitation by email",
		)
	}

	return toInvitation(
		row.ID, row.PoolID, row.AppID, row.Email, row.Name, row.TokenHash, row.RoleIds,
		row.InvitedBy, row.ExpiresAt, row.AcceptedAt, row.AcceptedUserID, row.RevokedAt,
		row.CreatedAt, row.UpdatedAt,
	), nil
}

// List implements invitation.Reader.
func (s *Store) List(
	ctx context.Context, filter invitation.ListFilter, limit int, now time.Time,
) ([]invitation.Invitation, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > math.MaxInt32 {
		limit = 50
	}
	rows, err := s.q.ListInvitations(ctx, invdb.ListInvitationsParams{
		PoolID:   poolID,
		AppID:    applicationOn(ctx),
		Status:   string(filter.Status),
		NowAt:    postgres.Timestamptz(now.UTC()),
		RowLimit: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list invitations: %w", err)
	}

	out := make([]invitation.Invitation, 0, len(rows))
	for _, row := range rows {
		out = append(out, toInvitation(
			row.ID, row.PoolID, row.AppID, row.Email, row.Name, row.TokenHash, row.RoleIds,
			row.InvitedBy, row.ExpiresAt, row.AcceptedAt, row.AcceptedUserID, row.RevokedAt,
			row.CreatedAt, row.UpdatedAt,
		))
	}

	return out, nil
}

// RefreshToken implements invitation.Writer.
func (s *Store) RefreshToken(ctx context.Context, p invitation.RefreshTokenParams) (invitation.Invitation, error) {
	poolID, err := s.pool(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}
	row, err := s.q.RefreshInvitationToken(ctx, invdb.RefreshInvitationTokenParams{
		ID:        p.ID,
		PoolID:    poolID,
		AppID:     applicationOn(ctx),
		TokenHash: p.TokenHash,
		ExpiresAt: postgres.Timestamptz(p.ExpiresAt.UTC()),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return invitation.Invitation{}, s.classifyMissingUpdate(ctx, p.ID, time.Now().UTC(), false)
		}
		return invitation.Invitation{}, fmt.Errorf("postgres: refresh invitation token: %w", err)
	}

	return toInvitation(
		row.ID, row.PoolID, row.AppID, row.Email, row.Name, row.TokenHash, row.RoleIds,
		row.InvitedBy, row.ExpiresAt, row.AcceptedAt, row.AcceptedUserID, row.RevokedAt,
		row.CreatedAt, row.UpdatedAt,
	), nil
}

// MarkAccepted implements invitation.Writer.
func (s *Store) MarkAccepted(ctx context.Context, id, userID string, now time.Time) error {
	poolID, err := s.pool(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.MarkInvitationAccepted(ctx, invdb.MarkInvitationAcceptedParams{
		ID:         id,
		PoolID:     poolID,
		AppID:      applicationOn(ctx),
		UserID:     userID,
		AcceptedAt: postgres.Timestamptz(now.UTC()),
	})
	if err != nil {
		return fmt.Errorf("postgres: mark invitation accepted: %w", err)
	}
	if n == 0 {
		return s.classifyMissingUpdate(ctx, id, now, true)
	}

	return nil
}

// Revoke implements invitation.Writer.
func (s *Store) Revoke(ctx context.Context, id string, now time.Time) error {
	poolID, err := s.pool(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.RevokeInvitation(ctx, invdb.RevokeInvitationParams{
		ID:        id,
		PoolID:    poolID,
		AppID:     applicationOn(ctx),
		RevokedAt: postgres.Timestamptz(now.UTC()),
	})
	if err != nil {
		return fmt.Errorf("postgres: revoke invitation: %w", err)
	}
	if n == 0 {
		existing, getErr := s.GetByID(ctx, id)
		if getErr != nil {
			return getErr
		}
		if existing.AcceptedAt != nil {
			return invitation.ErrAlreadyAccepted
		}
		return invitation.ErrNotFound
	}

	return nil
}

func (s *Store) classifyMissingUpdate(ctx context.Context, id string, now time.Time, checkExpiry bool) error {
	existing, err := s.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if existing.AcceptedAt != nil {
		return invitation.ErrAlreadyAccepted
	}
	if existing.RevokedAt != nil {
		return invitation.ErrRevoked
	}
	if checkExpiry && !now.Before(existing.ExpiresAt) {
		return invitation.ErrExpired
	}

	return invitation.ErrNotFound
}

func toInvitation(
	id, poolID, appID, email, name, tokenHash string,
	roleIDs []string,
	invitedBy string,
	expiresAt, acceptedAt pgtype.Timestamptz,
	acceptedUserID string,
	revokedAt, createdAt, updatedAt pgtype.Timestamptz,
) invitation.Invitation {
	if roleIDs == nil {
		roleIDs = []string{}
	}
	return invitation.Invitation{
		ID:             id,
		PoolID:         poolID,
		AppID:          appID,
		Email:          email,
		Name:           name,
		TokenHash:      tokenHash,
		RoleIDs:        roleIDs,
		InvitedBy:      invitedBy,
		ExpiresAt:      expiresAt.Time,
		AcceptedAt:     postgres.TimePtr(acceptedAt),
		AcceptedUserID: acceptedUserID,
		RevokedAt:      postgres.TimePtr(revokedAt),
		CreatedAt:      createdAt.Time,
		UpdatedAt:      updatedAt.Time,
	}
}
