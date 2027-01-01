// Package memory is an in-memory implementation of invitation.Repository for
// tests and single-process dev runs.
package memory

import (
	"context"
	"slices"
	"sync"
	"time"

	"go.ralva.dev/identity/v3/invitation"
	"go.ralva.dev/identity/v3/scope"
)

var _ invitation.Repository = (*Store)(nil)

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when ctx carries
// no pool, instead of acting in scope.DefaultPoolID.
func WithRequiredPool() Option {
	return func(s *Store) { s.required = true }
}

// Store is a concurrency-safe in-memory invitation.Repository.
type Store struct {
	mu       sync.RWMutex
	byID     map[string]invitation.Invitation
	required bool
}

// NewStore returns an empty in-memory Store.
func NewStore(opts ...Option) *Store {
	s := &Store{
		byID: make(map[string]invitation.Invitation),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	return s
}

// RequiresPool reports whether the store refuses unscoped calls.
func (s *Store) RequiresPool() bool {
	return s.required
}

func (s *Store) poolAndApp(ctx context.Context) (poolID, appID string, err error) {
	if s.required {
		poolID, err = scope.RequirePool(ctx)
		if err != nil {
			return "", "", err //nolint:wrapcheck // caller matches scope.ErrNoPool
		}
	} else {
		poolID = scope.Pool(ctx)
	}
	if scope.HasApplication(ctx) {
		appID = scope.ApplicationID(ctx)
	} else {
		appID = scope.DefaultApplicationID
	}

	return poolID, appID, nil
}

// Create implements invitation.Writer.
func (s *Store) Create(ctx context.Context, p invitation.CreateParams) (invitation.Invitation, error) {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}
	if p.AppID != "" {
		appID = p.AppID
	}
	em := invitation.CanonicalEmail(p.Email)

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.byID {
		if existing.PoolID == poolID && existing.AppID == appID &&
			existing.Email == em && existing.AcceptedAt == nil && existing.RevokedAt == nil {
			return invitation.Invitation{}, invitation.ErrAlreadyPending
		}
	}

	now := time.Now().UTC()
	inv := invitation.Invitation{
		ID:        p.ID,
		PoolID:    poolID,
		AppID:     appID,
		Email:     em,
		Name:      p.Name,
		TokenHash: p.TokenHash,
		RoleIDs:   slices.Clone(p.RoleIDs),
		InvitedBy: p.InvitedBy,
		ExpiresAt: p.ExpiresAt.UTC(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if inv.RoleIDs == nil {
		inv.RoleIDs = []string{}
	}
	s.byID[inv.ID] = inv

	return inv.Clone(), nil
}

// GetByID implements invitation.Reader.
func (s *Store) GetByID(ctx context.Context, id string) (invitation.Invitation, error) {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	inv, ok := s.byID[id]
	if !ok || inv.PoolID != poolID || (scope.HasApplication(ctx) && inv.AppID != appID) {
		return invitation.Invitation{}, invitation.ErrNotFound
	}

	return inv.Clone(), nil
}

// GetByTokenHash implements invitation.Reader.
func (s *Store) GetByTokenHash(ctx context.Context, tokenHash string) (invitation.Invitation, error) {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, inv := range s.byID {
		if inv.TokenHash == tokenHash && inv.PoolID == poolID &&
			(!scope.HasApplication(ctx) || inv.AppID == appID) {
			return inv.Clone(), nil
		}
	}

	return invitation.Invitation{}, invitation.ErrNotFound
}

// GetPendingByEmail implements invitation.Reader.
func (s *Store) GetPendingByEmail(ctx context.Context, email string) (invitation.Invitation, error) {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}
	em := invitation.CanonicalEmail(email)

	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, inv := range s.byID {
		if inv.PoolID == poolID && inv.AppID == appID &&
			inv.Email == em && inv.AcceptedAt == nil && inv.RevokedAt == nil {
			return inv.Clone(), nil
		}
	}

	return invitation.Invitation{}, invitation.ErrNotFound
}

// List implements invitation.Reader.
func (s *Store) List(
	ctx context.Context, filter invitation.ListFilter, limit int, now time.Time,
) ([]invitation.Invitation, error) {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]invitation.Invitation, 0, len(s.byID))
	for _, inv := range s.byID {
		if inv.PoolID != poolID || (scope.HasApplication(ctx) && inv.AppID != appID) {
			continue
		}
		if filter.Status != "" && inv.EffectiveStatus(now) != filter.Status {
			continue
		}
		out = append(out, inv.Clone())
	}

	slices.SortFunc(out, func(a, b invitation.Invitation) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		if a.ID > b.ID {
			return -1
		}
		if a.ID < b.ID {
			return 1
		}

		return 0
	})

	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}

	return out, nil
}

// RefreshToken implements invitation.Writer.
func (s *Store) RefreshToken(ctx context.Context, p invitation.RefreshTokenParams) (invitation.Invitation, error) {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return invitation.Invitation{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	inv, ok := s.byID[p.ID]
	if !ok || inv.PoolID != poolID || (scope.HasApplication(ctx) && inv.AppID != appID) {
		return invitation.Invitation{}, invitation.ErrNotFound
	}
	if inv.AcceptedAt != nil {
		return invitation.Invitation{}, invitation.ErrAlreadyAccepted
	}
	if inv.RevokedAt != nil {
		return invitation.Invitation{}, invitation.ErrRevoked
	}

	inv.TokenHash = p.TokenHash
	inv.ExpiresAt = p.ExpiresAt.UTC()
	inv.UpdatedAt = time.Now().UTC()
	s.byID[inv.ID] = inv

	return inv.Clone(), nil
}

// MarkAccepted implements invitation.Writer.
func (s *Store) MarkAccepted(ctx context.Context, id, userID string, now time.Time) error {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	inv, ok := s.byID[id]
	if !ok || inv.PoolID != poolID || (scope.HasApplication(ctx) && inv.AppID != appID) {
		return invitation.ErrNotFound
	}
	if err := inv.Check(now); err != nil {
		return err //nolint:wrapcheck // caller matches domain sentinel
	}

	ts := now.UTC()
	inv.AcceptedAt = &ts
	inv.AcceptedUserID = userID
	inv.UpdatedAt = ts
	s.byID[inv.ID] = inv

	return nil
}

// Revoke implements invitation.Writer.
func (s *Store) Revoke(ctx context.Context, id string, now time.Time) error {
	poolID, appID, err := s.poolAndApp(ctx)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	inv, ok := s.byID[id]
	if !ok || inv.PoolID != poolID || (scope.HasApplication(ctx) && inv.AppID != appID) {
		return invitation.ErrNotFound
	}
	if inv.AcceptedAt != nil {
		return invitation.ErrAlreadyAccepted
	}
	if inv.RevokedAt != nil {
		return invitation.ErrNotFound
	}

	ts := now.UTC()
	inv.RevokedAt = &ts
	inv.UpdatedAt = ts
	s.byID[inv.ID] = inv

	return nil
}
