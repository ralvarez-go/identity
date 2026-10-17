package auth

import (
	"context"
	"fmt"
)

const (
	defaultPoolSessionPage = 50
	maxPoolSessionPage     = 200
)

// Service is the PoolSessionManager.
var _ PoolSessionManager = (*Service)(nil)

// PoolSession is an active session as an operator sees it across a pool: the device-session view
// plus whose it is.
type PoolSession struct {
	UserID string
	Email  string
	Session
}

// PoolSessionStore is an optional capability of a RefreshTokenStore: reading and revoking the
// sessions of every user in a pool. The Service's pool-session methods report ErrUnsupported over a
// store that does not implement it, so existing stores keep working.
type PoolSessionStore interface { //nolint:interfacebloat // list, count and the two revokes are one capability
	// ListSessionsByPool returns up to limit active sessions of the pool's users, newest id first;
	// afterID is the last id of the previous page ("" for the first).
	ListSessionsByPool(ctx context.Context, poolID, afterID string, limit int) ([]PoolSession, error)
	// CountSessionsByPool counts the pool's active sessions.
	CountSessionsByPool(ctx context.Context, poolID string) (int, error)
	// RevokeSessionInPool revokes one active session whose user is in the pool and returns the
	// user, or ErrNotFound.
	RevokeSessionInPool(ctx context.Context, poolID, sessionID string) (userID string, err error)
	// RevokeSessionsByPool revokes every active session of the pool's users and returns the
	// distinct users it touched.
	RevokeSessionsByPool(ctx context.Context, poolID string) (userIDs []string, err error)
}

// PoolSessionManager is the pool-wide session surface of the Service. *Service implements it; a
// caller holding the Authenticator interface asserts for it.
type PoolSessionManager interface { //nolint:interfacebloat // list, count and the two revokes are one capability
	// ListPoolSessions returns one page of the pool's active sessions and the cursor of the next
	// page ("" on the last), or ErrUnsupported.
	ListPoolSessions(
		ctx context.Context, poolID, after string, limit int,
	) (sessions []PoolSession, next string, err error)
	// CountPoolSessions counts the pool's active sessions, or ErrUnsupported.
	CountPoolSessions(ctx context.Context, poolID string) (int, error)
	// RevokePoolSession revokes one session of the pool: its refresh token only, as RevokeSession
	// does. It returns ErrNotFound when the session is not an active one of the pool.
	RevokePoolSession(ctx context.Context, poolID, sessionID string) error
	// RevokePoolSessions revokes every session of the pool and every access token of the users who
	// had one, and reports how many sessions ended.
	RevokePoolSessions(ctx context.Context, poolID string) (int, error)
}

func (s *Service) poolStore() (PoolSessionStore, error) { //nolint:ireturn // the optional capability is an interface by design
	store, ok := s.refresh.(PoolSessionStore)
	if !ok {
		return nil, ErrUnsupported
	}
	return store, nil
}

// ListPoolSessions implements PoolSessionManager.
func (s *Service) ListPoolSessions(
	ctx context.Context, poolID, after string, limit int,
) ([]PoolSession, string, error) {
	store, err := s.poolStore()
	if err != nil {
		return nil, "", err
	}
	switch {
	case limit <= 0:
		limit = defaultPoolSessionPage
	case limit > maxPoolSessionPage:
		limit = maxPoolSessionPage
	}

	rows, err := store.ListSessionsByPool(ctx, poolID, after, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("auth: list pool sessions: %w", err)
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = rows[len(rows)-1].ID
	}
	return rows, next, nil
}

// CountPoolSessions implements PoolSessionManager.
func (s *Service) CountPoolSessions(ctx context.Context, poolID string) (int, error) {
	store, err := s.poolStore()
	if err != nil {
		return 0, err
	}
	n, err := store.CountSessionsByPool(ctx, poolID)
	if err != nil {
		return 0, fmt.Errorf("auth: count pool sessions: %w", err)
	}
	return n, nil
}

// RevokePoolSession implements PoolSessionManager.
func (s *Service) RevokePoolSession(ctx context.Context, poolID, sessionID string) error {
	store, err := s.poolStore()
	if err != nil {
		return err
	}
	if _, err := store.RevokeSessionInPool(ctx, poolID, sessionID); err != nil {
		return fmt.Errorf("auth: revoke pool session: %w", err)
	}
	return nil
}

// RevokePoolSessions implements PoolSessionManager. The refresh tokens go first, so no user can
// mint a fresh access token from a session that is being ended; then each affected user's access
// tokens are revoked. A failure on one user stops the sweep and is returned; running it again
// finishes the rest.
func (s *Service) RevokePoolSessions(ctx context.Context, poolID string) (int, error) {
	store, err := s.poolStore()
	if err != nil {
		return 0, err
	}
	users, err := store.RevokeSessionsByPool(ctx, poolID)
	if err != nil {
		return 0, fmt.Errorf("auth: revoke pool sessions: %w", err)
	}
	ended := len(users)
	seen := make(map[string]struct{}, ended)
	for _, userID := range users {
		if _, done := seen[userID]; done {
			continue
		}
		seen[userID] = struct{}{}
		if err := s.access.RevokeAllAccessTokens(ctx, userID); err != nil {
			return ended, fmt.Errorf("auth: revoke access tokens of %s: %w", userID, err)
		}
	}
	return ended, nil
}
