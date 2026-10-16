package auth

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/scope"
)

const appScopeSeparator = "@"

// permKey is the cache key of a user's permission set. Permissions are
// resolved per application, so the key carries the scoped application; the
// default application keeps the bare user id, so a single-application
// deployment's cache entries are unchanged.
func permKey(ctx context.Context, userID string) string {
	if id := scope.ApplicationID(ctx); id != scope.DefaultApplicationID {
		return userID + appScopeSeparator + id
	}

	return userID
}

// GetPermissionsForUser implements Authenticator.
//
// With a PermCacheEpoch cache the epoch is captured before the database read
// and the result stored with SetIfEpoch, so a permission set read before an
// Invalidate/InvalidateAll is never cached after it.
func (s *Service) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	key := permKey(ctx, userID)
	if s.permEpoch != nil {
		return s.permissionsWithEpoch(ctx, userID, key)
	}
	cached, ok, err := s.permCache.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("auth: perm cache get: %w", err)
	}
	if ok {
		return cached, nil
	}

	perms, err := s.perms.GetPermissionsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: get permissions: %w", err)
	}

	_ = s.permCache.Set(ctx, key, perms, s.cfg.PermCacheTTL)
	return perms, nil
}

// permissionsWithEpoch is GetPermissionsForUser over a PermCacheEpoch.
func (s *Service) permissionsWithEpoch(ctx context.Context, userID, key string) ([]string, error) {
	cached, ok, epoch, err := s.permEpoch.GetWithEpoch(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("auth: perm cache get: %w", err)
	}
	if ok {
		return cached, nil
	}
	perms, err := s.perms.GetPermissionsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: get permissions: %w", err)
	}
	_, _ = s.permEpoch.SetIfEpoch(ctx, key, perms, s.cfg.PermCacheTTL, epoch)
	return perms, nil
}

// InvalidatePermCache implements Authenticator.
func (s *Service) InvalidatePermCache(ctx context.Context, userID string) error {
	if err := s.permCache.Invalidate(ctx, permKey(ctx, userID)); err != nil {
		return fmt.Errorf("auth: invalidate perm cache: %w", err)
	}
	return nil
}

// InvalidateAllPermCache implements PermCacheAllInvalidator. It returns
// ErrUnsupported when the PermCachePort cannot drop everything (does not
// implement PermCacheInvalidator). Best-effort: see PermCacheAllInvalidator.
func (s *Service) InvalidateAllPermCache(ctx context.Context) error {
	if s.invalidator == nil {
		return ErrUnsupported
	}
	if err := s.invalidator.InvalidateAll(ctx); err != nil {
		return fmt.Errorf("auth: invalidate all perm cache: %w", err)
	}
	return nil
}
