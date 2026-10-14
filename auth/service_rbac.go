package auth

import (
	"context"
	"fmt"
)

// GetPermissionsForUser implements Authenticator.
//
// With a PermCacheEpoch cache the epoch is captured before the database read
// and the result stored with SetIfEpoch, so a permission set read before an
// Invalidate/InvalidateAll is never cached after it.
func (s *Service) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	if s.permEpoch != nil {
		return s.permissionsWithEpoch(ctx, userID)
	}
	cached, ok, err := s.permCache.Get(ctx, userID)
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

	_ = s.permCache.Set(ctx, userID, perms, s.cfg.PermCacheTTL)
	return perms, nil
}

// permissionsWithEpoch is GetPermissionsForUser over a PermCacheEpoch.
func (s *Service) permissionsWithEpoch(ctx context.Context, userID string) ([]string, error) {
	cached, ok, epoch, err := s.permEpoch.GetWithEpoch(ctx, userID)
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
	_, _ = s.permEpoch.SetIfEpoch(ctx, userID, perms, s.cfg.PermCacheTTL, epoch)
	return perms, nil
}

// InvalidatePermCache implements Authenticator.
func (s *Service) InvalidatePermCache(ctx context.Context, userID string) error {
	if err := s.permCache.Invalidate(ctx, userID); err != nil {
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
