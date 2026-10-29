package auth

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// TrustedDeviceAuthenticator is the optional slice of an Authenticator that
// remembers a device and signs in through it.
type TrustedDeviceAuthenticator interface {
	// TrustDevice stores a new device for userID and returns the raw token for
	// the cookie. ErrUnsupported when no store is configured.
	TrustDevice(ctx context.Context, userID string, device DeviceInfo) (string, error)

	// TrustedDeviceLogin consumes preAuthToken and issues the pair when raw
	// belongs to its user and is current; otherwise ErrTokenInvalid and the
	// caller falls back to CompleteTwoFA.
	TrustedDeviceLogin(ctx context.Context, preAuthToken, raw string, device DeviceInfo) (Result, error)
}

// TrustedDeviceManager revokes remembered devices.
type TrustedDeviceManager interface {
	RevokeTrustedDevice(ctx context.Context, userID, deviceID string) error
	RevokeTrustedDevices(ctx context.Context, userID string) error
}

// TrustDevice implements TrustedDeviceAuthenticator.
func (s *Service) TrustDevice(ctx context.Context, userID string, device DeviceInfo) (string, error) {
	if s.trusted == nil || s.cfg.TrustedDeviceTTL < 0 {
		return "", ErrUnsupported
	}
	raw, hash := NewTrustedDeviceToken()
	now := time.Now()
	d := TrustedDevice{
		ID: uuid.NewV7().String(), UserID: userID, TokenHash: hash,
		UserAgent: device.UserAgent, IP: device.IP,
		CreatedAt: now, ExpiresAt: now.Add(s.trustedTTL()),
		Shared: s.sharedOrFalse(ctx),
	}
	if err := s.trusted.Save(ctx, d); err != nil {
		return "", fmt.Errorf("auth: save trusted device: %w", err)
	}

	return raw, nil
}

// TrustedDeviceLogin implements TrustedDeviceAuthenticator.
func (s *Service) TrustedDeviceLogin(
	ctx context.Context,
	preAuthToken, raw string,
	device DeviceInfo,
) (Result, error) {
	if s.trusted == nil || raw == "" {
		return Result{}, ErrTokenInvalid
	}
	userID, ok, err := s.preAuth.Get(ctx, preAuthToken)
	if err != nil {
		return Result{}, fmt.Errorf("auth: get pre-auth: %w", err)
	}
	if !ok {
		return Result{}, ErrTokenInvalid
	}
	stored, err := s.trusted.FindByTokenHash(ctx, tokenhash.Sum(raw))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Result{}, ErrTokenInvalid
		}

		return Result{}, fmt.Errorf("auth: find trusted device: %w", err)
	}
	if stored.UserID != userID {
		return Result{}, ErrTokenInvalid
	}
	if toucher, ok := s.trusted.(TrustedDeviceToucher); ok {
		_ = toucher.TouchTrustedDevice(ctx, stored.ID, time.Now())
	}
	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		return Result{}, fmt.Errorf("auth: find by id: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return Result{}, ErrUserInactive
	}
	if err := s.preAuth.Delete(ctx, preAuthToken); err != nil {
		return Result{}, fmt.Errorf("auth: consume pre-auth: %w", err)
	}
	pair, err := s.IssueTokenPair(ctx, userID, device)
	if err != nil {
		return Result{}, err
	}

	return Result{Pair: &pair, User: userInfoFrom(identity)}, nil
}

// RevokeTrustedDevice implements TrustedDeviceManager.
func (s *Service) RevokeTrustedDevice(ctx context.Context, userID, deviceID string) error {
	if s.trusted == nil {
		return ErrUnsupported
	}
	if err := s.trusted.Revoke(ctx, userID, deviceID); err != nil {
		return fmt.Errorf("auth: revoke trusted device: %w", err)
	}

	return nil
}

// RevokeTrustedDevices implements TrustedDeviceManager. A store without the
// optional revoker answers ErrUnsupported.
func (s *Service) RevokeTrustedDevices(ctx context.Context, userID string) error {
	revoker, ok := s.trusted.(TrustedDeviceRevoker)
	if !ok {
		return ErrUnsupported
	}
	if err := revoker.RevokeAllTrustedDevices(ctx, userID); err != nil {
		return fmt.Errorf("auth: revoke trusted devices: %w", err)
	}

	return nil
}

func (s *Service) trustedTTL() time.Duration {
	if s.cfg.TrustedDeviceTTL == 0 {
		return DefaultTrustedDeviceTTL
	}

	return s.cfg.TrustedDeviceTTL
}

// ListTrustedDevices returns the current devices of userID. A store without the
// optional lister answers ErrUnsupported.
func (s *Service) ListTrustedDevices(ctx context.Context, userID string) ([]TrustedDevice, error) {
	lister, ok := s.trusted.(TrustedDeviceLister)
	if !ok {
		return nil, ErrUnsupported
	}
	devices, err := lister.ListTrustedDevices(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list trusted devices: %w", err)
	}

	return devices, nil
}
