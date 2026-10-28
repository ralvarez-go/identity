package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
)

// TrustDevice remembers the current browser for the second factor: it returns
// the raw token a caller stores in an HttpOnly cookie. It returns
// auth.ErrUnsupported when no trusted-device store is configured.
func (a *Service) TrustDevice(ctx context.Context, userID string, device auth.DeviceInfo) (string, error) {
	issuer, ok := a.authn.(auth.TrustedDeviceAuthenticator)
	if !ok {
		return "", auth.ErrUnsupported
	}
	raw, err := issuer.TrustDevice(ctx, userID, device)
	if err != nil {
		return "", fmt.Errorf("app: trust device: %w", err)
	}

	return raw, nil
}

// TrustedDeviceLogin finishes a pending 2FA with a remembered device instead of
// a code. ErrTokenInvalid means the caller should fall back to CompleteTwoFA.
func (a *Service) TrustedDeviceLogin(
	ctx context.Context,
	preAuthToken, raw string,
	device auth.DeviceInfo,
) (auth.Result, error) {
	issuer, ok := a.authn.(auth.TrustedDeviceAuthenticator)
	if !ok {
		return auth.Result{}, auth.ErrUnsupported
	}
	result, err := issuer.TrustedDeviceLogin(ctx, preAuthToken, raw, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: trusted device login: %w", err)
	}
	a.fireAfterLogin(ctx, result, "", device, true)

	return result, nil
}

// RevokeTrustedDevice removes one remembered device of userID.
func (a *Service) RevokeTrustedDevice(ctx context.Context, userID, deviceID string) error {
	manager, ok := a.authn.(auth.TrustedDeviceManager)
	if !ok {
		return auth.ErrUnsupported
	}
	if err := manager.RevokeTrustedDevice(ctx, userID, deviceID); err != nil {
		return fmt.Errorf("app: revoke trusted device: %w", err)
	}

	return nil
}

// RevokeTrustedDevices removes every remembered device of userID.
func (a *Service) RevokeTrustedDevices(ctx context.Context, userID string) error {
	manager, ok := a.authn.(auth.TrustedDeviceManager)
	if !ok {
		return auth.ErrUnsupported
	}
	if err := manager.RevokeTrustedDevices(ctx, userID); err != nil {
		return fmt.Errorf("app: revoke trusted devices: %w", err)
	}

	return nil
}

// revokeTrustedDevices is the best-effort revocation a credential change does:
// a remembered device must not survive a password change or a sign-out
// everywhere, but a store without the capability is not an error.
func (a *Service) revokeTrustedDevices(ctx context.Context, userID string) {
	manager, ok := a.authn.(auth.TrustedDeviceManager)
	if !ok {
		return
	}
	if err := manager.RevokeTrustedDevices(ctx, userID); err != nil && !errors.Is(err, auth.ErrUnsupported) {
		a.logger().WarnContext(ctx, "identity: could not revoke trusted devices", "user_id", userID, "error", err)
	}
}

// ListTrustedDevices returns the signed-in user's remembered devices.
func (a *Service) ListTrustedDevices(ctx context.Context, userID string) ([]auth.TrustedDevice, error) {
	manager, ok := a.authn.(interface {
		ListTrustedDevices(context.Context, string) ([]auth.TrustedDevice, error)
	})
	if !ok {
		return nil, auth.ErrUnsupported
	}
	devices, err := manager.ListTrustedDevices(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("app: list trusted devices: %w", err)
	}

	return devices, nil
}
