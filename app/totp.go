package app

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/auth"
)

// GenerateTOTP generates a new TOTP key and 10 backup codes for userID.
// Returns the full TOTPSetup (secret + QR URL + raw backup codes).
// The raw backup codes are shown to the user exactly once; after this call
// the hashes are stored and the originals are gone.
// Returns auth.ErrTOTPAlreadyEnabled if 2FA is already active.
func (a *App) GenerateTOTP(ctx context.Context, userID string) (auth.TOTPSetup, error) {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return auth.TOTPSetup{}, err
	}
	if u.TOTPEnabled {
		return auth.TOTPSetup{}, auth.ErrTOTPAlreadyEnabled
	}

	setup, err := a.authn.GenerateTOTPSetup(ctx, u.Email.String())
	if err != nil {
		return auth.TOTPSetup{}, fmt.Errorf("app: generate TOTP: %w", err)
	}

	if err := a.users.SetTOTPSecret(ctx, userID, setup.Secret); err != nil {
		return auth.TOTPSetup{}, fmt.Errorf("app: generate TOTP: set secret: %w", err)
	}
	if err := a.authn.StoreBackupCodes(ctx, userID, setup.BackupCodes); err != nil {
		return auth.TOTPSetup{}, fmt.Errorf("app: generate TOTP: store backup codes: %w", err)
	}

	return setup, nil
}

// EnableTOTP activates TOTP for userID by validating the first code against
// the stored secret. The user must have called GenerateTOTP first.
// Returns auth.ErrTOTPInvalid when code does not match.
func (a *App) EnableTOTP(ctx context.Context, userID, code string) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if u.TOTPEnabled {
		return auth.ErrTOTPAlreadyEnabled
	}
	if u.TOTPSecret == "" {
		return auth.ErrTOTPNotEnabled
	}
	if !a.authn.ValidateTOTPCode(u.TOTPSecret, code) {
		return auth.ErrTOTPInvalid
	}
	return a.users.EnableTOTP(ctx, userID)
}

// DisableTOTP verifies password, removes the TOTP secret, and deletes all
// backup codes.
func (a *App) DisableTOTP(ctx context.Context, userID, password string) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if !u.TOTPEnabled {
		return auth.ErrTOTPNotEnabled
	}
	if err := a.authn.VerifyPassword(password, u.PasswordHash); err != nil {
		return err
	}
	if err := a.authn.DeleteBackupCodes(ctx, userID); err != nil {
		return fmt.Errorf("app: disable TOTP: delete backup codes: %w", err)
	}
	return a.users.ClearTOTP(ctx, userID)
}

// GetTwoFAStatus reports whether TOTP 2FA is currently enabled for userID.
func (a *App) GetTwoFAStatus(ctx context.Context, userID string) (bool, error) {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return false, err
	}
	return u.TOTPEnabled, nil
}
