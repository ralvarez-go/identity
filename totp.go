package identity

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
)

// GenerateTOTP generates a new TOTP key and backup codes for userID.
// Returns the full TOTPSetup (secret + QR URL + raw backup codes).
// The raw backup codes are shown to the user exactly once; after this call
// the hashes are stored and the originals are gone.
// Calling it again while setup is still pending replaces the secret and the
// previously stored backup codes.
// Returns auth.ErrTOTPAlreadyEnabled if 2FA is already active.
func (a *Service) GenerateTOTP(ctx context.Context, userID string) (auth.TOTPSetup, error) {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return auth.TOTPSetup{}, fmt.Errorf("app: generate TOTP: get user: %w", err)
	}
	if u.TOTPEnabled {
		return auth.TOTPSetup{}, auth.ErrTOTPAlreadyEnabled
	}

	setup, err := a.authn.GenerateTOTPSetup(ctx, u.Email.String())
	if err != nil {
		return auth.TOTPSetup{}, fmt.Errorf("app: generate TOTP: %w", err)
	}

	// Persist the sealed form: it equals Secret unless a SecretBox is configured.
	if err := a.users.SetTOTPSecret(ctx, userID, setup.SealedSecret); err != nil {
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
//
// The code is consumed: VerifyTOTPCode claims it, so the same code cannot
// enable TOTP twice inside one time step. This step used ValidateTOTPCode,
// which cannot claim (no userID), leaving the enable step open to replay.
func (a *Service) EnableTOTP(ctx context.Context, userID, code string) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: enable TOTP: get user: %w", err)
	}
	if u.TOTPEnabled {
		return auth.ErrTOTPAlreadyEnabled
	}
	if u.TOTPSecret == "" {
		return auth.ErrTOTPNotEnabled
	}
	valid, err := a.authn.VerifyTOTPCode(ctx, userID, u.TOTPSecret, code)
	if err != nil {
		return fmt.Errorf("app: enable TOTP: verify code: %w", err)
	}
	if !valid {
		return auth.ErrTOTPInvalid
	}
	if err := a.users.EnableTOTP(ctx, userID); err != nil {
		return fmt.Errorf("app: enable TOTP: %w", err)
	}
	return nil
}

// DisableTOTP verifies password, removes the TOTP secret, and deletes all
// backup codes.
//
// Deprecated: prefer DisableTOTPFresh, which authorizes with a fresh session
// instead of re-asking the password.
func (a *Service) DisableTOTP(ctx context.Context, userID, password string) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: disable TOTP: get user: %w", err)
	}
	if !u.TOTPEnabled {
		return auth.ErrTOTPNotEnabled
	}
	if err := a.authn.VerifyPassword(password, u.PasswordHash); err != nil {
		return fmt.Errorf("app: disable TOTP: verify password: %w", err)
	}

	return a.disableTOTP(ctx, userID)
}

// DisableTOTPFresh removes the TOTP secret and deletes all backup codes,
// authorizing the action with the access token's auth_time instead of a
// password. It reports auth.ErrStaleSession when the last authentication is
// older than Config.FreshSessionAge; the caller should ask the user to sign in
// again.
func (a *Service) DisableTOTPFresh(ctx context.Context, claims auth.Claims) error {
	if err := auth.RequireFresh(claims, a.cfg.FreshSessionAge); err != nil {
		return fmt.Errorf("app: disable TOTP: %w", err)
	}
	u, err := a.users.GetByID(ctx, claims.UserID)
	if err != nil {
		return fmt.Errorf("app: disable TOTP: get user: %w", err)
	}
	if !u.TOTPEnabled {
		return auth.ErrTOTPNotEnabled
	}

	return a.disableTOTP(ctx, claims.UserID)
}

// disableTOTP deletes the backup codes and clears the secret and flag.
func (a *Service) disableTOTP(ctx context.Context, userID string) error {
	if err := a.authn.DeleteBackupCodes(ctx, userID); err != nil {
		return fmt.Errorf("app: disable TOTP: delete backup codes: %w", err)
	}
	if err := a.users.ClearTOTP(ctx, userID); err != nil {
		return fmt.Errorf("app: disable TOTP: clear TOTP: %w", err)
	}

	return nil
}

// GetTwoFAStatus reports whether TOTP 2FA is currently enabled for userID.
func (a *Service) GetTwoFAStatus(ctx context.Context, userID string) (bool, error) {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("app: get 2fa status: %w", err)
	}
	return u.TOTPEnabled, nil
}
