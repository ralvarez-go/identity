package auth

import (
	"context"
	"fmt"
	"strings"

	"go.ralva.dev/identity/v3/scope"
)

// GenerateTOTPSetup implements Authenticator.
func (s *Service) GenerateTOTPSetup(ctx context.Context, accountName string) (TOTPSetup, error) {
	issuer := scope.ApplicationName(ctx)
	if issuer == "" {
		issuer = TOTPIssuer
	}
	secret, qrURL, err := s.totp.GenerateKey(issuer, accountName)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("auth: generate TOTP key: %w", err)
	}
	codes, err := generateBackupCodes(s.backupCodeCount(), s.cfg.BackupCodeLength)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("auth: generate backup codes: %w", err)
	}
	sealed, err := s.SealTOTPSecret(secret)
	if err != nil {
		return TOTPSetup{}, err
	}
	return TOTPSetup{Secret: secret, SealedSecret: sealed, QRURL: qrURL, BackupCodes: codes}, nil
}

// SealTOTPSecret implements TOTPSecretSealer. Without a SecretBox it returns
// secret unchanged.
func (s *Service) SealTOTPSecret(secret string) (string, error) {
	if s.box == nil {
		return secret, nil
	}
	return NewTOTPSealer(s.box).Seal(secret)
}

// openTOTPSecret reverses SealTOTPSecret; unprefixed secrets are plaintext. A
// secret bound to its owner does not open here: see openTOTPSecretFor.
func (s *Service) openTOTPSecret(stored string) (string, error) {
	return NewTOTPSealer(s.box).Open(stored)
}

// openTOTPSecretFor opens userID's stored secret, bound or not.
func (s *Service) openTOTPSecretFor(ctx context.Context, userID, stored string) (string, error) {
	return NewTOTPSealer(s.box).OpenFor(totpBinding(ctx, userID), stored)
}

// ValidateTOTPCode implements Authenticator. It does not apply replay
// protection (no user is known); use VerifyTOTPCode for that. An undecryptable
// sealed secret validates as false, and so does one bound to its owner.
func (s *Service) ValidateTOTPCode(secret, code string) bool {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return false
	}
	plain, err := s.openTOTPSecret(secret)
	if err != nil {
		return false
	}
	return s.totp.ValidateCode(plain, code)
}

// normalizeTOTPCode trims surrounding whitespace and requires exactly
// TOTPCodeDigits ASCII digits. Validation and the replay claim both use the
// normalized form, so " 123456" and "123456\n" cannot bypass replay protection
// by differing from the claimed string.
func normalizeTOTPCode(code string) (string, bool) {
	code = strings.TrimSpace(code)
	if len(code) != TOTPCodeDigits {
		return "", false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return code, true
}

// VerifyTOTPCode implements TOTPVerifier.
//
// The code is normalized (see normalizeTOTPCode) before validation and before
// the replay claim; anything but six digits is invalid. Every TOTP check that
// consumes a code (login second factor, enable, disable, regenerate) must go
// through this method so a code is single-use.
func (s *Service) VerifyTOTPCode(ctx context.Context, userID, secret, code string) (bool, error) {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return false, nil
	}
	plain, err := s.openTOTPSecretFor(ctx, userID, secret)
	if err != nil {
		return false, err
	}
	if !s.totp.ValidateCode(plain, code) {
		return false, nil
	}
	if s.replay == nil {
		s.warnTOTPWithoutReplayGuard()
		return true, nil
	}
	claimed, err := s.replay.ClaimTOTPCode(ctx, userID, code)
	if err != nil {
		return false, fmt.Errorf("auth: claim TOTP code: %w", err)
	}
	return claimed, nil
}
