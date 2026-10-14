package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// GenerateTOTPSetup implements Authenticator.
func (s *Service) GenerateTOTPSetup(_ context.Context, accountName string) (TOTPSetup, error) {
	secret, qrURL, err := s.totp.GenerateKey(TOTPIssuer, accountName)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("auth: generate TOTP key: %w", err)
	}
	codes, err := generateBackupCodes(DefaultBackupCodeCount, s.cfg.BackupCodeLength)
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
	sealed, err := s.box.Seal(secret)
	if err != nil {
		return "", fmt.Errorf("auth: seal TOTP secret: %w", err)
	}
	return sealedSecretPrefix + sealed, nil
}

// openTOTPSecret reverses SealTOTPSecret; unprefixed secrets are plaintext.
func (s *Service) openTOTPSecret(stored string) (string, error) {
	rest, sealed := strings.CutPrefix(stored, sealedSecretPrefix)
	if !sealed {
		return stored, nil
	}
	if s.box == nil {
		return "", errors.New("auth: TOTP secret is sealed but no SecretBox is configured")
	}
	plain, err := s.box.Open(rest)
	if err != nil {
		return "", fmt.Errorf("auth: open TOTP secret: %w", err)
	}
	return plain, nil
}

// ValidateTOTPCode implements Authenticator. It does not apply replay
// protection (no user is known); use VerifyTOTPCode for that. An undecryptable
// sealed secret validates as false.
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
	plain, err := s.openTOTPSecret(secret)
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
