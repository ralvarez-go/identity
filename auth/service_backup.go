package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// StoreBackupCodes implements Authenticator. Codes are hashed in their
// normalized form (see normalizeBackupCode): with Config.BackupCodePepper as
// "h2:" + HMAC-SHA256, otherwise as a plain SHA-256 (legacy).
func (s *Service) StoreBackupCodes(ctx context.Context, userID string, rawCodes []string) error {
	if err := s.checkBackupPepper(); err != nil {
		return err
	}
	hashes := make([]string, len(rawCodes))
	for i, code := range rawCodes {
		hashes[i] = s.hashBackupCode(normalizeBackupCode(code))
	}
	if err := s.backup.SaveBackupCodes(ctx, userID, hashes); err != nil {
		return fmt.Errorf("auth: save backup codes: %w", err)
	}
	return nil
}

// normalizeBackupCode upper-cases code and strips hyphens and spaces so
// "abcd-efgh" matches "ABCDEFGH".
func normalizeBackupCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// backupCodeCount is how many backup codes to generate: Config.BackupCodeCount
// when positive, DefaultBackupCodeCount otherwise.
func (s *Service) backupCodeCount() int {
	if s.cfg.BackupCodeCount <= 0 {
		return DefaultBackupCodeCount
	}

	return s.cfg.BackupCodeCount
}

// RegenerateBackupCodes implements BackupCodeRegenerator. It performs NO
// authentication of the caller: the CALLER must enforce a fresh re-auth
// (password or TOTP via VerifyTOTPCode) before invoking it, because the new
// codes invalidate the old set and grant second-factor bypass.
func (s *Service) RegenerateBackupCodes(ctx context.Context, userID string) ([]string, error) {
	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: find by id: %w", err)
	}
	if !identity.TOTPEnabled {
		return nil, ErrTOTPNotEnabled
	}
	codes, err := generateBackupCodes(s.backupCodeCount(), s.cfg.BackupCodeLength)
	if err != nil {
		return nil, fmt.Errorf("auth: generate backup codes: %w", err)
	}
	if storeErr := s.StoreBackupCodes(ctx, userID, codes); storeErr != nil {
		return nil, storeErr
	}
	return codes, nil
}

// DeleteBackupCodes implements Authenticator.
func (s *Service) DeleteBackupCodes(ctx context.Context, userID string) error {
	if err := s.backup.DeleteAllBackupCodes(ctx, userID); err != nil {
		return fmt.Errorf("auth: delete backup codes: %w", err)
	}
	return nil
}

// ValidateBackupCode implements Authenticator.
//
// The code is normalized (case, hyphens, spaces) before hashing; the raw form
// is tried as well so hashes stored before normalization stay valid.
func (s *Service) ValidateBackupCode(ctx context.Context, userID, code string) error {
	bc, err := s.findBackupCode(ctx, userID, code)
	if err != nil {
		return err
	}
	if bc.UsedAt != nil {
		return ErrBackupCodeInvalid
	}
	if err := s.backup.MarkBackupCodeUsed(ctx, bc.ID); err != nil {
		if errors.Is(err, ErrBackupCodeInvalid) {
			return ErrBackupCodeInvalid // lost a race with a concurrent attempt
		}
		return fmt.Errorf("auth: mark backup code used: %w", err)
	}
	return nil
}

// findBackupCode looks up code by the hash of every keyring version, then the
// unversioned peppered hash, then its normalized plain hash, then its literal
// one.
func (s *Service) findBackupCode(ctx context.Context, userID, code string) (BackupCode, error) {
	if err := s.checkBackupPepper(); err != nil {
		return BackupCode{}, err
	}
	normalized := normalizeBackupCode(code)
	for _, hash := range s.pepperedBackupHashes(normalized) {
		bc, err := s.backup.FindBackupCodeByHash(ctx, userID, hash)
		if err == nil {
			return bc, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return BackupCode{}, fmt.Errorf("auth: find backup code: %w", err)
		}
	}
	forms := []string{normalized}
	if forms[0] != code {
		forms = append(forms, code)
	}
	for _, form := range forms {
		bc, err := s.backup.FindBackupCodeByHash(ctx, userID, tokenhash.Sum(form))
		if err == nil {
			return bc, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return BackupCode{}, fmt.Errorf("auth: find backup code: %w", err)
		}
	}
	return BackupCode{}, ErrBackupCodeInvalid
}

// CountLegacyBackupCodes reports how many of the pool's stored backup codes are
// outside the keyring form. It returns ErrUnsupported over a store that cannot
// count them.
func (s *Service) CountLegacyBackupCodes(ctx context.Context) (int, error) {
	counter, ok := s.backup.(LegacyBackupCodeCounter)
	if !ok {
		return 0, ErrUnsupported
	}
	n, err := counter.CountLegacyBackupCodes(ctx)
	if err != nil {
		return 0, fmt.Errorf("auth: count legacy backup codes: %w", err)
	}
	return n, nil
}
