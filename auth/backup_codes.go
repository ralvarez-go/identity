package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// Backup-code generation and hashing parameters.
const (
	// DefaultBackupCodeLength is the length of newly generated backup codes:
	// 16 characters from a 32-character alphabet, 80 bits of entropy. Codes
	// issued before v1.10 are 8 characters (about 41 bits) and stay valid.
	DefaultBackupCodeLength = 16

	// MinBackupCodeLength and MaxBackupCodeLength bound Config.BackupCodeLength.
	MinBackupCodeLength = 12
	MaxBackupCodeLength = 64

	// MinSecretKeyBytes is the minimum size of Config.BackupCodePepper and
	// Config.CeremonySigningKey.
	MinSecretKeyBytes = 32

	// backupCodeAlphabet is Crockford base32 (no I, L, O, U): unambiguous when
	// read aloud or copied by hand. 32 symbols, so one random byte masked with
	// 31 is an unbiased index.
	backupCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

	// backupCodeGroup is the size of the hyphen-separated display groups.
	backupCodeGroup = 4

	// backupCodePepperPrefix marks a stored hash made with HMAC-SHA256 and
	// Config.BackupCodePepper. Legacy hashes are bare 64-character hex strings,
	// so the marker needs no schema change (the column is text).
	backupCodePepperPrefix = "h2:"
)

// generateBackupCodes returns n random codes of length characters (zero
// selects DefaultBackupCodeLength) formatted in hyphen-separated groups of
// four, e.g. "K3M9-0XQ7-VH2B-P8TD".
func generateBackupCodes(n, length int) ([]string, error) {
	switch {
	case length == 0:
		length = DefaultBackupCodeLength
	case length < MinBackupCodeLength:
		length = MinBackupCodeLength
	case length > MaxBackupCodeLength:
		length = MaxBackupCodeLength
	}
	codes := make([]string, n)
	buf := make([]byte, length)
	for i := range codes {
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("auth: read random bytes: %w", err)
		}
		var b strings.Builder
		for j, v := range buf {
			if j > 0 && j%backupCodeGroup == 0 {
				b.WriteByte('-')
			}
			b.WriteByte(backupCodeAlphabet[v&31])
		}
		codes[i] = b.String()
	}
	return codes, nil
}

// checkBackupPepper rejects a configured but too short pepper.
func (s *Service) checkBackupPepper() error {
	if n := len(s.cfg.BackupCodePepper); n > 0 && n < MinSecretKeyBytes {
		return fmt.Errorf("%w: Config.BackupCodePepper", ErrKeyTooShort)
	}
	return nil
}

// hashBackupCode hashes an already normalized code: HMAC-SHA256 under the
// pepper with the "h2:" marker when configured, plain SHA-256 otherwise.
func (s *Service) hashBackupCode(normalized string) string {
	if len(s.cfg.BackupCodePepper) == 0 {
		return tokenhash.Sum(normalized)
	}
	mac := hmac.New(sha256.New, s.cfg.BackupCodePepper)
	mac.Write([]byte(normalized))
	return backupCodePepperPrefix + hex.EncodeToString(mac.Sum(nil))
}
