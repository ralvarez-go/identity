package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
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

	// backupCodeKeyedPrefix marks a stored hash made with a Config.
	// BackupCodePeppers version, followed by "<version>:". It is a new prefix
	// rather than a suffix on h2: so an old h2 hash and a versioned one cannot
	// collide.
	backupCodeKeyedPrefix = "h3:v"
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

// checkBackupPepper rejects a configured but invalid pepper or keyring.
func (s *Service) checkBackupPepper() error {
	if n := len(s.cfg.BackupCodePepper); n > 0 && n < MinSecretKeyBytes {
		return fmt.Errorf("%w: Config.BackupCodePepper", ErrKeyTooShort)
	}
	for version, key := range s.cfg.BackupCodePeppers {
		switch {
		case version < 1:
			return fmt.Errorf("%w: Config.BackupCodePeppers version %d", ErrUnknownKeyVersion, version)
		case len(key) < MinSecretKeyBytes:
			return fmt.Errorf("%w: Config.BackupCodePeppers version %d", ErrKeyTooShort, version)
		}
	}
	if len(s.cfg.BackupCodePeppers) > 0 {
		if _, ok := s.cfg.BackupCodePeppers[s.cfg.BackupCodePepperVersion]; !ok {
			return fmt.Errorf(
				"%w: Config.BackupCodePepperVersion %d",
				ErrUnknownKeyVersion,
				s.cfg.BackupCodePepperVersion,
			)
		}
	}

	return nil
}

// hashBackupCode hashes an already normalized code: HMAC-SHA256 under the
// current keyring version ("h3:v<N>:"), the unversioned pepper ("h2:") when
// configured, or plain SHA-256 otherwise.
func (s *Service) hashBackupCode(normalized string) string {
	if len(s.cfg.BackupCodePeppers) > 0 {
		version := s.cfg.BackupCodePepperVersion

		return keyedBackupCodeHash(version, s.cfg.BackupCodePeppers[version], normalized)
	}
	if len(s.cfg.BackupCodePepper) == 0 {
		return tokenhash.Sum(normalized)
	}

	return pepperedBackupCodeHash(s.cfg.BackupCodePepper, normalized)
}

// pepperedBackupHashes returns every stored hash a peppered code may have: one
// per keyring version and the unversioned one. Empty when no pepper is
// configured (the caller falls back to the legacy hashes).
func (s *Service) pepperedBackupHashes(normalized string) []string {
	hashes := make([]string, 0, len(s.cfg.BackupCodePeppers)+1)
	for version, key := range s.cfg.BackupCodePeppers {
		hashes = append(hashes, keyedBackupCodeHash(version, key, normalized))
	}
	if len(s.cfg.BackupCodePepper) > 0 {
		hashes = append(hashes, pepperedBackupCodeHash(s.cfg.BackupCodePepper, normalized))
	}

	return hashes
}

// keyedBackupCodeHash is the "h3:v<N>:" stored form under key.
func keyedBackupCodeHash(version int, key []byte, normalized string) string {
	return backupCodeKeyedPrefix + strconv.Itoa(version) + ":" + hmacHex(key, normalized)
}

// pepperedBackupCodeHash is the unversioned "h2:" stored form under key.
func pepperedBackupCodeHash(key []byte, normalized string) string {
	return backupCodePepperPrefix + hmacHex(key, normalized)
}

// hmacHex is hex(HMAC-SHA256(key, normalized)).
func hmacHex(key []byte, normalized string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(normalized))

	return hex.EncodeToString(mac.Sum(nil))
}
