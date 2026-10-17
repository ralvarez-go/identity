package auth

import (
	"errors"
	"fmt"
	"strings"
)

// TOTPSealer seals and opens stored TOTP secrets with a SecretBox, without a Service: for tools that
// move or re-encrypt stored secrets (an import, a one-off re-seal). It produces and reads exactly what
// Service.SealTOTPSecret and the Service's own verification use.
type TOTPSealer struct {
	box SecretBox
}

// IsSealedTOTPSecret reports whether a stored TOTP secret carries the sealed prefix. An unprefixed
// value is plain text, which stays valid after a SecretBox is configured.
func IsSealedTOTPSecret(stored string) bool {
	return strings.HasPrefix(stored, sealedSecretPrefix)
}

// NewTOTPSealer returns a sealer over box.
func NewTOTPSealer(box SecretBox) *TOTPSealer {
	return &TOTPSealer{box: box}
}

// Seal returns the stored form of secret. An empty secret and one that is already sealed come back
// unchanged, so sealing a column twice is harmless.
func (t *TOTPSealer) Seal(secret string) (string, error) {
	if secret == "" || IsSealedTOTPSecret(secret) {
		return secret, nil
	}
	sealed, err := t.box.Seal(secret)
	if err != nil {
		return "", fmt.Errorf("auth: seal TOTP secret: %w", err)
	}
	return sealedSecretPrefix + sealed, nil
}

// Open returns the plain secret from its stored form: a sealed value is decrypted, a plain one is
// returned as it is.
func (t *TOTPSealer) Open(stored string) (string, error) {
	rest, sealed := strings.CutPrefix(stored, sealedSecretPrefix)
	if !sealed {
		return stored, nil
	}
	if t.box == nil {
		return "", errors.New("auth: TOTP secret is sealed but no SecretBox is configured")
	}
	plain, err := t.box.Open(rest)
	if err != nil {
		return "", fmt.Errorf("auth: open TOTP secret: %w", err)
	}
	return plain, nil
}
