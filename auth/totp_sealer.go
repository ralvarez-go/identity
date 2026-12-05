package auth

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// legacySecretVersion is the key version of a plain SecretBox and of every
// secret written before key versions existed.
const legacySecretVersion = 1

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

// currentVersion is the version Seal writes with.
func (t *TOTPSealer) currentVersion() int {
	if keyed, ok := t.box.(KeyedSecretBox); ok {
		return keyed.CurrentVersion()
	}
	return legacySecretVersion
}

// Seal returns the stored form of secret. An empty secret and one that is already sealed come back
// unchanged, so sealing a column twice is harmless. A write always uses the box's current version.
func (t *TOTPSealer) Seal(secret string) (string, error) {
	if secret == "" || IsSealedTOTPSecret(secret) {
		return secret, nil
	}
	sealed, err := t.box.Seal(secret)
	if err != nil {
		return "", fmt.Errorf("auth: seal TOTP secret: %w", err)
	}
	return sealedSecretPrefix + strconv.Itoa(t.currentVersion()) + ":" + sealed, nil
}

// Open returns the plain secret from its stored form: a sealed value is decrypted with the key
// version its prefix names, a plain one is returned as it is. An unknown or retired version fails
// with ErrUnknownKeyVersion.
//
// A value sealed for an owner is ErrSecretBindingRequired: use OpenFor.
func (t *TOTPSealer) Open(stored string) (string, error) {
	if !IsSealedTOTPSecret(stored) {
		return stored, nil
	}
	if t.box == nil {
		return "", errors.New("auth: TOTP secret is sealed but no SecretBox is configured")
	}
	version, rest, err := splitSealedSecret(stored)
	if err != nil {
		return "", err
	}
	if _, _, bound := splitBoundSecret(stored); bound {
		return "", ErrSecretBindingRequired
	}
	var plain string
	if keyed, ok := t.box.(KeyedSecretBox); ok {
		plain, err = keyed.OpenVersion(version, rest)
	} else if version != legacySecretVersion {
		err = ErrUnknownKeyVersion
	} else {
		plain, err = t.box.Open(rest)
	}
	if err != nil {
		return "", fmt.Errorf("auth: open TOTP secret: %w", err)
	}
	return plain, nil
}

// Reseal returns stored sealed with the box's current key version, for lazy rotation: persist the
// result when changed is true. A plain secret is sealed; a secret already on the current version
// comes back unchanged with changed false. An unknown or retired version fails with
// ErrUnknownKeyVersion and nothing is rewritten.
func (t *TOTPSealer) Reseal(stored string) (resealed string, changed bool, err error) {
	if stored == "" {
		return stored, false, nil
	}
	if IsSealedTOTPSecret(stored) {
		version, _, splitErr := splitSealedSecret(stored)
		if splitErr != nil {
			return "", false, splitErr
		}
		if version == t.currentVersion() {
			return stored, false, nil
		}
	}
	plain, err := t.Open(stored)
	if err != nil {
		return "", false, err
	}
	resealed, err = t.Seal(plain)
	if err != nil {
		return "", false, err
	}
	return resealed, true, nil
}

// splitSealedSecret parses "enc:v<N>:<sealed>" into N and the sealed part.
func splitSealedSecret(stored string) (version int, sealed string, err error) {
	rest := strings.TrimPrefix(stored, sealedSecretPrefix)
	num, sealed, ok := strings.Cut(rest, ":")
	if !ok {
		return 0, "", fmt.Errorf("auth: malformed sealed TOTP secret: %w", ErrUnknownKeyVersion)
	}
	version, convErr := strconv.Atoi(num)
	if convErr != nil || version < 1 {
		return 0, "", fmt.Errorf("auth: malformed sealed TOTP secret: %w", ErrUnknownKeyVersion)
	}
	return version, sealed, nil
}
