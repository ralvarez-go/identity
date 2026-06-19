// Package totp implements auth.TOTPPort using github.com/pquerna/otp.
package totp

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const backupCodeAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// Adapter implements auth.TOTPPort.
type Adapter struct{}

// New constructs an Adapter.
func New() *Adapter { return &Adapter{} }

// GenerateKey creates a new TOTP key. Returns the base32 secret and an
// otpauth:// URL suitable for QR code rendering in authenticator apps.
func (a *Adapter) GenerateKey(issuer, accountName string) (secret, qrURL string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: accountName,
		Algorithm:   otp.AlgorithmSHA1,
		Digits:      otp.DigitsSix,
		Period:      30,
	})
	if err != nil {
		return "", "", fmt.Errorf("totp: generate key: %w", err)
	}
	return key.Secret(), key.URL(), nil
}

// ValidateCode checks whether code is valid for the given base32 secret at
// the current time, allowing a ±1 step (30 s) window for clock skew.
func (a *Adapter) ValidateCode(secret, code string) bool {
	return totp.Validate(code, secret)
}

// GenerateBackupCodes returns n cryptographically random 8-character
// alphanumeric codes intended for single-use TOTP recovery.
func (a *Adapter) GenerateBackupCodes(n int) ([]string, error) {
	codes := make([]string, n)
	for i := range codes {
		code, err := randomAlphanumeric(8)
		if err != nil {
			return nil, fmt.Errorf("totp: generate backup code: %w", err)
		}
		codes[i] = code
	}
	return codes, nil
}

func randomAlphanumeric(n int) (string, error) {
	b := make([]byte, n)
	limit := big.NewInt(int64(len(backupCodeAlphabet)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		b[i] = backupCodeAlphabet[idx.Int64()]
	}
	return string(b), nil
}
