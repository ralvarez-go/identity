package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
)

// ErrInvalidCiphertext is returned by SecretBox.Open for malformed or
// tampered input.
var ErrInvalidCiphertext = errors.New("totp: invalid sealed secret")

// SecretBox implements auth.SecretBox with AES-GCM. The output is
// base64url(nonce || ciphertext || tag) with a fresh random nonce per Seal.
type SecretBox struct {
	aead cipher.AEAD
}

// NewSecretBox constructs a SecretBox. key must be 16, 24, or 32 bytes
// (AES-128/192/256).
func NewSecretBox(key []byte) (*SecretBox, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("totp: secretbox key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("totp: secretbox gcm: %w", err)
	}
	return &SecretBox{aead: aead}, nil
}

// Seal encrypts plain.
func (b *SecretBox) Seal(plain string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("totp: secretbox nonce: %w", err)
	}
	out := b.aead.Seal(nonce, nonce, []byte(plain), nil)
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// Open decrypts a value produced by Seal.
func (b *SecretBox) Open(sealed string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", ErrInvalidCiphertext
	}
	n := b.aead.NonceSize()
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	return string(plain), nil
}
