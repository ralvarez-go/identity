package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"go.ralva.dev/identity/v3/auth"
)

// ErrInvalidCiphertext is returned by SecretBox.Open for malformed or
// tampered input.
var ErrInvalidCiphertext = errors.New("totp: invalid sealed secret")

// SecretBox implements auth.SecretBox, auth.KeyedSecretBox and
// auth.BoundSecretBox with AES-GCM.
// The output is base64url(nonce || ciphertext || tag) with a fresh random
// nonce per Seal; the key version is not in the output, the stored prefix
// (enc:v<N>:) carries it.
type SecretBox struct {
	keys    map[int]cipher.AEAD
	current int
}

// NewSecretBox constructs a SecretBox with a single key, version 1. key must
// be 16, 24, or 32 bytes (AES-128/192/256).
func NewSecretBox(key []byte) (*SecretBox, error) {
	return NewKeyringSecretBox(1, map[int][]byte{1: key})
}

// NewKeyringSecretBox constructs a SecretBox over versioned keys. Seal writes
// with the current version; Open and OpenVersion read any version in keys.
// Versions are positive; every key must be 16, 24 or 32 bytes. To rotate,
// add the new key, make it current, re-seal stored secrets, and only then drop
// the old key: a secret sealed with a dropped version fails closed with
// auth.ErrUnknownKeyVersion. Version 1 is what NewSecretBox and every
// enc:v1: secret written before key versions existed use.
func NewKeyringSecretBox(current int, keys map[int][]byte) (*SecretBox, error) {
	if _, ok := keys[current]; !ok || current < 1 {
		return nil, fmt.Errorf("totp: secretbox current version %d: %w", current, auth.ErrUnknownKeyVersion)
	}
	aeads := make(map[int]cipher.AEAD, len(keys))
	for version, key := range keys {
		if version < 1 {
			return nil, fmt.Errorf("totp: secretbox key version %d: %w", version, auth.ErrUnknownKeyVersion)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("totp: secretbox key v%d: %w", version, err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("totp: secretbox gcm v%d: %w", version, err)
		}
		aeads[version] = aead
	}
	return &SecretBox{keys: aeads, current: current}, nil
}

// CurrentVersion implements auth.KeyedSecretBox.
func (b *SecretBox) CurrentVersion() int {
	return b.current
}

// Seal encrypts plain with the current key.
func (b *SecretBox) Seal(plain string) (string, error) {
	return b.SealBound(plain, nil)
}

// SealBound implements auth.BoundSecretBox.
func (b *SecretBox) SealBound(plain string, aad []byte) (string, error) {
	aead := b.keys[b.current]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("totp: secretbox nonce: %w", err)
	}
	out := aead.Seal(nonce, nonce, []byte(plain), aad)
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// Open decrypts a value produced by Seal with the current key.
func (b *SecretBox) Open(sealed string) (string, error) {
	return b.OpenVersion(b.current, sealed)
}

// OpenVersion decrypts a value sealed with the given key version. It returns
// auth.ErrUnknownKeyVersion when the box holds no such version.
func (b *SecretBox) OpenVersion(version int, sealed string) (string, error) {
	return b.OpenBound(version, sealed, nil)
}

// OpenBound implements auth.BoundSecretBox.
func (b *SecretBox) OpenBound(version int, sealed string, aad []byte) (string, error) {
	aead, ok := b.keys[version]
	if !ok {
		return "", fmt.Errorf("totp: secretbox version %d: %w", version, auth.ErrUnknownKeyVersion)
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	n := aead.NonceSize()
	if err != nil || len(raw) < n {
		return "", ErrInvalidCiphertext
	}
	plain, err := aead.Open(nil, raw[:n], raw[n:], aad)
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	return string(plain), nil
}
