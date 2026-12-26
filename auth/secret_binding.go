package auth

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"go.ralva.dev/identity/v3/scope"
)

// The purposes a sealed value is bound to, so one kind cannot be read as another.
const (
	// PurposeTOTPSecret is a user's stored TOTP secret.
	PurposeTOTPSecret = "totp-secret"
	// PurposeOAuthTokens is a linked account's stored provider tokens.
	PurposeOAuthTokens = "oauth-tokens" //nolint:gosec // purpose label constant, not a credential
)

const (
	// sealSchemeBound labels a value sealed with its owner as additional data:
	// "enc:v<N>:gcm-aad:<sealed>". A value with no label is the first scheme,
	// AES-GCM with no additional data (ADR 0012).
	sealSchemeBound = "gcm-aad"
	// sealDomain separates these additional data from any other use of the keys.
	sealDomain = "identity-secretbox"
)

// ErrSecretBindingRequired is returned when a value sealed for an owner is
// opened without naming one, or with a SecretBox that cannot bind.
var ErrSecretBindingRequired = errors.New("auth: the sealed value is bound to its owner")

// SecretBinding names the owner of a sealed value. A value sealed for one
// binding does not open under another.
type SecretBinding struct {
	// Purpose is what the value is, one of the Purpose constants.
	Purpose string
	// PoolID is the user pool of the owner.
	PoolID string
	// UserID is the owner.
	UserID string
}

// BoundSecretBox is a KeyedSecretBox that authenticates additional data with the
// ciphertext. auth/totp implements it. With a box that does not, values are
// sealed unbound.
type BoundSecretBox interface {
	KeyedSecretBox

	// SealBound is Seal authenticating aad.
	SealBound(plain string, aad []byte) (string, error)

	// OpenBound is OpenVersion for a value SealBound wrote with the same aad.
	OpenBound(version int, sealed string, aad []byte) (string, error)
}

// TOTPSecretBinder seals a TOTP secret for one user, and opens nothing sealed
// for another. Type-asserted on *Service by callers.
type TOTPSecretBinder interface {
	// SealTOTPSecretFor is SealTOTPSecret bound to userID in the pool on ctx.
	SealTOTPSecretFor(ctx context.Context, userID, secret string) (string, error)
}

// aad is the length-prefixed encoding of the binding, so fields cannot be
// shifted into one another.
func (b SecretBinding) aad() []byte {
	var out []byte
	for _, field := range []string{sealDomain, sealSchemeBound, b.Purpose, b.PoolID, strings.ToLower(b.UserID)} {
		out = binary.BigEndian.AppendUint32(out, uint32(min(len(field), math.MaxUint32)))
		out = append(out, field...)
	}

	return out
}

// SealFor returns the stored form of secret bound to owner. Like Seal, an empty
// or already sealed secret comes back unchanged. A box that is not a
// BoundSecretBox seals unbound.
func (t *TOTPSealer) SealFor(owner SecretBinding, secret string) (string, error) {
	box, ok := t.box.(BoundSecretBox)
	if !ok || secret == "" || IsSealedTOTPSecret(secret) {
		return t.Seal(secret)
	}

	return sealBound(box, owner, secret)
}

// OpenFor returns the plain secret owner stored: a bound value must have been
// sealed for owner; an unbound or plain one, written before bindings existed, is
// read as Open reads it.
func (t *TOTPSealer) OpenFor(owner SecretBinding, stored string) (string, error) {
	version, sealed, bound := splitBoundSecret(stored)
	if !bound {
		return t.Open(stored)
	}
	box, ok := t.box.(BoundSecretBox)
	if !ok {
		return "", ErrSecretBindingRequired
	}
	plain, err := box.OpenBound(version, sealed, owner.aad())
	if err != nil {
		return "", fmt.Errorf("auth: open TOTP secret: %w", err)
	}

	return plain, nil
}

// ResealFor is Reseal moving stored to the bound form under the current key: it
// seals a plain secret, binds an unbound one and rotates an old key version.
// changed is false when there is nothing to do, and always for a box that cannot
// bind and already holds stored under its current version.
func (t *TOTPSealer) ResealFor(owner SecretBinding, stored string) (resealed string, changed bool, err error) {
	box, ok := t.box.(BoundSecretBox)
	if !ok {
		return t.Reseal(stored)
	}
	if stored == "" {
		return stored, false, nil
	}
	if version, _, bound := splitBoundSecret(stored); bound && version == t.currentVersion() {
		return stored, false, nil
	}
	plain, err := t.OpenFor(owner, stored)
	if err != nil {
		return "", false, err
	}
	resealed, err = sealBound(box, owner, plain)
	if err != nil {
		return "", false, err
	}

	return resealed, true, nil
}

// SealTOTPSecretFor implements TOTPSecretBinder. Without a SecretBox it returns
// secret unchanged.
func (s *Service) SealTOTPSecretFor(ctx context.Context, userID, secret string) (string, error) {
	if s.box == nil {
		return secret, nil
	}

	return NewTOTPSealer(s.box).SealFor(totpBinding(ctx, userID), secret)
}

// totpBinding is the owner of userID's TOTP secret in the pool on ctx.
func totpBinding(ctx context.Context, userID string) SecretBinding {
	return SecretBinding{Purpose: PurposeTOTPSecret, PoolID: scope.Pool(ctx), UserID: userID}
}

// sealBound writes the labeled form under the box's current version.
func sealBound(box BoundSecretBox, owner SecretBinding, plain string) (string, error) {
	sealed, err := box.SealBound(plain, owner.aad())
	if err != nil {
		return "", fmt.Errorf("auth: seal TOTP secret: %w", err)
	}

	return sealedSecretPrefix + strconv.Itoa(box.CurrentVersion()) + ":" + sealSchemeBound + ":" + sealed, nil
}

// splitBoundSecret parses "enc:v<N>:gcm-aad:<sealed>"; ok is false for any other
// value.
func splitBoundSecret(stored string) (version int, sealed string, ok bool) {
	if !IsSealedTOTPSecret(stored) {
		return 0, "", false
	}
	version, rest, err := splitSealedSecret(stored)
	if err != nil {
		return 0, "", false
	}
	sealed, ok = strings.CutPrefix(rest, sealSchemeBound+":")

	return version, sealed, ok
}
