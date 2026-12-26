package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"go.ralva.dev/identity/v3/scope"
)

// Ceremony kinds bound into the signature so a login ceremony cannot be
// replayed as a registration one.
const (
	ceremonyKindRegister = "wa-reg"
	ceremonyKindLogin    = "wa-login"
)

// ceremonyVersionLen is the size of the key version a versioned signature
// starts with. A signature without it is a bare HMAC-SHA256 of
// ceremonyMACLen bytes, signed with Config.CeremonySigningKey; the two lengths
// tell them apart, so the version rides in Signature and the ceremony types
// do not change. Both are the first scheme, HMAC-SHA256, which names itself by
// carrying no label (ADR 0012); a later scheme must carry one, and any other
// length is refused.
const (
	ceremonyVersionLen = 4
	ceremonyMACLen     = sha256.Size
)

// WebAuthnEnrollerFor is implemented by *Service. It adds the user-bound
// finish step to WebAuthnEnroller without changing that interface, so existing
// implementations keep compiling; callers type-assert.
type WebAuthnEnrollerFor interface {
	// FinishWebAuthnRegistrationFor is FinishWebAuthnRegistration requiring the
	// ceremony to belong to userID (ErrCeremonyUserMismatch otherwise).
	FinishWebAuthnRegistrationFor(
		ctx context.Context,
		userID string,
		ceremony RegistrationCeremony,
		attestationResponse []byte,
	) error
}

// WebAuthnAuthenticatorFor is implemented by *Service. It adds the user-bound
// finish step to WebAuthnAuthenticator; see WebAuthnEnrollerFor.
type WebAuthnAuthenticatorFor interface {
	// FinishWebAuthnLoginFor is FinishWebAuthnLogin requiring the ceremony to
	// belong to expectedUserID when it is non-empty.
	FinishWebAuthnLoginFor(
		ctx context.Context,
		expectedUserID string,
		ceremony LoginCeremony,
		assertionResponse []byte,
		device DeviceInfo,
	) (Result, error)
}

// Validate reports configuration problems that would otherwise surface only at
// first use. Call it once at startup, after WithExtensions. It returns a join
// of: ErrCeremonyStoreRequired when Config.RequireCeremonyStore is set with
// WebAuthn enabled but no CeremonyStore; and ErrKeyTooShort for a
// Config.BackupCodePepper or Config.CeremonySigningKey under MinSecretKeyBytes.
func (s *Service) Validate() error {
	var errs []error
	if s.webauthn != nil && s.cfg.RequireCeremonyStore && s.ceremonies == nil {
		errs = append(errs, ErrCeremonyStoreRequired)
	}
	if err := s.checkBackupPepper(); err != nil {
		errs = append(errs, err)
	}
	if err := s.checkSigningKey(); err != nil {
		errs = append(errs, err)
	}
	if err := s.checkStepUpConfig(); err != nil {
		errs = append(errs, err)
	}
	if err := s.checkImpersonationTTL(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("auth: validate: %w", errors.Join(errs...))
}

// checkCeremonyConfig is the fail-closed gate run by every WebAuthn Begin* and
// Finish*.
func (s *Service) checkCeremonyConfig() error {
	if s.cfg.RequireCeremonyStore && s.ceremonies == nil {
		return ErrCeremonyStoreRequired
	}
	if s.ceremonies == nil {
		return s.checkSigningKey()
	}
	return nil
}

func (s *Service) checkSigningKey() error {
	if n := len(s.cfg.CeremonySigningKey); n > 0 && n < MinSecretKeyBytes {
		return fmt.Errorf("%w: Config.CeremonySigningKey", ErrKeyTooShort)
	}
	for version, key := range s.cfg.CeremonySigningKeys {
		if version < 1 {
			return fmt.Errorf("%w: Config.CeremonySigningKeys version %d", ErrUnknownKeyVersion, version)
		}
		if len(key) < MinSecretKeyBytes {
			return fmt.Errorf("%w: Config.CeremonySigningKeys version %d", ErrKeyTooShort, version)
		}
	}
	if len(s.cfg.CeremonySigningKeys) > 0 {
		if _, ok := s.cfg.CeremonySigningKeys[s.cfg.CeremonySigningKeyVersion]; !ok {
			return fmt.Errorf(
				"%w: Config.CeremonySigningKeyVersion %d",
				ErrUnknownKeyVersion,
				s.cfg.CeremonySigningKeyVersion,
			)
		}
	}
	return nil
}

// ceremonySigningActive reports whether caller-held ceremonies are signed.
func (s *Service) ceremonySigningActive() bool {
	if s.ceremonies != nil {
		return false
	}
	return len(s.cfg.CeremonySigningKey) >= MinSecretKeyBytes || s.currentCeremonyKey() != nil
}

// currentCeremonyKey is the keyring key new ceremonies are signed with, or nil
// when no keyring is configured (or it names no usable current key).
func (s *Service) currentCeremonyKey() []byte {
	if key := s.cfg.CeremonySigningKeys[s.cfg.CeremonySigningKeyVersion]; len(key) >= MinSecretKeyBytes {
		return key
	}
	return nil
}

func (s *Service) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// ceremonyExpiry is the signed expiry, truncated to whole seconds (the
// resolution the signature covers).
func (s *Service) ceremonyExpiry() time.Time {
	return time.Unix(s.now().Add(s.cfg.CeremonyTTL).Unix(), 0)
}

// signCeremony signs with the current key: the keyring's current version when
// one is configured, else Config.CeremonySigningKey. A keyring signature is
// version (4 bytes, big endian) followed by the MAC, and the MAC covers the
// version too. The MAC also covers the pool and application on ctx, so the
// signature verifies only in the scope the ceremony was begun in.
func (s *Service) signCeremony(ctx context.Context, kind, userID string, state []byte, expiresAt time.Time) []byte {
	if key := s.currentCeremonyKey(); key != nil {
		//nolint:gosec // config validation rejects versions outside [1, math.MaxInt32]
		version := uint32(max(s.cfg.CeremonySigningKeyVersion, 0))
		prefix := binary.BigEndian.AppendUint32(nil, version)
		return append(prefix, ceremonyMAC(ctx, key, prefix, kind, userID, state, expiresAt)...)
	}
	return ceremonyMAC(ctx, s.cfg.CeremonySigningKey, nil, kind, userID, state, expiresAt)
}

// ceremonyMAC is HMAC-SHA256 over the length-prefixed version (only for a
// versioned signature), kind, user, state, expiry, pool and application, so
// fields cannot be shifted into one another.
func ceremonyMAC(
	ctx context.Context, key, version []byte, kind, userID string, state []byte, expiresAt time.Time,
) []byte {
	mac := hmac.New(sha256.New, key)
	writeField := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		mac.Write(n[:])
		mac.Write(b)
	}
	if version != nil {
		writeField(version)
	}
	writeField([]byte(kind))
	writeField([]byte(userID))
	writeField(state)
	var exp [8]byte
	//nolint:gosec // big-endian two's-complement encoding of Unix timestamp
	binary.BigEndian.PutUint64(exp[:], uint64(expiresAt.Unix()))
	writeField(exp[:])
	writeField([]byte(scope.Pool(ctx)))
	writeField([]byte(scope.ApplicationID(ctx)))
	return mac.Sum(nil)
}

// ceremonyKeyFor picks the key and the signed version prefix a signature names:
// the keyring key for a versioned signature, Config.CeremonySigningKey for a
// bare one. ok is false for an unknown version or a missing key.
func (s *Service) ceremonyKeyFor(sig []byte) (key, version, mac []byte, ok bool) {
	switch len(sig) {
	case ceremonyMACLen:
		key = s.cfg.CeremonySigningKey
		return key, nil, sig, len(key) >= MinSecretKeyBytes
	case ceremonyVersionLen + ceremonyMACLen:
		version, mac = sig[:ceremonyVersionLen], sig[ceremonyVersionLen:]
		n := binary.BigEndian.Uint32(version)
		if n > math.MaxInt32 {
			return nil, nil, nil, false
		}
		key = s.cfg.CeremonySigningKeys[int(n)]
		return key, version, mac, len(key) >= MinSecretKeyBytes
	}
	return nil, nil, nil, false
}

// verifyCeremony checks signature and expiry of caller-held ceremony state,
// with the key the signature names, in the scope on ctx.
func (s *Service) verifyCeremony(
	ctx context.Context, kind, userID string, state []byte, expiresAt time.Time, sig []byte,
) error {
	key, version, got, ok := s.ceremonyKeyFor(sig)
	if !ok {
		return errCeremonyTampered("unknown signing key")
	}
	if !hmac.Equal(got, ceremonyMAC(ctx, key, version, kind, userID, state, expiresAt)) {
		return errCeremonyTampered("bad signature")
	}
	if s.now().Unix() > expiresAt.Unix() {
		return errCeremonyTampered("expired")
	}
	return nil
}

func errCeremonyTampered(why string) error {
	return fmt.Errorf("%w: %s: %w", ErrCeremonyTampered, why, ErrWebAuthnVerificationFailed)
}

func errCeremonyUserMismatch() error {
	return fmt.Errorf("%w: %w", ErrCeremonyUserMismatch, ErrWebAuthnVerificationFailed)
}
