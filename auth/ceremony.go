package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Ceremony kinds bound into the signature so a login ceremony cannot be
// replayed as a registration one.
const (
	ceremonyKindRegister = "wa-reg"
	ceremonyKindLogin    = "wa-login"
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
	) (AuthResult, error)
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
	return nil
}

// ceremonySigningActive reports whether caller-held ceremonies are signed.
func (s *Service) ceremonySigningActive() bool {
	return s.ceremonies == nil && len(s.cfg.CeremonySigningKey) >= MinSecretKeyBytes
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

// signCeremony returns HMAC-SHA256 over the length-prefixed kind, user, state
// and expiry, so fields cannot be shifted into one another.
func (s *Service) signCeremony(kind, userID string, state []byte, expiresAt time.Time) []byte {
	mac := hmac.New(sha256.New, s.cfg.CeremonySigningKey)
	writeField := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		mac.Write(n[:])
		mac.Write(b)
	}
	writeField([]byte(kind))
	writeField([]byte(userID))
	writeField(state)
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(expiresAt.Unix()))
	writeField(exp[:])
	return mac.Sum(nil)
}

// verifyCeremony checks signature and expiry of caller-held ceremony state.
func (s *Service) verifyCeremony(kind, userID string, state []byte, expiresAt time.Time, sig []byte) error {
	want := s.signCeremony(kind, userID, state, expiresAt)
	if len(sig) == 0 || !hmac.Equal(sig, want) {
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
