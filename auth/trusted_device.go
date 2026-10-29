package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// DefaultTrustedDeviceTTL is how long a remembered device skips the second
// factor: 30 days. Config.TrustedDeviceTTL changes it; a negative value
// disables the feature.
const DefaultTrustedDeviceTTL = 30 * 24 * time.Hour

// trustedDeviceTokenBytes is the entropy of a trusted-device token: 256 bits,
// the same as a refresh token.
const trustedDeviceTokenBytes = 32

// TrustedDevice is a browser a user chose to remember: while it is current and
// not revoked, its owner skips the second factor. Only the hash of the token
// is stored; the raw value lives in the cookie.
type TrustedDevice struct {
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	ID         string
	UserID     string
	PoolID     string
	// AppID and Shared bind the remembered device to the application that
	// issued it and to the pool's sharing policy at that moment.
	AppID     string
	TokenHash string
	UserAgent string
	IP        string
	Shared    bool
}

// TrustedDeviceStore persists remembered devices. A consumer that does not
// enable them leaves the port nil and the service never asks for one.
type TrustedDeviceStore interface {
	// Save stores a new device. The caller sets ID, UserID, TokenHash,
	// CreatedAt and ExpiresAt.
	Save(ctx context.Context, device TrustedDevice) error
	// FindByTokenHash returns the device with that hash, ErrNotFound when there
	// is none (or it has been revoked or erased with its user).
	FindByTokenHash(ctx context.Context, tokenHash string) (TrustedDevice, error)
	// Revoke removes one device of userID; ErrNotFound when it belongs to
	// another user or does not exist.
	Revoke(ctx context.Context, userID, deviceID string) error
}

// TrustedDeviceLister is the optional extension a store implements to show a
// user the devices they have remembered.
type TrustedDeviceLister interface {
	ListTrustedDevices(ctx context.Context, userID string) ([]TrustedDevice, error)
}

// TrustedDeviceToucher is the optional extension a store implements to record
// when a remembered device was last used.
type TrustedDeviceToucher interface {
	TouchTrustedDevice(ctx context.Context, id string, now time.Time) error
}

// TrustedDeviceRevoker is the optional extension a store implements when it can
// remove every device of a user at once (password change, sign out everywhere).
type TrustedDeviceRevoker interface {
	RevokeAllTrustedDevices(ctx context.Context, userID string) error
}

// NewTrustedDeviceToken returns the raw token for a cookie and the hash to
// store. The raw value never reaches the database.
func NewTrustedDeviceToken() (raw, hash string) {
	b := make([]byte, trustedDeviceTokenBytes)
	if _, err := rand.Read(b); err != nil {
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	raw = base64.RawURLEncoding.EncodeToString(b)

	return raw, tokenhash.Sum(raw)
}
