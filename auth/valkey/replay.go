package valkey

import (
	"context"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"
)

const (
	totpUsedKeyPrefix = "totpused:"

	// DefaultTOTPReplayTTL outlives a TOTP code's validity: one 30 s step plus
	// the +/-1 step skew window the adapter accepts.
	DefaultTOTPReplayTTL = 90 * time.Second
)

// TOTPReplay implements auth.TOTPReplayGuard: each (user, code) pair can be
// claimed once per TTL via SET NX.
type TOTPReplay struct {
	client valkey.Client
	ttl    time.Duration
}

// NewTOTPReplay constructs a TOTPReplay. ttl <= 0 selects DefaultTOTPReplayTTL.
func NewTOTPReplay(client valkey.Client, ttl time.Duration) *TOTPReplay {
	return &TOTPReplay{client: client, ttl: positiveTTL(ttl, DefaultTOTPReplayTTL)}
}

// ClaimTOTPCode returns claimed=true the first time userID presents code
// within the TTL and false afterwards.
func (r *TOTPReplay) ClaimTOTPCode(ctx context.Context, userID, code string) (bool, error) {
	cmd := r.client.B().Set().
		Key(totpUsedKeyPrefix + userID + ":" + code).
		Value("1").
		Nx().
		Ex(r.ttl).
		Build()
	err := r.client.Do(ctx, cmd).Error()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return false, nil // key already existed
		}
		return false, fmt.Errorf("valkey: claim totp code: %w", err)
	}
	return true, nil
}
