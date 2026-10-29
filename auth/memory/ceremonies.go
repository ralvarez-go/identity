package memory

import (
	"context"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// Ceremonies implements auth.CeremonyStore.
var _ auth.CeremonyStore = (*Ceremonies)(nil)

// ceremony is a stored WebAuthn ceremony.
type ceremony struct {
	userID string
	poolID string
	appID  string
	state  []byte
}

// Ceremonies implements auth.CeremonyStore.
type Ceremonies struct {
	items *ttlMap[ceremony]
}

// NewCeremonies returns an empty store.
func NewCeremonies() *Ceremonies {
	return &Ceremonies{items: newTTLMap[ceremony]()}
}

// SaveCeremony implements auth.CeremonyStore.
func (c *Ceremonies) SaveCeremony(_ context.Context, id, userID string, state []byte, ttl time.Duration) error {
	c.items.set(id, ceremony{userID: userID, state: append([]byte(nil), state...)}, ttl)

	return nil
}

// SaveCeremonyScoped implements auth.ScopedCeremonyStore.
func (c *Ceremonies) SaveCeremonyScoped(
	_ context.Context, id, userID, poolID, appID string, state []byte, ttl time.Duration,
) error {
	c.items.set(id, ceremony{
		userID: userID, poolID: poolID, appID: appID, state: append([]byte(nil), state...),
	}, ttl)

	return nil
}

// TakeCeremony implements auth.CeremonyStore: it returns and deletes the
// ceremony, so one ceremony can be finished once.
func (c *Ceremonies) TakeCeremony(_ context.Context, id string) (userID string, state []byte, ok bool, err error) {
	got, ok := c.items.take(id)
	if !ok {
		return "", nil, false, nil
	}

	return got.userID, got.state, true, nil
}

// TakeCeremonyScoped implements auth.ScopedCeremonyStore.
//
//nolint:gocritic // the store round-trips the ceremony's scope by design
func (c *Ceremonies) TakeCeremonyScoped(
	_ context.Context, id string,
) (userID, poolID, appID string, state []byte, ok bool, err error) {
	got, ok := c.items.take(id)
	if !ok {
		return "", "", "", nil, false, nil
	}

	return got.userID, got.poolID, got.appID, got.state, true, nil
}
