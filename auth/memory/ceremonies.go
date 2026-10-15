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

// TakeCeremony implements auth.CeremonyStore: it returns and deletes the
// ceremony, so one ceremony can be finished once.
func (c *Ceremonies) TakeCeremony(_ context.Context, id string) (userID string, state []byte, ok bool, err error) {
	got, ok := c.items.take(id)
	if !ok {
		return "", nil, false, nil
	}

	return got.userID, got.state, true, nil
}
