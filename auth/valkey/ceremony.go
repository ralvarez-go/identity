package valkey

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"

	"github.com/ralvarezdev/identity/v2/auth"
)

const ceremonyKeyPrefix = "ceremony:"

// Ceremonies implements auth.CeremonyStore: ceremonies are stored with a TTL
// and consumed atomically with GETDEL, making each usable exactly once.
type Ceremonies struct {
	client valkey.Client
}

type ceremonyRecord struct {
	UserID string `json:"u"`
	State  []byte `json:"s"`
}

// NewCeremonies constructs a Ceremonies store.
func NewCeremonies(client valkey.Client) *Ceremonies {
	return &Ceremonies{client: client}
}

// SaveCeremony implements auth.CeremonyStore. ttl <= 0 selects
// auth.DefaultCeremonyTTL.
func (c *Ceremonies) SaveCeremony(ctx context.Context, id, userID string, state []byte, ttl time.Duration) error {
	data, err := json.Marshal(ceremonyRecord{UserID: userID, State: state})
	if err != nil {
		return fmt.Errorf("valkey: marshal ceremony: %w", err)
	}
	cmd := c.client.B().Set().
		Key(ceremonyKeyPrefix + id).
		Value(string(data)).
		Ex(positiveTTL(ttl, auth.DefaultCeremonyTTL)).
		Build()
	if err = c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: save ceremony: %w", err)
	}
	return nil
}

// TakeCeremony implements auth.CeremonyStore.
func (c *Ceremonies) TakeCeremony(ctx context.Context, id string) (userID string, state []byte, ok bool, _ error) {
	data, err := c.client.Do(ctx, c.client.B().Getdel().Key(ceremonyKeyPrefix+id).Build()).AsBytes()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return "", nil, false, nil
		}
		return "", nil, false, fmt.Errorf("valkey: take ceremony: %w", err)
	}
	var rec ceremonyRecord
	if err = json.Unmarshal(data, &rec); err != nil {
		return "", nil, false, fmt.Errorf("valkey: unmarshal ceremony: %w", err)
	}
	return rec.UserID, rec.State, true, nil
}
