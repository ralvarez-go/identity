package valkey

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"

	"github.com/ralvarezdev/identity/v2/auth"
)

// Ceremonies implements auth.CeremonyStore: ceremonies are stored with a TTL
// and consumed atomically with GETDEL, making each usable exactly once.
type Ceremonies struct {
	client valkey.Client
}

type ceremonyRecord struct {
	UserID string `json:"u"`
	PoolID string `json:"p,omitempty"`
	AppID  string `json:"a,omitempty"`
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
		Key(ceremonyKey(id)).
		Value(string(data)).
		Ex(positiveTTL(ttl, auth.DefaultCeremonyTTL)).
		Build()
	if err = c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: save ceremony: %w", err)
	}
	return nil
}

// SaveCeremonyScoped implements auth.ScopedCeremonyStore.
func (c *Ceremonies) SaveCeremonyScoped(
	ctx context.Context, id, userID, poolID, appID string, state []byte, ttl time.Duration,
) error {
	data, err := json.Marshal(ceremonyRecord{UserID: userID, PoolID: poolID, AppID: appID, State: state})
	if err != nil {
		return fmt.Errorf("valkey: marshal ceremony: %w", err)
	}
	cmd := c.client.B().Set().
		Key(ceremonyKey(id)).
		Value(string(data)).
		Ex(positiveTTL(ttl, auth.DefaultCeremonyTTL)).
		Build()
	if err = c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: save ceremony: %w", err)
	}

	return nil
}

// TakeCeremonyScoped implements auth.ScopedCeremonyStore.
//
//nolint:gocritic // the store round-trips the ceremony's scope by design
func (c *Ceremonies) TakeCeremonyScoped(
	ctx context.Context, id string,
) (userID, poolID, appID string, state []byte, ok bool, err error) {
	data, err := c.client.Do(ctx, c.client.B().Getdel().Key(ceremonyKey(id)).Build()).AsBytes()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return "", "", "", nil, false, nil
		}

		return "", "", "", nil, false, fmt.Errorf("valkey: take ceremony: %w", err)
	}
	var rec ceremonyRecord
	if err = json.Unmarshal(data, &rec); err != nil {
		return "", "", "", nil, false, fmt.Errorf("valkey: unmarshal ceremony: %w", err)
	}

	return rec.UserID, rec.PoolID, rec.AppID, rec.State, true, nil
}

// TakeCeremony implements auth.CeremonyStore.
func (c *Ceremonies) TakeCeremony(ctx context.Context, id string) (userID string, state []byte, ok bool, _ error) {
	data, err := c.client.Do(ctx, c.client.B().Getdel().Key(ceremonyKey(id)).Build()).AsBytes()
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
