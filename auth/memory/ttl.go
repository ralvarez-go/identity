// Package memory holds in-process implementations of the auth ports: the
// fast-store adapters (pre-auth tokens, WebAuthn ceremonies, the permission
// cache) and the durable store ports (access and refresh tokens, one-time
// tokens, backup codes, roles, user roles, permissions and WebAuthn
// credentials), which the shared suite in auth/storetest runs against the
// Postgres adapter too.
//
// The fast stores are for a single replica, tests and local development: state
// is not shared between processes and is lost on restart, so a login that is
// mid second factor, or a WebAuthn ceremony in flight, does not survive one.
// Use the Valkey adapters in auth/valkey when more than one replica serves
// requests. The durable stores keep everything in process as well, so a
// restart forgets every session and RBAC grant; use auth/postgres to persist
// them.
package memory

import (
	"sync"
	"time"
)

// entry is a value with an absolute expiry.
type entry[T any] struct {
	expires time.Time
	value   T
}

// ttlMap is a mutex-guarded map whose entries expire. Expired entries are
// dropped on access; a janitor is unnecessary at this scale.
type ttlMap[T any] struct {
	items map[string]entry[T]
	now   func() time.Time
	mu    sync.Mutex
}

func newTTLMap[T any]() *ttlMap[T] {
	return &ttlMap[T]{items: make(map[string]entry[T]), now: time.Now}
}

func (m *ttlMap[T]) set(key string, value T, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.items[key] = entry[T]{value: value, expires: m.now().Add(ttl)}
}

func (m *ttlMap[T]) get(key string) (value T, ok bool) { //nolint:ireturn // a generic accessor over a typed map
	m.mu.Lock()
	defer m.mu.Unlock()

	e, ok := m.items[key]
	if !ok || !m.now().Before(e.expires) {
		delete(m.items, key)

		var zero T

		return zero, false
	}

	return e.value, true
}

// take returns and removes the entry atomically.
func (m *ttlMap[T]) take(key string) (value T, ok bool) { //nolint:ireturn // a generic accessor over a typed map
	m.mu.Lock()
	defer m.mu.Unlock()

	e, ok := m.items[key]
	delete(m.items, key)
	if !ok || !m.now().Before(e.expires) {
		var zero T

		return zero, false
	}

	return e.value, true
}

func (m *ttlMap[T]) delete(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.items, key)
}
