package auth

import (
	"context"
	"sync"
)

// keyLock runs work that shares a key one holder at a time. The service uses it
// to serialize the password attempts of one address and client IP, so a burst of
// sign-ins with the right password is not mistaken for parallel guessing.
//
// It holds nothing for a key nobody is using: an entry lives from the first
// acquire until the last waiter releases it, so an attacker spraying distinct
// addresses only costs the entries that are in flight.
type keyLock struct {
	locks map[string]*keyLockEntry
	mu    sync.Mutex
}

// keyLockEntry is the permit of one key. ready has a slot per holder, so sending
// takes it and receiving returns it; refs counts the holders and the waiters, and
// the last one out deletes the entry.
type keyLockEntry struct {
	ready chan struct{}
	refs  int
}

// acquire waits until the key is free and returns the function that frees it.
// Callers must call it once, usually deferred. It reports the context's error
// when the caller gives up while waiting.
func (l *keyLock) acquire(ctx context.Context, key string) (func(), error) {
	e := l.entry(key)
	select {
	case e.ready <- struct{}{}:
		return func() {
			<-e.ready
			l.forget(key, e)
		}, nil
	case <-ctx.Done():
		l.forget(key, e)

		return nil, ctx.Err() //nolint:wrapcheck // the caller names the operation
	}
}

// entry returns the key's entry, creating it when this holder is the first.
func (l *keyLock) entry(key string) *keyLockEntry {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.locks == nil {
		l.locks = make(map[string]*keyLockEntry, 1)
	}
	e, ok := l.locks[key]
	if !ok {
		e = &keyLockEntry{ready: make(chan struct{}, 1)}
		l.locks[key] = e
	}
	e.refs++

	return e
}

// forget drops this holder's reference and deletes the entry when nobody else
// holds or waits for the key.
func (l *keyLock) forget(key string, e *keyLockEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()

	e.refs--
	if e.refs == 0 {
		delete(l.locks, key)
	}
}
