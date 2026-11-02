package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.ralvarez.dev/identity/v3"
	"go.ralvarez.dev/identity/v3/identitytest"
	"go.ralvarez.dev/identity/v3/user"
)

// recordingWriter is an EventWriter the test controls: it records what the use
// case appended, or refuses the append on demand.
type recordingWriter struct {
	err    error
	events []identity.Event
	mu     sync.Mutex
}

// Append records the events, or returns err.
func (w *recordingWriter) Append(_ context.Context, events ...identity.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.err != nil {
		return w.err
	}
	w.events = append(w.events, events...)

	return nil
}

// recorded returns a copy of what was appended.
func (w *recordingWriter) recorded() []identity.Event {
	w.mu.Lock()
	defer w.mu.Unlock()

	return append([]identity.Event(nil), w.events...)
}

// fail makes every later append fail.
func (w *recordingWriter) fail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.err = err
}

// TestEventsCommitAndRollBackWithTheStateChange proves, over Postgres, that the
// append runs in the use case's transaction: a committed registration leaves the
// user and the event; a failed append leaves neither.
func TestEventsCommitAndRollBackWithTheStateChange(t *testing.T) {
	t.Parallel()

	writer := &recordingWriter{}
	mp := identitytest.NewMultiPoolPostgresWithEvents(t, testPool, writer)
	ctx := mp.PoolContext(mp.P)
	suffix := time.Now().UnixNano()

	email := fmt.Sprintf("events-%d@example.test", suffix)
	if err := mp.Register(ctx, email, identitytest.DefaultPassword, "Event User"); err != nil {
		t.Fatalf("register: %v", err)
	}
	created, err := mp.FindUserByEmail(ctx, email)
	if err != nil {
		t.Fatalf("the committed registration left no user: %v", err)
	}

	recorded := writer.recorded()
	if len(recorded) != 1 {
		t.Fatalf("events = %d, want 1", len(recorded))
	}
	if recorded[0].Type != identity.EventUserRegistered {
		t.Errorf("type = %q, want %q", recorded[0].Type, identity.EventUserRegistered)
	}
	if recorded[0].AggregateID != created.ID {
		t.Errorf("aggregate = %q, want the user id %q", recorded[0].AggregateID, created.ID)
	}
	var payload struct {
		UserID string `json:"user_id"`
		PoolID string `json:"pool_id"`
	}
	if err := json.Unmarshal(recorded[0].Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.UserID != created.ID || payload.PoolID != mp.P.ID {
		t.Errorf("payload = %+v, want the user and pool P", payload)
	}

	// The append fails, so the transaction rolls back and the account does not
	// exist: an event and its state change commit together or not at all.
	writer.fail(errors.New("outbox down"))
	rolledBack := fmt.Sprintf("rollback-%d@example.test", suffix)
	if err := mp.Register(ctx, rolledBack, identitytest.DefaultPassword, "Rollback"); err == nil {
		t.Fatal("register succeeded with a failing append")
	}
	if _, err := mp.FindUserByEmail(ctx, rolledBack); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("the rolled-back registration left a user: %v", err)
	}
}
