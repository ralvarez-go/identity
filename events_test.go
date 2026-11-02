package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"go.ralvarez.dev/outbox/memory"

	"go.ralvarez.dev/identity/v3"
	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/identitytest"
)

// outboxEvent is the part of an outbox event these tests read.
type outboxEvent struct {
	Type        string
	AggregateID string
	Payload     []byte
}

// failingWriter refuses every append.
type failingWriter struct{}

func (failingWriter) Append(context.Context, ...identity.Event) error {
	return errors.New("outbox down")
}

// pendingEvents reads what the in-memory outbox holds: an unpublished event is
// exactly one the use case appended and committed.
func pendingEvents(t *testing.T, store *memory.Store) []outboxEvent {
	t.Helper()

	events, err := store.Claim(t.Context(), time.Now(), 100, time.Minute)
	if err != nil {
		t.Fatalf("claim events: %v", err)
	}
	out := make([]outboxEvent, 0, len(events))
	for _, event := range events {
		out = append(out, outboxEvent{Type: event.Type, AggregateID: event.AggregateID, Payload: event.Payload})
	}

	return out
}

func TestRegisterAppendsUserRegistered(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t, identitytest.WithOutboxEvents())

	require := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("register: %v", err)
		}
	}
	require(t, svc.Register(t.Context(), "new@example.test", identitytest.DefaultPassword, "New User"))

	events := pendingEvents(t, svc.Outbox)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	if events[0].Type != identity.EventUserRegistered {
		t.Errorf("type = %q, want %q", events[0].Type, identity.EventUserRegistered)
	}
	if events[0].AggregateID == "" {
		t.Error("aggregate id is empty")
	}

	var payload struct {
		UserID string `json:"user_id"`
		PoolID string `json:"pool_id"`
		Email  string `json:"email"`
		Name   string `json:"name"`
	}
	if err := json.Unmarshal(events[0].Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.UserID != events[0].AggregateID {
		t.Errorf("payload user_id = %q, want the aggregate id", payload.UserID)
	}
	if payload.PoolID == "" {
		t.Error("payload pool_id is empty")
	}
	if payload.Email != "" || payload.Name != "" {
		t.Error("payload carries the address or the name; ids only")
	}
}

func TestDeleteAccountAppendsUserDeleted(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t, identitytest.WithOutboxEvents())
	u := svc.CreateUser(t, "erase@example.test")

	err := svc.DeleteAccountFresh(t.Context(), auth.Claims{UserID: u.ID, AuthTime: time.Now()})
	if err != nil {
		t.Fatalf("delete account: %v", err)
	}

	events := pendingEvents(t, svc.Outbox)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	if events[0].Type != identity.EventUserDeleted {
		t.Errorf("type = %q, want %q", events[0].Type, identity.EventUserDeleted)
	}
	var payload struct {
		ByAdmin bool `json:"by_admin"`
	}
	if err := json.Unmarshal(events[0].Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.ByAdmin {
		t.Error("by_admin set for a self-deletion")
	}
}

func TestAdminDeleteAppendsByAdmin(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t, identitytest.WithOutboxEvents())
	u := svc.CreateUser(t, "admin-erase@example.test")

	if err := svc.AdminDeleteUser(t.Context(), u.ID); err != nil {
		t.Fatalf("admin delete: %v", err)
	}

	events := pendingEvents(t, svc.Outbox)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	var payload struct {
		ByAdmin bool `json:"by_admin"`
	}
	if err := json.Unmarshal(events[0].Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !payload.ByAdmin {
		t.Error("by_admin not set for an administrator's deletion")
	}
}

func TestEventsNeedATransactor(t *testing.T) {
	t.Parallel()

	_, err := identity.New(identity.Deps{}, identity.WithEvents(failingWriter{}))
	if !errors.Is(err, identity.ErrEventsNeedTransactor) {
		t.Fatalf("New = %v, want ErrEventsNeedTransactor", err)
	}
}

func TestAFailedAppendFailsTheUseCase(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t,
		identitytest.WithTransactor(memory.New()),
		identitytest.WithOptions(identity.WithEvents(failingWriter{})),
	)

	err := svc.Register(t.Context(), "fail@example.test", identitytest.DefaultPassword, "Fail")
	if err == nil {
		t.Fatal("register succeeded with a failing writer")
	}
}

func TestNoWriterAnnouncesNothing(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t)

	if err := svc.Register(t.Context(), "quiet@example.test", identitytest.DefaultPassword, "Quiet"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if svc.Outbox != nil {
		t.Error("outbox wired without WithOutboxEvents")
	}
}
