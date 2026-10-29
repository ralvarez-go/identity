package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

func TestAudit_RecordsAndListsNewestFirst(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)

	events := []auth.AuditEvent{
		{Action: "auth.login", Outcome: auth.AuditFailure, IP: "203.0.113.9", UserAgent: "curl/8",
			RequestID: "req-1", Detail: map[string]any{"email": "a@example.com"}},
		{ActorID: "user-1", Action: "auth.login", Outcome: auth.AuditSuccess, IP: "203.0.113.9"},
		{ActorID: "user-1", Action: "admin.user.create", TargetID: "user-2", Outcome: auth.AuditSuccess,
			Detail: map[string]any{"role": "member"}},
	}
	for _, e := range events {
		if err := store.RecordAudit(ctx, e); err != nil {
			t.Fatalf("RecordAudit(%s): %v", e.Action, err)
		}
	}

	got, err := store.ListAudit(ctx, auth.AuditFilter{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("listed %d events, want 3", len(got))
	}
	if got[0].Action != "admin.user.create" || got[2].Action != "auth.login" || got[2].Outcome != auth.AuditFailure {
		t.Errorf("order = %q, %q, %q; want newest first", got[0].Action, got[1].Action, got[2].Action)
	}
	if got[2].Detail["email"] != "a@example.com" || got[2].RequestID != "req-1" || got[2].UserAgent != "curl/8" {
		t.Errorf("a stored event lost fields: %+v", got[2])
	}
	if got[0].TargetID != "user-2" || got[0].Detail["role"] != "member" || got[0].ID == "" ||
		got[0].OccurredAt.IsZero() {
		t.Errorf("a stored event lost fields: %+v", got[0])
	}
}

func TestAudit_FiltersAndPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, _ := newTestStore(t)

	for range 5 {
		if err := store.RecordAudit(
			ctx,
			auth.AuditEvent{ActorID: "u1", Action: "auth.login", Outcome: auth.AuditSuccess},
		); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RecordAudit(
		ctx,
		auth.AuditEvent{ActorID: "u2", Action: "auth.logout", Outcome: auth.AuditSuccess},
	); err != nil {
		t.Fatal(err)
	}

	byAction, err := store.ListAudit(ctx, auth.AuditFilter{Action: "auth.logout"})
	if err != nil || len(byAction) != 1 || byAction[0].ActorID != "u2" {
		t.Fatalf("by action = %+v, %v", byAction, err)
	}
	byActor, err := store.ListAudit(ctx, auth.AuditFilter{ActorID: "u1"})
	if err != nil || len(byActor) != 5 {
		t.Fatalf("by actor = %d events, %v; want 5", len(byActor), err)
	}

	// Two events a page, walked with the cursor: every event exactly once.
	seen := map[string]bool{}
	f := auth.AuditFilter{Limit: 2}
	for range 10 {
		got, err := store.ListAudit(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			break
		}
		for _, e := range got {
			if seen[e.ID] {
				t.Fatalf("event %s listed twice", e.ID)
			}
			seen[e.ID] = true
		}
		last := got[len(got)-1]
		f.BeforeAt, f.BeforeID = last.OccurredAt, last.ID
	}
	if len(seen) != 6 {
		t.Errorf("paging reached %d events, want 6", len(seen))
	}
}

func TestAudit_PruneDropsOnlyOldEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, tx := newTestStore(t)

	for _, a := range []string{"old", "new"} {
		if err := store.RecordAudit(ctx, auth.AuditEvent{Action: a, Outcome: auth.AuditSuccess}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE audit_events SET occurred_at = now() - interval '400 days' WHERE action = 'old'`,
	); err != nil {
		t.Fatal(err)
	}

	n, err := store.PruneAudit(ctx, time.Now().Add(-365*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("PruneAudit = %d, %v; want 1", n, err)
	}
	left, err := store.ListAudit(ctx, auth.AuditFilter{})
	if err != nil || len(left) != 1 || left[0].Action != "new" {
		t.Errorf("left = %+v, %v; want only the new event", left, err)
	}
}

func TestAudit_RefusesAnUnknownOutcome(t *testing.T) {
	t.Parallel()
	store, _ := newTestStore(t)

	if err := store.RecordAudit(context.Background(), auth.AuditEvent{Action: "x", Outcome: "meh"}); err == nil {
		t.Error("an outcome outside the enumeration was stored")
	}
}

func TestAudit_ListsOnlyTheContextsPool(t *testing.T) {
	t.Parallel()
	store, _ := newTestStore(t)
	a := scope.WithPool(context.Background(), uuid.New().String())
	b := scope.WithPool(context.Background(), uuid.New().String())

	if err := store.RecordAudit(a, auth.AuditEvent{Action: "auth.login", Outcome: auth.AuditSuccess}); err != nil {
		t.Fatalf("RecordAudit in pool a: %v", err)
	}
	if err := store.RecordAudit(b, auth.AuditEvent{
		Action: "auth.login", Outcome: auth.AuditFailure, Detail: map[string]any{"email": "b@example.com"},
	}); err != nil {
		t.Fatalf("RecordAudit in pool b: %v", err)
	}

	got, err := store.ListAudit(a, auth.AuditFilter{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(got) != 1 || got[0].Outcome != auth.AuditSuccess {
		t.Errorf("pool a sees %+v, want only its own success event", got)
	}
	if got, _ := store.ListAudit(
		scope.WithPool(context.Background(), uuid.New().String()),
		auth.AuditFilter{},
	); len(
		got,
	) != 0 {
		t.Errorf("an unrelated pool sees %d events, want 0", len(got))
	}
}

func TestAudit_JoinsATransactionCarriedByTheContext(t *testing.T) {
	t.Parallel()
	store := NewStore(testPool)
	tr := pgkit.NewTransactor(testPool)
	ctx := scope.WithPool(context.Background(), uuid.New().String())
	boom := errors.New("boom")

	err := tr.WithinTx(ctx, func(ctx context.Context) error {
		if err := store.RecordAudit(
			ctx,
			auth.AuditEvent{Action: "auth.login", Outcome: auth.AuditSuccess},
		); err != nil {
			return err
		}

		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("WithinTx = %v, want boom", err)
	}
	if got, _ := store.ListAudit(ctx, auth.AuditFilter{}); len(got) != 0 {
		t.Fatalf("a rolled-back transaction left %d events", len(got))
	}

	if err := tr.WithinTx(ctx, func(ctx context.Context) error {
		return store.RecordAudit(ctx, auth.AuditEvent{Action: "auth.login", Outcome: auth.AuditSuccess})
	}); err != nil {
		t.Fatalf("WithinTx commit: %v", err)
	}
	if got, _ := store.ListAudit(ctx, auth.AuditFilter{}); len(got) != 1 {
		t.Errorf("a committed transaction left %d events, want 1", len(got))
	}
}
