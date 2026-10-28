package identity_test

import (
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/user"
)

func TestListUsersFiltered_ByStatusAndElapsedSuspension(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	active := svc.CreateUser(t, "active@example.com")
	suspended := svc.CreateUser(t, "suspended@example.com")
	if err := svc.SuspendAccount(ctx, suspended.ID); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := svc.Users.SetSuspension(
		ctx, suspended.ID, user.Suspension{Until: &past, Reason: "elapsed"}, time.Now(),
	); err != nil {
		t.Fatal(err)
	}

	ids := func(filter user.ListFilter) map[string]bool {
		t.Helper()
		found, err := svc.ListUsersFiltered(ctx, filter, 0, user.Cursor{})
		if err != nil {
			t.Fatalf("ListUsersFiltered(%+v): %v", filter, err)
		}
		out := map[string]bool{}
		for _, u := range found {
			out[u.ID] = true
		}
		return out
	}

	if got := ids(user.ListFilter{}); len(got) != 2 || !got[active.ID] || !got[suspended.ID] {
		t.Errorf("no filter = %v, want both users", got)
	}
	if got := ids(user.ListFilter{Status: user.StatusActive}); len(got) != 1 || !got[active.ID] {
		t.Errorf("active = %v, want only the active user", got)
	}
	if got := ids(user.ListFilter{Status: user.StatusSuspended}); len(got) != 1 || !got[suspended.ID] {
		t.Errorf("suspended = %v, want only the suspended user", got)
	}
	if got := ids(user.ListFilter{ExpiredSuspensions: true}); len(got) != 1 || !got[suspended.ID] {
		t.Errorf("expired = %v, want the account whose end has passed", got)
	}
}
