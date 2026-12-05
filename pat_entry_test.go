package identity

import (
	"context"
	"errors"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/user"
)

var errNotAMember = errors.New("test: not a member")

// membersOnly is an auth.EntryChecker admitting the listed users.
type membersOnly map[string]bool

func (m membersOnly) CanEnter(_ context.Context, userID, _, _ string) error {
	if m[userID] {
		return nil
	}

	return errNotAMember
}

func TestAuthenticatePATRunsTheEntryGate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		want    error
		members membersOnly
		name    string
		inApp   bool
	}{
		{name: "non-member on an application", inApp: true, members: membersOnly{}, want: auth.ErrNotMember},
		{name: "member on an application", inApp: true, members: membersOnly{ownerID: true}},
		{name: "no application on the context", members: membersOnly{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := newPATApp(newFakePATs(), user.StatusActive)
			created := issue(t, a, nil)
			a.cfg.AuthExtensions.Entry = tt.members

			ctx := context.Background()
			if tt.inApp {
				ctx = scope.WithApplication(ctx, "app-1", "shop")
			}

			_, err := a.AuthenticatePAT(ctx, created.Raw)
			if !matches(err, tt.want) {
				t.Errorf("AuthenticatePAT = %v, want %v", err, tt.want)
			}
		})
	}
}
