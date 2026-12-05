package identity

import (
	"context"
	"errors"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

// requestChange starts an email change for userID and returns its token.
func requestChange(t *testing.T, k *flowKit, userID, addr string) string {
	t.Helper()
	if err := k.app.requestEmailChange(context.Background(), userID, addr); err != nil {
		t.Fatalf("request email change: %v", err)
	}

	return unusedToken(t, k, auth.OTTEmailChange)
}

// unusedToken returns the unused token of kind the fake authenticator holds.
func unusedToken(t *testing.T, k *flowKit, kind auth.OTTKind) string {
	t.Helper()
	k.authn.mu.Lock()
	defer k.authn.mu.Unlock()
	for raw, tok := range k.authn.otts {
		if tok.kind == kind && !tok.used {
			return raw
		}
	}
	t.Fatalf("no unused %s token", kind)

	return ""
}

// assertEmail checks the live address of userID.
func assertEmail(t *testing.T, k *flowKit, userID, want string) {
	t.Helper()
	u, err := k.users.GetByID(context.Background(), userID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if u.Email.String() != want {
		t.Errorf("email = %q, want %q", u.Email.String(), want)
	}
}

func TestConfirmEmailChangeRefusesAnotherAddress(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	u := k.seedUser(t, "old@example.com", user.StatusActive)
	token := requestChange(t, k, u.ID, "mine@example.com")

	// A concurrent request records another address after the token was issued.
	if err := k.users.RequestEmailChange(context.Background(), u.ID, "victim@example.com"); err != nil {
		t.Fatalf("record pending: %v", err)
	}

	if err := k.app.ConfirmEmailChange(context.Background(), token); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("ConfirmEmailChange = %v, want auth.ErrTokenInvalid", err)
	}
	assertEmail(t, k, u.ID, "old@example.com")
}

func TestConfirmEmailChangeConfirmsItsOwnAddress(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	u := k.seedUser(t, "old@example.com", user.StatusActive)
	token := requestChange(t, k, u.ID, "new@example.com")

	if err := k.app.ConfirmEmailChange(context.Background(), token); err != nil {
		t.Fatalf("ConfirmEmailChange: %v", err)
	}
	assertEmail(t, k, u.ID, "new@example.com")
}

func TestPasswordChangeAndResetCancelAPendingEmailChange(t *testing.T) {
	t.Parallel()

	tests := []struct {
		act  func(t *testing.T, k *flowKit, userID string) error
		name string
	}{
		{name: "reset", act: func(t *testing.T, k *flowKit, userID string) error {
			t.Helper()
			raw, err := k.authn.IssueOTT(context.Background(), userID, auth.OTTPasswordReset, 0)
			if err != nil {
				return err
			}

			return k.app.ResetPassword(context.Background(), raw, "a-new-password")
		}},
		{name: "change", act: func(t *testing.T, k *flowKit, userID string) error {
			t.Helper()

			return k.app.ChangePassword(context.Background(), userID, "password1", "a-new-password", "")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			k := newFlowKit(Config{})
			u := k.seedUser(t, "old@example.com", user.StatusActive)
			token := requestChange(t, k, u.ID, "hijacker@example.com")
			if _, err := k.authn.IssueOTT(context.Background(), u.ID, auth.OTTMagicLink, 0); err != nil {
				t.Fatalf("issue magic link: %v", err)
			}

			if err := tt.act(t, k, u.ID); err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}

			got, err := k.users.GetByID(context.Background(), u.ID)
			if err != nil {
				t.Fatalf("get user: %v", err)
			}
			if got.PendingEmail != nil {
				t.Errorf("pending email = %q, want none", *got.PendingEmail)
			}
			if err = k.app.ConfirmEmailChange(context.Background(), token); err == nil {
				t.Error("the pending change's token still confirms")
			}
			for raw, tok := range k.authn.otts {
				if tok.kind == auth.OTTMagicLink && !tok.used {
					t.Errorf("magic link %q is still usable", raw)
				}
			}
		})
	}
}
