package identity

import (
	"context"
	"testing"

	"github.com/ralvarezdev/email"

	"github.com/ralvarezdev/identity/v2/scope"
)

// scopedComposer builds links from the scoped application's code.
type scopedComposer struct{ DefaultEmailComposer }

func (scopedComposer) VerifyEmailFor(ctx context.Context, to email.Address, token string) email.Message {
	return email.Message{To: []email.Address{to}, Subject: "verify", Text: scope.ApplicationCode(ctx) + ":" + token}
}

func (scopedComposer) PasswordResetFor(ctx context.Context, to email.Address, token string) email.Message {
	return email.Message{To: []email.Address{to}, Subject: "reset", Text: scope.ApplicationCode(ctx) + ":" + token}
}

func (scopedComposer) EmailChangeFor(ctx context.Context, to email.Address, token string) email.Message {
	return email.Message{To: []email.Address{to}, Subject: "change", Text: scope.ApplicationCode(ctx) + ":" + token}
}

func TestComposerBuildersPreferTheContextAwareMethods(t *testing.T) {
	t.Parallel()

	to, err := email.NewAddress("a@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := scope.WithApplication(context.Background(), "app-1", "finance")

	scoped := &Service{compose: scopedComposer{}} //nolint:exhaustruct // only the composer is read
	if got := scoped.verifyEmailBuilder(ctx)(to, "T").Text; got != "finance:T" {
		t.Fatalf("verify text = %q", got)
	}
	if got := scoped.passwordResetBuilder(ctx)(to, "T").Text; got != "finance:T" {
		t.Fatalf("reset text = %q", got)
	}
	if got := scoped.emailChangeBuilder(ctx)(to, "T").Text; got != "finance:T" {
		t.Fatalf("change text = %q", got)
	}

	plain := &Service{compose: DefaultEmailComposer{}} //nolint:exhaustruct // only the composer is read
	if got := plain.verifyEmailBuilder(ctx)(to, "T").Subject; got != EmailVerifySubject {
		t.Fatalf("a plain composer keeps its context-free method, got subject %q", got)
	}
}
