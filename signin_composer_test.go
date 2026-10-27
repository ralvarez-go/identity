package identity

import (
	"context"
	"strings"
	"testing"

	"github.com/ralvarezdev/email"

	"github.com/ralvarezdev/identity/v2/scope"
)

// scopedSignInComposer builds the sign-in messages from the scoped application.
type scopedSignInComposer struct{ DefaultEmailComposer }

func (scopedSignInComposer) MagicLinkFor(ctx context.Context, to email.Address, token string) email.Message {
	return email.Message{To: []email.Address{to}, Text: "link:" + scope.ApplicationCode(ctx) + ":" + token}
}

func (scopedSignInComposer) EmailCodeFor(ctx context.Context, to email.Address, code string) email.Message {
	return email.Message{To: []email.Address{to}, Text: "code:" + scope.ApplicationCode(ctx) + ":" + code}
}

func TestSignInComposers_BuildTheTwoMessages(t *testing.T) {
	t.Parallel()
	to, err := email.NewAddress("a@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	var _ SignInEmailComposer = DefaultEmailComposer{}
	var _ SignInEmailComposer = LinkEmailComposer{}

	def := DefaultEmailComposer{}
	if m := def.MagicLink(to, "TOK"); m.Subject != MagicLinkSubject || m.Text != MagicLinkBody+"TOK" {
		t.Errorf("default magic link = %+v", m)
	}
	if m := def.EmailCode(to, "123456"); m.Subject != EmailCodeSubject || m.Text != EmailCodeBody+"123456" {
		t.Errorf("default code = %+v", m)
	}

	link := LinkEmailComposer{BaseURL: "https://app.example.com/"}
	if m := link.MagicLink(
		to,
		"a b",
	); !strings.Contains(m.Text, "https://app.example.com"+DefaultMagicLinkPath+"?token=a+b") ||
		m.Subject != MagicLinkSubject ||
		!strings.Contains(m.HTML, "href=") {
		t.Errorf("link magic link = %+v: want the default path and the escaped token", m)
	}
	custom := LinkEmailComposer{
		BaseURL:         "https://app.example.com",
		MagicLinkPath:   "signin/email",
		TokenInFragment: true,
	}
	if m := custom.MagicLink(to, "TOK"); !strings.Contains(m.Text, "https://app.example.com/signin/email#token=TOK") {
		t.Errorf("custom magic link = %q", m.Text)
	}
	code := link.EmailCode(to, "12<3>456")
	if !strings.Contains(code.Text, "12<3>456") || strings.Contains(code.HTML, "<3>") ||
		!strings.Contains(code.HTML, "12&lt;3&gt;456") {
		t.Errorf("code message = %+v: the code is text, and escaped in HTML", code)
	}
	if strings.Contains(code.Text, "http") {
		t.Errorf("a code message must not carry a link: %q", code.Text)
	}
}

func TestSignInBuilders_PreferTheContextAwareMethods(t *testing.T) {
	t.Parallel()
	to, _ := email.NewAddress("a@example.com", "")
	ctx := scope.WithApplication(context.Background(), "app-1", "finance")

	scoped := &Service{compose: scopedSignInComposer{}} //nolint:exhaustruct // only the composer is read
	if got := scoped.magicLinkBuilder(ctx)(to, "T").Text; got != "link:finance:T" {
		t.Errorf("magic link = %q", got)
	}
	if got := scoped.emailCodeBuilder(ctx)(to, "1").Text; got != "code:finance:1" {
		t.Errorf("code = %q", got)
	}

	plain := &Service{compose: DefaultEmailComposer{}} //nolint:exhaustruct // only the composer is read
	if got := plain.magicLinkBuilder(ctx)(to, "T").Subject; got != MagicLinkSubject {
		t.Errorf("a plain composer keeps its context-free method, got %q", got)
	}
}
