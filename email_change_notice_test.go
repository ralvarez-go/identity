package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ralvarezdev/email"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/user"
)

var (
	_ EmailChangeNoticeComposer = DefaultEmailComposer{}
	_ EmailChangeNoticeComposer = LinkEmailComposer{}
)

// failingTo is a mailer that fails for one recipient and records the rest.
type failingTo struct {
	inner *flowMailer
	addr  string
}

// scopedNoticeComposer builds the notices from the scoped application.
type scopedNoticeComposer struct{ DefaultEmailComposer }

// bareComposer implements only the required EmailComposer methods.
type bareComposer struct{}

func (m failingTo) Send(ctx context.Context, msg email.Message) error {
	if strings.Contains(msg.To[0].String(), m.addr) {
		return errors.New("mailbox full")
	}

	return m.inner.Send(ctx, msg)
}

func freshClaims(userID string) auth.Claims {
	return auth.Claims{UserID: userID, AuthTime: time.Now()}
}

func TestRequestEmailChangeFresh_NeedsAFreshSession(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "old@example.com", user.StatusActive)

	stale := auth.Claims{UserID: u.ID, AuthTime: time.Now().Add(-time.Hour)}
	if err := k.app.RequestEmailChangeFresh(ctx, stale, "new@example.com"); !errors.Is(err, auth.ErrStaleSession) {
		t.Fatalf("stale session = %v, want ErrStaleSession", err)
	}
	if err := k.app.RequestEmailChangeFresh(
		ctx,
		auth.Claims{UserID: u.ID},
		"new@example.com",
	); !errors.Is(
		err,
		auth.ErrStaleSession,
	) {
		t.Fatalf("zero auth_time = %v, want ErrStaleSession", err)
	}
	if k.store.rows[u.ID].PendingEmail != nil || k.mailer.count() != 0 || len(k.authn.issued) != 0 {
		t.Fatal("a stale request must record nothing, mail nobody and issue no token")
	}

	if err := k.app.RequestEmailChangeFresh(ctx, freshClaims(u.ID), "new@example.com"); err != nil {
		t.Fatal(err)
	}
	if k.store.rows[u.ID].PendingEmail == nil || k.mailer.count() != 2 {
		t.Fatalf(
			"pending = %v, mails = %d, want a pending change and two mails",
			k.store.rows[u.ID].PendingEmail,
			k.mailer.count(),
		)
	}
}

func TestEmailChange_NoticesGoToTheOldAddress(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "old@example.com", user.StatusActive)

	if err := k.app.RequestEmailChangeFresh(ctx, freshClaims(u.ID), "new@example.com"); err != nil {
		t.Fatal(err)
	}
	notice := k.mailer.sent[0]
	if !strings.Contains(notice.To[0].String(), "old@example.com") || notice.Subject != EmailChangeRequestedSubject ||
		!strings.Contains(notice.Text, "new@example.com") || strings.Contains(notice.Text, lastToken(t, k.mailer)) {
		t.Errorf("request notice = %+v: want the old address told about the new one, no token", notice)
	}

	if err := k.app.ConfirmEmailChange(ctx, lastToken(t, k.mailer)); err != nil {
		t.Fatal(err)
	}
	changed := k.mailer.sent[len(k.mailer.sent)-1]
	if !strings.Contains(changed.To[0].String(), "old@example.com") || changed.Subject != EmailChangedSubject ||
		!strings.Contains(changed.Text, "new@example.com") {
		t.Errorf("changed notice = %+v: want the old address told the change happened", changed)
	}
}

func TestEmailChange_ANoticeFailureDoesNotBlockTheChange(t *testing.T) {
	t.Parallel()
	var reported []string
	k := newFlowKit(
		Config{MailErrorHook: func(_ context.Context, op string, _ error) { reported = append(reported, op) }},
	)
	k.app.mailer = failingTo{inner: k.mailer, addr: "old@example.com"}
	ctx := context.Background()
	u := k.seedUser(t, "old@example.com", user.StatusActive)

	if err := k.app.RequestEmailChangeFresh(ctx, freshClaims(u.ID), "new@example.com"); err != nil {
		t.Fatalf("a failed notice must not fail the request: %v", err)
	}
	if err := k.app.ConfirmEmailChange(ctx, lastToken(t, k.mailer)); err != nil {
		t.Fatalf("a failed notice must not fail the confirmation: %v", err)
	}
	if len(reported) != 2 {
		t.Errorf("MailErrorHook saw %v, want both failed notices reported", reported)
	}
	if k.store.rows[u.ID].Email.String() != "new@example.com" {
		t.Errorf("email = %s, want the change applied", k.store.rows[u.ID].Email)
	}
}

func (scopedNoticeComposer) EmailChangeRequestedFor(ctx context.Context, to email.Address, n string) email.Message {
	return email.Message{To: []email.Address{to}, Text: "req:" + scope.ApplicationCode(ctx) + ":" + n}
}

func (scopedNoticeComposer) EmailChangedFor(ctx context.Context, to email.Address, n string) email.Message {
	return email.Message{To: []email.Address{to}, Text: "done:" + scope.ApplicationCode(ctx) + ":" + n}
}

func (bareComposer) VerifyEmail(to email.Address, token string) email.Message {
	return textMessage(to, "v", token)
}

func (bareComposer) PasswordReset(to email.Address, token string) email.Message {
	return textMessage(to, "p", token)
}

func (bareComposer) EmailChange(to email.Address, token string) email.Message {
	return textMessage(to, "e", token)
}

func TestEmailChangeNoticeBuilders(t *testing.T) {
	t.Parallel()
	to, err := email.NewAddress("old@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := scope.WithApplication(context.Background(), "app-1", "crm")

	// A composer without the capability still sends the default notice.
	bare := &Service{compose: bareComposer{}}
	if m := bare.emailChangeRequestedBuilder(ctx)(to, "n@x.io"); m.Subject != EmailChangeRequestedSubject ||
		!strings.Contains(m.Text, "n@x.io") {
		t.Errorf("fallback requested notice = %+v", m)
	}
	if m := bare.emailChangedBuilder(ctx)(to, "n@x.io"); m.Subject != EmailChangedSubject {
		t.Errorf("fallback changed notice = %+v", m)
	}

	// The context-aware variant wins.
	scoped := &Service{compose: scopedNoticeComposer{}}
	if m := scoped.emailChangeRequestedBuilder(ctx)(to, "n@x.io"); m.Text != "req:crm:n@x.io" {
		t.Errorf("scoped requested notice = %q", m.Text)
	}
	if m := scoped.emailChangedBuilder(ctx)(to, "n@x.io"); m.Text != "done:crm:n@x.io" {
		t.Errorf("scoped changed notice = %q", m.Text)
	}

	// The link composer's notice escapes the address, carries no link and keeps From.
	from, _ := email.NewAddress("noreply@example.com", "")
	link := LinkEmailComposer{BaseURL: "https://app.example.com", From: from}
	m := link.EmailChanged(to, "<b>x</b>@y.io")
	if strings.Contains(m.HTML, "<b>") || !strings.Contains(m.HTML, "&lt;b&gt;") ||
		strings.Contains(m.Text, "https://") ||
		m.From != from {
		t.Errorf("link notice = %+v", m)
	}
}
