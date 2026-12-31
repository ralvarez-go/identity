package identity

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/url"
	"strings"

	"go.ralva.dev/lib/email"
)

const (
	emailVerifyAction        = "Confirm your email address"
	emailPasswordResetAction = "Reset your password"
	emailChangeAction        = "Confirm your new email address"
	emailMagicLinkAction     = "Sign in"
	emailCodeAction          = "Your sign-in code is"
	emailInvitationAction    = "Accept your invitation"
)

// ErrInvalidBaseURL is returned by LinkEmailComposer.Validate when BaseURL is
// not an absolute http(s) URL with a host.
var ErrInvalidBaseURL = errors.New("app: link composer base URL must be http(s) with a host")

// EmailComposer builds the outbound messages for the token-bearing identity
// flows: email verification, password reset, and email change. A consuming
// application supplies its own implementation to control subject, body,
// branding, HTML vs. text, and — most importantly — the action link that points
// at its own frontend (e.g. https://app.example.com/verify?token=...).
//
// The token passed to each method is the raw one-time token; the composer is
// responsible for embedding it into a link or instructing the user how to use
// it. The `to` address is already validated.
//
// When no composer is configured, the App falls back to DefaultEmailComposer,
// which reproduces the legacy behavior of mailing the raw token in a plain-text
// body. That is convenient for local development but not suitable for
// production UX, so real deployments should supply their own.
type EmailComposer interface {
	// VerifyEmail builds the message sent on registration / resend-verification.
	VerifyEmail(to email.Address, token string) email.Message

	// PasswordReset builds the message sent on a password-reset request.
	PasswordReset(to email.Address, token string) email.Message

	// EmailChange builds the message sent to a user's new address on an
	// email-change request.
	EmailChange(to email.Address, token string) email.Message
}

// ContextEmailComposer is an OPTIONAL extension of EmailComposer for a service
// that hosts several applications: each method receives the request context, so
// the composer can read the scope (see package scope) and point the link at the
// frontend and branding of the application being served. The service
// type-asserts the configured composer; one that does not implement it keeps
// the context-free methods.
type ContextEmailComposer interface {
	// VerifyEmailFor is VerifyEmail with the request context.
	VerifyEmailFor(ctx context.Context, to email.Address, token string) email.Message

	// PasswordResetFor is PasswordReset with the request context.
	PasswordResetFor(ctx context.Context, to email.Address, token string) email.Message

	// EmailChangeFor is EmailChange with the request context.
	EmailChangeFor(ctx context.Context, to email.Address, token string) email.Message
}

// SignInEmailComposer is an OPTIONAL capability of an EmailComposer: the two
// messages of the sign-in-by-email flows. It is kept apart from EmailComposer so
// a custom composer written before those flows existed keeps compiling;
// enabling a flow with a composer that lacks it fails at New with
// ErrEmailSignInConfig. DefaultEmailComposer and LinkEmailComposer implement it.
type SignInEmailComposer interface {
	// MagicLink builds the message carrying the sign-in link token.
	MagicLink(to email.Address, token string) email.Message

	// EmailCode builds the message carrying the short sign-in code.
	EmailCode(to email.Address, code string) email.Message
}

// ContextSignInEmailComposer is SignInEmailComposer with the request context, as
// ContextEmailComposer is for the other flows. A composer that implements it is
// used in preference to the plain methods.
type ContextSignInEmailComposer interface {
	// MagicLinkFor is MagicLink with the request context.
	MagicLinkFor(ctx context.Context, to email.Address, token string) email.Message

	// EmailCodeFor is EmailCode with the request context.
	EmailCodeFor(ctx context.Context, to email.Address, code string) email.Message
}

// EmailChangeNoticeComposer is an OPTIONAL capability of an EmailComposer: the
// two notices sent to the OLD address of an account when its email is changed,
// so a legitimate owner learns of a change they did not make while there is
// still time to react. They carry the other address as text, never a token. A
// composer without it sends DefaultEmailComposer's notices, since a security
// notice must not silently vanish. DefaultEmailComposer and LinkEmailComposer
// implement it.
type EmailChangeNoticeComposer interface {
	// EmailChangeRequested builds the notice sent when a change to newAddress
	// is requested; the change is not yet applied.
	EmailChangeRequested(to email.Address, newAddress string) email.Message

	// EmailChanged builds the notice sent once the change to newAddress is
	// confirmed.
	EmailChanged(to email.Address, newAddress string) email.Message
}

// ContextEmailChangeNoticeComposer is EmailChangeNoticeComposer with the request
// context, as ContextEmailComposer is for the other flows. A composer that
// implements it is used in preference to the plain methods.
type ContextEmailChangeNoticeComposer interface {
	// EmailChangeRequestedFor is EmailChangeRequested with the request context.
	EmailChangeRequestedFor(ctx context.Context, to email.Address, newAddress string) email.Message

	// EmailChangedFor is EmailChanged with the request context.
	EmailChangedFor(ctx context.Context, to email.Address, newAddress string) email.Message
}

// InvitationEmailComposer is an OPTIONAL capability of an EmailComposer for
// user invitation emails. Kept separate from EmailComposer so existing custom
// composers keep compiling; DefaultEmailComposer and LinkEmailComposer implement it.
type InvitationEmailComposer interface {
	// Invitation builds the message carrying the invitation token/link.
	Invitation(to email.Address, token string) email.Message
}

// ContextInvitationEmailComposer is InvitationEmailComposer with the request
// context, as ContextEmailComposer is for the other flows.
type ContextInvitationEmailComposer interface {
	// InvitationFor is Invitation with the request context.
	InvitationFor(ctx context.Context, to email.Address, token string) email.Message
}

// LinkEmailComposer is a convenience EmailComposer for the common case where a
// consumer only wants to point each flow at a frontend URL. It builds a simple
// HTML + text body containing a link of the form `<BaseURL><Path>?<Param>=<token>`.
// The token is query-escaped and the HTML body is HTML-escaped.
//
// Set From to control the sender; leave it zero to let the Mailer apply its
// configured default sender.
type LinkEmailComposer struct {
	// From is the sender address applied to every message. Optional.
	From email.Address

	// BaseURL is the scheme+host (no trailing slash) of the consumer frontend,
	// e.g. "https://app.example.com".
	BaseURL string

	// VerifyPath, ResetPath, and EmailChangePath are the frontend routes that
	// handle each token, e.g. "/verify-email". The token is appended as a query
	// parameter named TokenParam. An empty path falls back to DefaultVerifyPath,
	// DefaultResetPath or DefaultEmailChangePath respectively.
	VerifyPath      string
	ResetPath       string
	EmailChangePath string

	// MagicLinkPath is the frontend route that handles a magic-link sign-in
	// token, DefaultMagicLinkPath when empty.
	MagicLinkPath string

	// InvitePath is the frontend route that handles a user invitation token,
	// DefaultInvitePath when empty.
	InvitePath string

	// TokenParam is the query-parameter (or fragment-parameter) name carrying
	// the token. Defaults to "token" when empty.
	TokenParam string

	// TokenInFragment puts the token in the URL fragment
	// (`<BaseURL><Path>#<Param>=<token>`) instead of the query string. A
	// fragment is never sent to the server, written to access logs or included
	// in a Referer header, which keeps the token out of those places; the
	// frontend reads it from location.hash. Default false keeps the query
	// token. Either way serve the frontend pages that receive these links with
	// `Referrer-Policy: no-referrer` so the token cannot leak to third parties
	// through the Referer header.
	TokenInFragment bool
}

// DefaultEmailComposer reproduces the original behavior: a plain-text message
// whose body is a fixed prompt followed by the raw token. It exists so the App
// keeps working with zero configuration; production deployments should supply a
// LinkEmailComposer or a custom EmailComposer instead.
type DefaultEmailComposer struct{}

// Validate reports ErrInvalidBaseURL unless BaseURL is an absolute http or
// https URL with a host. New calls it when Config.EmailComposer implements
// it.
func (c LinkEmailComposer) Validate() error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: %q", ErrInvalidBaseURL, c.BaseURL)
	}
	return nil
}

// VerifyEmail implements EmailComposer.
func (c LinkEmailComposer) VerifyEmail(to email.Address, token string) email.Message {
	return c.build(to, EmailVerifySubject, c.VerifyPath, DefaultVerifyPath, token,
		emailVerifyAction)
}

// PasswordReset implements EmailComposer.
func (c LinkEmailComposer) PasswordReset(to email.Address, token string) email.Message {
	return c.build(to, PasswordResetSubject, c.ResetPath, DefaultResetPath, token,
		emailPasswordResetAction)
}

// EmailChange implements EmailComposer.
func (c LinkEmailComposer) EmailChange(to email.Address, token string) email.Message {
	return c.build(to, EmailChangeSubject, c.EmailChangePath, DefaultEmailChangePath, token,
		emailChangeAction)
}

// MagicLink implements SignInEmailComposer.
func (c LinkEmailComposer) MagicLink(to email.Address, token string) email.Message {
	return c.build(to, MagicLinkSubject, c.MagicLinkPath, DefaultMagicLinkPath, token,
		emailMagicLinkAction)
}

// EmailCode implements SignInEmailComposer. A code is typed, not followed, so
// the message carries it as text and not as a link.
func (c LinkEmailComposer) EmailCode(to email.Address, code string) email.Message {
	msg := email.Message{
		To:      []email.Address{to},
		Subject: EmailCodeSubject,
		Text:    fmt.Sprintf("%s: %s", emailCodeAction, code),
		HTML: "<p>" + html.EscapeString(
			emailCodeAction,
		) + ":</p><p><strong>" + html.EscapeString(
			code,
		) + "</strong></p>",
	}
	if !c.From.IsZero() {
		msg.From = c.From
	}
	return msg
}

// EmailChangeRequested implements EmailChangeNoticeComposer.
func (c LinkEmailComposer) EmailChangeRequested(to email.Address, newAddress string) email.Message {
	return c.notice(to, EmailChangeRequestedSubject, EmailChangeRequestedBody, newAddress)
}

// EmailChanged implements EmailChangeNoticeComposer.
func (c LinkEmailComposer) EmailChanged(to email.Address, newAddress string) email.Message {
	return c.notice(to, EmailChangedSubject, EmailChangedBody, newAddress)
}

// Invitation implements InvitationEmailComposer.
func (c LinkEmailComposer) Invitation(to email.Address, token string) email.Message {
	return c.build(to, InvitationSubject, c.InvitePath, DefaultInvitePath, token,
		emailInvitationAction)
}

// notice builds a text and HTML notice that names address and has no link.
func (c LinkEmailComposer) notice(to email.Address, subject, body, address string) email.Message {
	msg := email.Message{
		To:      []email.Address{to},
		Subject: subject,
		Text:    body + address + "." + EmailChangeNoticeAdvice,
		HTML: "<p>" + html.EscapeString(body) + "<strong>" + html.EscapeString(address) + "</strong>." +
			html.EscapeString(EmailChangeNoticeAdvice) + "</p>",
	}
	if !c.From.IsZero() {
		msg.From = c.From
	}

	return msg
}

func (c LinkEmailComposer) build(to email.Address, subject, path, defaultPath, token, action string) email.Message {
	link := c.link(path, defaultPath, token)
	msg := email.Message{
		To:      []email.Address{to},
		Subject: subject,
		Text:    fmt.Sprintf("%s:\n\n%s", action, link),
		HTML: "<p>" + html.EscapeString(action) + ":</p><p><a href=\"" + html.EscapeString(link) + "\">" +
			html.EscapeString(action) + "</a></p>",
	}
	if !c.From.IsZero() {
		msg.From = c.From
	}
	return msg
}

// link returns BaseURL + path with the token added as a query parameter (or as
// a fragment parameter with TokenInFragment). A path that already carries a
// query string keeps it.
func (c LinkEmailComposer) link(path, defaultPath, token string) string {
	param := c.TokenParam
	if param == "" {
		param = defaultTokenParam
	}
	if path == "" {
		path = defaultPath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	raw := strings.TrimRight(c.BaseURL, "/") + path
	u, err := url.Parse(raw)
	if err != nil {
		// Unparseable base or path: still escape the token, never the structure.
		sep := "?"
		if c.TokenInFragment {
			sep = "#"
		} else if strings.Contains(raw, "?") {
			sep = "&"
		}
		return raw + sep + url.QueryEscape(param) + "=" + url.QueryEscape(token)
	}
	if c.TokenInFragment {
		u.Fragment = param + "=" + token
		return u.String()
	}
	q := u.Query()
	q.Set(param, token)
	u.RawQuery = q.Encode()
	return u.String()
}

// VerifyEmail implements EmailComposer.
func (DefaultEmailComposer) VerifyEmail(to email.Address, token string) email.Message {
	return textMessage(to, EmailVerifySubject, EmailVerifyBody+token)
}

// PasswordReset implements EmailComposer.
func (DefaultEmailComposer) PasswordReset(to email.Address, token string) email.Message {
	return textMessage(to, PasswordResetSubject, PasswordResetBody+token)
}

// EmailChange implements EmailComposer.
func (DefaultEmailComposer) EmailChange(to email.Address, token string) email.Message {
	return textMessage(to, EmailChangeSubject, EmailChangeBody+token)
}

// MagicLink implements SignInEmailComposer.
func (DefaultEmailComposer) MagicLink(to email.Address, token string) email.Message {
	return textMessage(to, MagicLinkSubject, MagicLinkBody+token)
}

// EmailCode implements SignInEmailComposer.
func (DefaultEmailComposer) EmailCode(to email.Address, code string) email.Message {
	return textMessage(to, EmailCodeSubject, EmailCodeBody+code)
}

// EmailChangeRequested implements EmailChangeNoticeComposer.
func (DefaultEmailComposer) EmailChangeRequested(to email.Address, newAddress string) email.Message {
	return textMessage(to, EmailChangeRequestedSubject, EmailChangeRequestedBody+newAddress+"."+EmailChangeNoticeAdvice)
}

// EmailChanged implements EmailChangeNoticeComposer.
func (DefaultEmailComposer) EmailChanged(to email.Address, newAddress string) email.Message {
	return textMessage(to, EmailChangedSubject, EmailChangedBody+newAddress+"."+EmailChangeNoticeAdvice)
}

// Invitation implements InvitationEmailComposer.
func (DefaultEmailComposer) Invitation(to email.Address, token string) email.Message {
	return textMessage(to, InvitationSubject, InvitationBody+token)
}

func textMessage(to email.Address, subject, body string) email.Message {
	return email.Message{
		To:      []email.Address{to},
		Subject: subject,
		Text:    body,
	}
}
