package app

import (
	"fmt"

	"github.com/ralvarezdev/email"
)

const (
	emailVerifyAction        = "Confirm your email address"
	emailPasswordResetAction = "Reset your password"
	emailChangeAction        = "Confirm your new email address"
)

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

// LinkEmailComposer is a convenience EmailComposer for the common case where a
// consumer only wants to point each flow at a frontend URL. It builds a simple
// HTML + text body containing a link of the form `<BaseURL><Path>?<Param>=<token>`.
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
	// parameter named TokenParam.
	VerifyPath      string
	ResetPath       string
	EmailChangePath string

	// TokenParam is the query-parameter name carrying the token. Defaults to
	// "token" when empty.
	TokenParam string
}

// VerifyEmail implements EmailComposer.
func (c LinkEmailComposer) VerifyEmail(to email.Address, token string) email.Message {
	return c.build(to, EmailVerifySubject, c.VerifyPath, token,
		emailVerifyAction)
}

// PasswordReset implements EmailComposer.
func (c LinkEmailComposer) PasswordReset(to email.Address, token string) email.Message {
	return c.build(to, PasswordResetSubject, c.ResetPath, token,
		emailPasswordResetAction)
}

// EmailChange implements EmailComposer.
func (c LinkEmailComposer) EmailChange(to email.Address, token string) email.Message {
	return c.build(to, EmailChangeSubject, c.EmailChangePath, token,
		emailChangeAction)
}

func (c LinkEmailComposer) build(to email.Address, subject, path, token, action string) email.Message {
	param := c.TokenParam
	if param == "" {
		param = defaultTokenParam
	}
	link := fmt.Sprintf("%s%s?%s=%s", c.BaseURL, path, param, token)
	msg := email.Message{
		To:      []email.Address{to},
		Subject: subject,
		Text:    fmt.Sprintf("%s:\n\n%s", action, link),
		HTML:    fmt.Sprintf(`<p>%s:</p><p><a href=%q>%s</a></p>`, action, link, action),
	}
	if !c.From.IsZero() {
		msg.From = c.From
	}
	return msg
}

// DefaultEmailComposer reproduces the original behavior: a plain-text message
// whose body is a fixed prompt followed by the raw token. It exists so the App
// keeps working with zero configuration; production deployments should supply a
// LinkEmailComposer or a custom EmailComposer instead.
type DefaultEmailComposer struct{}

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

func textMessage(to email.Address, subject, body string) email.Message {
	return email.Message{
		To:      []email.Address{to},
		Subject: subject,
		Text:    body,
	}
}
