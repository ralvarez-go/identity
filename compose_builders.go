package identity

import (
	"context"

	"github.com/ralvarezdev/email"
)

// messageBuilder turns a validated address and a raw token into a message.
type messageBuilder = func(email.Address, string) email.Message

// verifyEmailBuilder returns the verification-message builder for ctx: the
// composer's context-aware method when it has one, its plain method otherwise.
func (a *Service) verifyEmailBuilder(ctx context.Context) messageBuilder {
	if c, ok := a.compose.(ContextEmailComposer); ok {
		return func(to email.Address, token string) email.Message { return c.VerifyEmailFor(ctx, to, token) }
	}

	return a.compose.VerifyEmail
}

// passwordResetBuilder returns the password-reset builder for ctx.
func (a *Service) passwordResetBuilder(ctx context.Context) messageBuilder {
	if c, ok := a.compose.(ContextEmailComposer); ok {
		return func(to email.Address, token string) email.Message { return c.PasswordResetFor(ctx, to, token) }
	}

	return a.compose.PasswordReset
}

// magicLinkBuilder returns the magic-link builder for ctx. New refuses to enable
// the flow with a composer that cannot build it, so the fallback to the default
// message is only a safety net.
func (a *Service) magicLinkBuilder(ctx context.Context) messageBuilder {
	if c, ok := a.compose.(ContextSignInEmailComposer); ok {
		return func(to email.Address, token string) email.Message { return c.MagicLinkFor(ctx, to, token) }
	}
	if c, ok := a.compose.(SignInEmailComposer); ok {
		return c.MagicLink
	}

	return DefaultEmailComposer{}.MagicLink
}

// emailCodeBuilder returns the email-code builder for ctx, as magicLinkBuilder.
func (a *Service) emailCodeBuilder(ctx context.Context) messageBuilder {
	if c, ok := a.compose.(ContextSignInEmailComposer); ok {
		return func(to email.Address, code string) email.Message { return c.EmailCodeFor(ctx, to, code) }
	}
	if c, ok := a.compose.(SignInEmailComposer); ok {
		return c.EmailCode
	}

	return DefaultEmailComposer{}.EmailCode
}

// emailChangeBuilder returns the email-change builder for ctx.
func (a *Service) emailChangeBuilder(ctx context.Context) messageBuilder {
	if c, ok := a.compose.(ContextEmailComposer); ok {
		return func(to email.Address, token string) email.Message { return c.EmailChangeFor(ctx, to, token) }
	}

	return a.compose.EmailChange
}
