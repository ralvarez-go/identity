package identity

import (
	"time"

	"go.ralva.dev/identity/v3/auth"
)

const (
	// DefaultEmailVerifyTTL is the default TTL for email verification tokens.
	DefaultEmailVerifyTTL = 24 * time.Hour
	// DefaultPasswordResetTTL is the default TTL for password reset tokens.
	DefaultPasswordResetTTL = time.Hour
	// DefaultEmailChangeTTL is the default TTL for email change tokens.
	DefaultEmailChangeTTL = 24 * time.Hour
	// DefaultInvitationTTL is the default TTL for user invitations.
	DefaultInvitationTTL = 7 * 24 * time.Hour
	// DefaultMagicLinkTTL is how long a magic-link sign-in token lives when
	// EmailSignInConfig.MagicLinkTTL is zero.
	DefaultMagicLinkTTL = 15 * time.Minute
	// DefaultEmailCodeTTL is how long an email sign-in code lives when
	// EmailSignInConfig.EmailCodeTTL is zero.
	DefaultEmailCodeTTL = 10 * time.Minute
	// DefaultEmailCodeLength is the number of digits of an email sign-in code
	// when EmailSignInConfig.EmailCodeLength is zero.
	DefaultEmailCodeLength = 6
	// DefaultEmailCodeMaxAttempts is how many wrong codes an address may try
	// when EmailSignInConfig.EmailCodeMaxAttempts is zero.
	DefaultEmailCodeMaxAttempts = 5
	// DefaultFreshSessionAge is how old the last authentication may be for
	// sensitive actions that used to re-ask the password. It is the default of
	// Config.FreshSessionAge and of each per-action window that is left unset.
	DefaultFreshSessionAge = 15 * time.Minute

	// DefaultAsyncMailTimeout bounds one asynchronous mail job.
	DefaultAsyncMailTimeout = 30 * time.Second
	// DefaultAsyncMailWorkers bounds concurrent asynchronous mail jobs.
	DefaultAsyncMailWorkers = 8
	// DefaultAsyncMailQueue bounds asynchronous mail jobs waiting for a worker.
	DefaultAsyncMailQueue = 64

	// DefaultPasswordRecheckInterval is how long the outcome of a breach
	// re-check is trusted before the next sign-in checks the password again.
	DefaultPasswordRecheckInterval = 30 * 24 * time.Hour
	// DefaultPasswordRecheckTimeout bounds one background breach re-check,
	// including the policy's network call.
	DefaultPasswordRecheckTimeout = 10 * time.Second
	// DefaultPasswordRecheckWorkers bounds the concurrent background re-checks.
	DefaultPasswordRecheckWorkers = 2
	// DefaultPasswordRecheckQueue bounds the re-checks waiting for a worker.
	DefaultPasswordRecheckQueue = 64

	// DefaultPATTouchInterval is how stale a PAT's last_used_at may get before
	// AuthenticatePAT refreshes it.
	DefaultPATTouchInterval = time.Minute

	// DefaultAdminRole is the default admin role code used by EnsureAdmin and Config.
	DefaultAdminRole auth.RoleCode = auth.RoleCodeAdmin
	// DefaultMemberRole is the default member role code seeded on first boot.
	DefaultMemberRole auth.RoleCode = auth.RoleCodeMember

	// defaultTokenParam is the query-parameter name LinkEmailComposer uses to
	// carry a one-time token when none is configured.
	defaultTokenParam = "token"

	// DefaultVerifyPath is the frontend route LinkEmailComposer uses for email
	// verification links when its verify path is empty.
	DefaultVerifyPath = "/verify-email"
	// DefaultResetPath is the route used for password-reset links when the
	// reset path is empty.
	DefaultResetPath = "/reset-password"
	// DefaultEmailChangePath is the route used for email-change confirmation
	// links when the email-change path is empty.
	DefaultEmailChangePath = "/confirm-email-change"

	// DefaultMagicLinkPath is the route used for magic-link sign-in links when
	// the magic-link path is empty.
	DefaultMagicLinkPath = "/magic-link"
	// DefaultInvitePath is the route used for user invitation links when the
	// invite path is empty.
	DefaultInvitePath = "/accept-invite"

	// DefaultUserPageSize is the page size ListUsers applies when the caller
	// passes a non-positive limit.
	DefaultUserPageSize = 50
	// MaxUserPageSize caps the number of users ListUsers will return in one page.
	MaxUserPageSize = 200
	// MaxUserSearchResults caps the number of matches SearchUsersByEmail returns.
	MaxUserSearchResults = 20

	// EmailVerifySubject is the email subject for verification messages.
	EmailVerifySubject = "Verify your email address"
	// EmailVerifyBody is the body prefix for verification messages.
	EmailVerifyBody = "Use this token to verify your email: "
	// EmailChangeSubject is the email subject for email-change messages.
	EmailChangeSubject = "Confirm your new email address"
	// EmailChangeBody is the body prefix for email-change messages.
	EmailChangeBody = "Use this token to confirm your new email: "
	// EmailChangeRequestedSubject is the subject of the notice sent to the old
	// address when an email change is requested.
	EmailChangeRequestedSubject = "An email change was requested for your account"
	// EmailChangeRequestedBody is the body prefix of that notice; the requested
	// address follows.
	EmailChangeRequestedBody = "Someone asked to change your account's email address to: "
	// EmailChangedSubject is the subject of the notice sent to the old address
	// once the change is confirmed.
	EmailChangedSubject = "Your account's email address was changed"
	// EmailChangedBody is the body prefix of that notice; the new address follows.
	EmailChangedBody = "Your account's email address is now: "
	// EmailChangeNoticeAdvice closes both notices.
	EmailChangeNoticeAdvice = " If this was not you, change your password and contact support at once."
	// MagicLinkSubject is the email subject for magic-link sign-in messages.
	MagicLinkSubject = "Your sign-in link"
	// MagicLinkBody is the body prefix for magic-link sign-in messages.
	MagicLinkBody = "Use this token to sign in: "
	// EmailCodeSubject is the email subject for email-code sign-in messages.
	EmailCodeSubject = "Your sign-in code"
	// EmailCodeBody is the body prefix for email-code sign-in messages.
	EmailCodeBody = "Your sign-in code is: "
	// PasswordResetSubject is the email subject for password-reset messages.
	PasswordResetSubject = "Reset your password"
	// PasswordResetBody is the body prefix for password-reset messages.
	PasswordResetBody = "Use this token to reset your password: " //nolint:gosec // email body copy, not a credential
	// InvitationSubject is the email subject for user invitation messages.
	InvitationSubject = "You have been invited"
	// InvitationBody is the body prefix for user invitation messages.
	InvitationBody = "Use this token to accept your invitation and set your password: " //nolint:gosec // email copy, not a credential
)
