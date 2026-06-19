package app

import "time"

const (
	// DefaultEmailVerifyTTL is the default TTL for email verification tokens.
	DefaultEmailVerifyTTL = 24 * time.Hour
	// DefaultPasswordResetTTL is the default TTL for password reset tokens.
	DefaultPasswordResetTTL = time.Hour
	// DefaultEmailChangeTTL is the default TTL for email change tokens.
	DefaultEmailChangeTTL = 24 * time.Hour

	// DefaultAdminRole is the default admin role code.
	DefaultAdminRole = "admin"

	// EmailVerifySubject is the email subject for verification messages.
	EmailVerifySubject   = "Verify your email address"
	EmailVerifyBody      = "Use this token to verify your email: "
	EmailChangeSubject   = "Confirm your new email address"
	EmailChangeBody      = "Use this token to confirm your new email: "
	PasswordResetSubject = "Reset your password"
	PasswordResetBody    = "Use this token to reset your password: "
)
