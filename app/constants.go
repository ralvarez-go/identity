package app

import "time"

const (
	// Default TTLs for one-time tokens.
	DefaultEmailVerifyTTL   = 24 * time.Hour
	DefaultPasswordResetTTL = time.Hour
	DefaultEmailChangeTTL   = 24 * time.Hour

	// Default admin role code.
	DefaultAdminRole = "admin"

	// Email message subjects and bodies.
	EmailVerifySubject    = "Verify your email address"
	EmailVerifyBody       = "Use this token to verify your email: "
	EmailChangeSubject    = "Confirm your new email address"
	EmailChangeBody       = "Use this token to confirm your new email: "
	PasswordResetSubject  = "Reset your password"
	PasswordResetBody     = "Use this token to reset your password: "
)
