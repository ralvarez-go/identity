package identity

import (
	"github.com/ralvarezdev/identity/v2/auth"
)

// Compile-time proof that AuthStore is exactly the union of the eight ports.
var _ AuthStore = fullAuthStore{}

// Inert port implementations: NewFromDeps only stores them, never calls them.
type (
	fullAuthStore struct {
		auth.AccessTokenStore
		auth.RefreshTokenStore
		auth.OTTStore
		auth.BackupCodeStore
		auth.RoleStore
		auth.UserRoleStore
		auth.PermissionStore
		auth.CredentialStore
	}
	nilPermCache struct{ auth.PermCachePort }
	nilPreAuth   struct{ auth.PreAuthStore }
	nilIssuer    struct{ auth.TokenIssuer }
	nilHasher    struct{ auth.PasswordHasher }
	nilLimiter   struct{ auth.AttemptLimiter }
	nilTOTP      struct{ auth.TOTPPort }
	nilWebAuthn  struct{ auth.WebAuthnPort }
)
