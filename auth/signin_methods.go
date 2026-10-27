package auth

import (
	"context"
	"fmt"
	"slices"
)

// SignInMethods reports how a user can sign in: a password, registered
// passkeys and linked provider accounts. It is the view account settings need,
// and the input to the last-method guard linking adds later.
type SignInMethods struct {
	// Providers lists the distinct provider codes the user linked, sorted.
	Providers []string
	// Accounts is the number of linked provider accounts. Providers lists the
	// distinct provider codes, so a user with two accounts at one provider has
	// Accounts 2 and one entry in Providers.
	Accounts int
	// Passkeys is the number of registered WebAuthn credentials.
	Passkeys int
	// Password reports whether users.password_hash is set.
	Password bool
}

// SignInMethodsViewer is an OPTIONAL capability of the authenticator: the
// sign-in-methods view. It is type-asserted by the root package, so an
// authenticator that does not implement it keeps working.
type SignInMethodsViewer interface {
	// SignInMethods reports how userID can sign in, in the context's pool.
	SignInMethods(ctx context.Context, userID string) (SignInMethods, error)
}

// SignInMethods implements SignInMethodsViewer. Linked providers are empty
// when no AccountStore is configured, which is the case until a consumer
// enables federated sign-in.
func (s *Service) SignInMethods(ctx context.Context, userID string) (SignInMethods, error) {
	u, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		return SignInMethods{}, fmt.Errorf("auth: sign-in methods: %w", err)
	}
	out := SignInMethods{Password: u.PasswordHash != ""}
	if s.credentials != nil {
		creds, err := s.credentials.FindCredentialsByUserID(ctx, userID)
		if err != nil {
			return SignInMethods{}, fmt.Errorf("auth: sign-in methods: credentials: %w", err)
		}
		out.Passkeys = len(creds)
	}
	if s.accounts != nil {
		linked, err := s.accounts.ListAccountsByUser(ctx, userID)
		if err != nil {
			return SignInMethods{}, fmt.Errorf("auth: sign-in methods: accounts: %w", err)
		}
		out.Accounts = len(linked)
		for _, a := range linked {
			if !slices.Contains(out.Providers, a.Provider) {
				out.Providers = append(out.Providers, a.Provider)
			}
		}
		slices.Sort(out.Providers)
	}

	return out, nil
}

// Total is how many ways the user can sign in: the password when set, each
// passkey and each linked account. It is what the last-method guard compares
// with one.
func (m SignInMethods) Total() int {
	n := m.Passkeys + m.Accounts
	if m.Password {
		n++
	}

	return n
}
