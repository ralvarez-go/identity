package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

// PasswordHashReport counts the stored password hashes of the pool by
// algorithm, for the migration off bcrypt: Argon2id ones, bcrypt ones, and
// other (the empty hash of a passkey-only account, a malformed one, or a future
// algorithm). It returns auth.ErrUnsupported when the configured Accounts
// cannot count them.
func (a *Service) PasswordHashReport(ctx context.Context) (user.PasswordHashReport, error) {
	counter, ok := a.users.(user.PasswordHashCounter)
	if !ok {
		return user.PasswordHashReport{}, auth.ErrUnsupported
	}
	report, err := counter.CountPasswordHashes(ctx)
	if err != nil {
		if errors.Is(err, user.ErrUnsupported) {
			return user.PasswordHashReport{}, auth.ErrUnsupported
		}
		return user.PasswordHashReport{}, fmt.Errorf("app: count password hashes: %w", err)
	}
	return report, nil
}
