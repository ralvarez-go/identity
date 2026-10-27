package identity

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
)

// SignInMethods reports how a user can sign in: whether a password is set, how
// many passkeys are registered and which providers are linked. It is the view
// account settings need, and the input to the last-method guard linking adds.
//
// It returns auth.ErrUnsupported when the configured authenticator does not
// expose the view.
func (a *Service) SignInMethods(ctx context.Context, userID string) (auth.SignInMethods, error) {
	viewer, ok := a.authn.(auth.SignInMethodsViewer)
	if !ok {
		return auth.SignInMethods{}, auth.ErrUnsupported
	}
	methods, err := viewer.SignInMethods(ctx, userID)
	if err != nil {
		return auth.SignInMethods{}, fmt.Errorf("app: sign-in methods: %w", err)
	}

	return methods, nil
}
