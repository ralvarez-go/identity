package gin

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// PathAccounts lists the signed-in user's linked accounts.
	PathAccounts = "/accounts"
	// PathAccount unlinks one of them, by account id.
	PathAccount = "/accounts/:id"
)

// LinkedAccounts is the slice of identity's *Service the account routes need.
// *identity.Service satisfies it.
type LinkedAccounts interface {
	LinkedAccounts(ctx context.Context, userID string) ([]identity.LinkedAccount, error)
	UnlinkAccount(ctx context.Context, claims identityauth.Claims, accountID string) error
}

// accountBody is one linked account as the list route returns it. The
// provider's tokens are never part of it.
type accountBody struct {
	CreatedAt     time.Time  `json:"created_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	ID            string     `json:"id"`
	Provider      string     `json:"provider"`
	Email         string     `json:"email"`
	EmailVerified bool       `json:"email_verified"`
}

// accountsBody is what the list route answers. The slice is never nil, so an
// empty list is [] and not null.
type accountsBody struct {
	Accounts []accountBody `json:"accounts"`
}

// AccountRoutes mounts the signed-in user's linked-account management:
//
//	GET    /accounts      200 {"accounts":[...]}
//	DELETE /accounts/:id  204
//
// Mount it behind RequireAuth and RequireSession (a personal access token must
// not manage sign-in methods) and RequireSameOrigin. Unlinking needs a fresh
// session: auth.ErrStaleSession is a 401 and the front end asks the user to
// sign in again. Removing the last way in is a 409
// (auth.ErrLastSignInMethod). Beginning a link is part of OAuthRoutes. Errors
// go through AbortError with Options.
type AccountRoutes struct {
	Accounts LinkedAccounts
	// Options are passed to AbortError for every error response.
	Options []Option
}

// Register mounts the routes on g. It fails with ErrRoutesConfig when there
// is no service.
func (r AccountRoutes) Register(g gin.IRoutes) error {
	if r.Accounts == nil {
		return fmt.Errorf("%w: no accounts service", ErrRoutesConfig)
	}
	g.GET(PathAccounts, r.list)
	g.DELETE(PathAccount, r.unlink)

	return nil
}

func (r AccountRoutes) list(c *gin.Context) {
	claims, ok := sessionClaims(c, r.Options)
	if !ok {
		return
	}
	accounts, err := r.Accounts.LinkedAccounts(c.Request.Context(), claims.UserID)
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	out := make([]accountBody, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, accountBody{
			CreatedAt:     a.CreatedAt,
			LastUsedAt:    a.LastUsedAt,
			ID:            a.ID,
			Provider:      a.Provider,
			Email:         a.Email,
			EmailVerified: a.EmailVerified,
		})
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, accountsBody{Accounts: out})
}

func (r AccountRoutes) unlink(c *gin.Context) {
	claims, ok := sessionClaims(c, r.Options)
	if !ok {
		return
	}
	if err := r.Accounts.UnlinkAccount(c.Request.Context(), claims, c.Param("id")); err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	c.Status(http.StatusNoContent)
}
