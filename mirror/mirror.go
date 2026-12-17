// Package mirror keeps a minimal copy of each identity account in the
// application's own database.
//
// The application's tables reference an account by foreign key, and once
// accounts live in the identity service those references still need a local
// row. Every account the application learns about is mirrored there: id, email
// and name only, no secrets. The identity service stays the only authority;
// nothing here is read back to authenticate anyone.
package mirror

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/client"
	"go.ralva.dev/identity/v3/user"
)

// compile-time guard that the decorator is still a Service.
var _ client.Service = (*Service)(nil)

// Account is the part of an identity account the mirror keeps.
type Account struct {
	ID    string
	Email string
	Name  string
}

// Store persists the mirrored rows. An application implements it over its own
// users table; the mirror never writes the table itself.
type Store interface {
	// Ensure inserts the account when no row with its id exists. It is
	// idempotent and safe to call concurrently for the same account.
	Ensure(ctx context.Context, a Account) error
	// Forget retires the account's row after the identity service deleted it,
	// so the email can be taken again by a new account.
	Forget(ctx context.Context, id string) error
}

// Service is a client.Service that mirrors every account it sees. It embeds
// the service it wraps, so only the methods that learn about an account are
// overridden.
type Service struct {
	client.Service

	store Store
	log   *slog.Logger
	seen  sync.Map
}

// New wraps svc so the accounts it returns are mirrored into store. A nil
// logger uses the default one.
func New(svc client.Service, store Store, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}

	return &Service{Service: svc, store: store, log: log}
}

// Unwrap returns the wrapped service, so a caller can inspect optional
// capabilities or add its own overrides.
//
//nolint:ireturn // callers unwrap the decorator to inspect optional capabilities
func (s *Service) Unwrap() client.Service {
	return s.Service
}

// mirror ensures a's row. A failure is logged and left to the next sighting:
// the request that learned about the account is not the place to fail.
func (s *Service) mirror(ctx context.Context, a Account) {
	if a.ID == "" || a.Email == "" {
		return
	}
	if _, ok := s.seen.Load(a.ID); ok {
		return
	}
	if err := s.store.Ensure(context.WithoutCancel(ctx), a); err != nil {
		s.log.WarnContext(ctx, "mirror identity account", "user_id", a.ID, "error", err)

		return
	}
	s.seen.Store(a.ID, struct{}{})
}

// mirrorUser mirrors u.
func (s *Service) mirrorUser(ctx context.Context, u user.User) {
	s.mirror(ctx, Account{ID: u.ID, Email: u.Email.String(), Name: u.Name})
}

// mirrorResult mirrors the account of a completed sign-in.
func (s *Service) mirrorResult(ctx context.Context, res auth.Result) {
	if res.User != nil {
		s.mirror(ctx, Account{ID: res.User.ID, Email: res.User.Email, Name: res.User.Name})
	}
}

// mirrorClaims mirrors the account behind verified claims the first time it is
// seen, fetching it from the identity service. Service accounts carry no user.
func (s *Service) mirrorClaims(ctx context.Context, claims auth.Claims) {
	if claims.UserID == "" {
		return
	}
	if _, ok := s.seen.Load(claims.UserID); ok {
		return
	}
	if u, err := s.Service.GetUser(ctx, claims.UserID); err == nil {
		s.mirrorUser(ctx, u)
	}
}

// ValidateAccessToken verifies the token and mirrors its account.
func (s *Service) ValidateAccessToken(ctx context.Context, raw string) (auth.Claims, error) {
	claims, err := s.Service.ValidateAccessToken(ctx, raw)
	if err == nil {
		s.mirrorClaims(ctx, claims)
	}

	return claims, err //nolint:wrapcheck // the backend sentinels must reach the middleware untouched
}

// AuthenticatePAT verifies the token and mirrors its account.
func (s *Service) AuthenticatePAT(ctx context.Context, raw string) (auth.Claims, error) {
	claims, err := s.Service.AuthenticatePAT(ctx, raw)
	if err == nil {
		s.mirrorClaims(ctx, claims)
	}

	return claims, err //nolint:wrapcheck // the backend sentinels must reach the middleware untouched
}

// Login signs in and mirrors the account.
func (s *Service) Login(
	ctx context.Context, email, password string, device auth.DeviceInfo,
) (auth.Result, error) {
	res, err := s.Service.Login(ctx, email, password, device)
	if err == nil {
		s.mirrorResult(ctx, res)
	}

	return res, err //nolint:wrapcheck // the backend sentinels must reach the handler untouched
}

// CompleteTwoFA finishes a second-factor sign-in and mirrors the account.
func (s *Service) CompleteTwoFA(
	ctx context.Context, preAuthToken, code string, device auth.DeviceInfo,
) (auth.Result, error) {
	res, err := s.Service.CompleteTwoFA(ctx, preAuthToken, code, device)
	if err == nil {
		s.mirrorResult(ctx, res)
	}

	return res, err //nolint:wrapcheck // the backend sentinels must reach the handler untouched
}

// FinishWebAuthnLoginFor finishes a passkey sign-in and mirrors the account.
func (s *Service) FinishWebAuthnLoginFor(
	ctx context.Context, expectedUserID string, ceremony auth.LoginCeremony, assertion []byte, device auth.DeviceInfo,
) (auth.Result, error) {
	res, err := s.Service.FinishWebAuthnLoginFor(ctx, expectedUserID, ceremony, assertion, device)
	if err == nil {
		s.mirrorResult(ctx, res)
	}

	return res, err //nolint:wrapcheck // the backend sentinels must reach the handler untouched
}

// GetUser returns the account and mirrors it.
func (s *Service) GetUser(ctx context.Context, id string) (user.User, error) {
	u, err := s.Service.GetUser(ctx, id)
	if err == nil {
		s.mirrorUser(ctx, u)
	}

	return u, err //nolint:wrapcheck // the backend sentinels must reach the handler untouched
}

// FindUserByEmail returns the account and mirrors it, so an account picked by
// email has a row its data can reference.
func (s *Service) FindUserByEmail(ctx context.Context, email string) (user.User, error) {
	u, err := s.Service.FindUserByEmail(ctx, email)
	if err == nil {
		s.mirrorUser(ctx, u)
	}

	return u, err //nolint:wrapcheck // the backend sentinels must reach the handler untouched
}

// CreateUser creates the account and mirrors it.
func (s *Service) CreateUser(ctx context.Context, email, password, name string) (user.User, error) {
	u, err := s.Service.CreateUser(ctx, email, password, name)
	if err == nil {
		s.mirrorUser(ctx, u)
	}

	return u, err //nolint:wrapcheck // the backend sentinels must reach the handler untouched
}

// AdminDeleteUser deletes the account and retires its mirrored row.
func (s *Service) AdminDeleteUser(ctx context.Context, userID string) error {
	if err := s.Service.AdminDeleteUser(ctx, userID); err != nil {
		return err //nolint:wrapcheck // the backend sentinels must reach the handler untouched
	}
	s.seen.Delete(userID)
	if err := s.store.Forget(context.WithoutCancel(ctx), userID); err != nil {
		return fmt.Errorf("retire mirrored account: %w", err)
	}

	return nil
}
