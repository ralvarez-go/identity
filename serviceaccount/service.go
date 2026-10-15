package serviceaccount

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

const (
	// clientIDBytes is the entropy of a client id (hex encoded after the prefix).
	clientIDBytes = 12
	// secretBytes is the entropy of a client secret.
	secretBytes = 32
	// defaultPageLimit is the page size when the caller names none.
	defaultPageLimit = 50
	// maxPageLimit caps a page.
	maxPageLimit = 200
)

// Service holds the service-account use cases.
type Service struct {
	repo Repository
	now  func() time.Time
}

// NewService returns a Service over repo.
func NewService(repo Repository) *Service {
	return &Service{repo: repo, now: time.Now}
}

// Create makes a service account for appID and returns it with its secret. The
// secret is returned once and cannot be recovered; only a digest is stored.
func (s *Service) Create(ctx context.Context, appID, name string) (account Account, secret string, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Account{}, "", ErrInvalidName
	}

	clientID, err := randomHex(clientIDBytes)
	if err != nil {
		return Account{}, "", err
	}
	secret, err = newSecret()
	if err != nil {
		return Account{}, "", err
	}

	account, err = s.repo.Insert(ctx, Record{
		ID:         uuid.NewV7().String(),
		ClientID:   ClientIDPrefix + clientID,
		Name:       name,
		AppID:      appID,
		SecretHash: tokenhash.Sum(secret),
	})
	if err != nil {
		return Account{}, "", fmt.Errorf("serviceaccount: create: %w", err)
	}

	return account, secret, nil
}

// Authenticate checks a client id and secret and returns the account. Every
// failure (unknown id, wrong secret, revoked account) is ErrInvalidCredentials,
// and the digest comparison is constant time.
func (s *Service) Authenticate(ctx context.Context, clientID, secret string) (Account, error) {
	rec, err := s.repo.GetByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Burn a comparison so a missing id costs about what a wrong
			// secret does.
			_ = subtle.ConstantTimeCompare([]byte(tokenhash.Sum(secret)), []byte(tokenhash.Sum("")))

			return Account{}, ErrInvalidCredentials
		}

		return Account{}, fmt.Errorf("serviceaccount: authenticate: %w", err)
	}

	presented := tokenhash.Sum(secret)
	if subtle.ConstantTimeCompare([]byte(presented), []byte(rec.SecretHash)) != 1 || rec.RevokedAt != nil {
		return Account{}, ErrInvalidCredentials
	}

	// Last-used is best-effort: a failed write must not fail the exchange.
	_ = s.repo.TouchLastUsed(ctx, rec.ID, s.now())

	return rec.Account, nil
}

// RotateSecret replaces the account's secret and returns the new one. The old
// secret stops working immediately.
func (s *Service) RotateSecret(ctx context.Context, id string) (string, error) {
	secret, err := newSecret()
	if err != nil {
		return "", err
	}
	if err := s.repo.SetSecretHash(ctx, id, tokenhash.Sum(secret)); err != nil {
		return "", fmt.Errorf("serviceaccount: rotate secret: %w", err)
	}

	return secret, nil
}

// Revoke disables the account.
func (s *Service) Revoke(ctx context.Context, id string) error {
	if err := s.repo.Revoke(ctx, id); err != nil {
		return fmt.Errorf("serviceaccount: revoke: %w", err)
	}

	return nil
}

// List returns one page of an application's accounts and the cursor for the
// next page (empty on the last).
func (s *Service) List(ctx context.Context, appID string, page Page) (accounts []Account, next string, err error) {
	limit := page.Limit
	switch {
	case limit <= 0:
		limit = defaultPageLimit
	case limit > maxPageLimit:
		limit = maxPageLimit
	}

	rows, err := s.repo.List(ctx, appID, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("serviceaccount: list: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		next = rows[len(rows)-1].ID
	}

	return rows, next, nil
}

// newSecret returns a URL-safe random client secret.
func newSecret() (string, error) {
	buf := make([]byte, secretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("serviceaccount: generate secret: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// randomHex returns n random bytes hex-encoded.
func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("serviceaccount: generate client id: %w", err)
	}

	return hex.EncodeToString(buf), nil
}
