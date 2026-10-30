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

	"github.com/ralvarezdev/identity/v2/scope"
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
	// refuseLegacy makes Authenticate refuse a client id with no pool prefix.
	refuseLegacy bool
}

// Option configures a Service.
type Option func(*Service)

// Authentication is the outcome of AuthenticateDetailed: the account and which
// credentials got it in, so the audit can say whether an old secret or an old client
// id is still in use.
type Authentication struct {
	Account Account
	// UsedPreviousSecret is true when the secret was the one kept by a rotation with overlap.
	UsedPreviousSecret bool
	// UsedLegacyClientID is true when the client id was the account's pre-prefix id.
	UsedLegacyClientID bool
}

// Renamed is one account PrefixAccounts moved (or, in a dry run, would move).
type Renamed struct {
	ID          string
	OldClientID string
	NewClientID string
}

// WithClock replaces the time source, for tests.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithLegacyClientIDs says whether Authenticate accepts the client ids accounts had
// before the pool prefix (no dot). It is true by default, so a single-pool instance
// keeps working; a multi-pool instance turns it off, or keeps it on only while it
// migrates its accounts to prefixed ids.
func WithLegacyClientIDs(allow bool) Option {
	return func(s *Service) { s.refuseLegacy = !allow }
}

// NewService returns a Service over repo.
func NewService(repo Repository, opts ...Option) *Service {
	s := &Service{repo: repo, now: time.Now}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// Create makes a service account for appID in the pool on the context (the default
// pool when there is none) and returns it with its secret. Its client id is
// "<pool id>.<random>". The secret is returned once and cannot be recovered; only a
// digest is stored.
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
		ClientID:   FormatClientID(scope.Pool(ctx), clientID),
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
	auth, err := s.AuthenticateDetailed(ctx, clientID, secret)
	if err != nil {
		return Account{}, err
	}

	return auth.Account, nil
}

// AuthenticateDetailed is Authenticate that also reports whether the previous secret
// (kept by a rotation with overlap) or the legacy client id was the one presented.
func (s *Service) AuthenticateDetailed(ctx context.Context, clientID, secret string) (Authentication, error) {
	if !s.routable(ctx, clientID) {
		burn(secret)

		return Authentication{}, ErrInvalidCredentials
	}
	rec, err := s.repo.GetByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Burn a comparison so a missing id costs about what a wrong
			// secret does.
			burn(secret)

			return Authentication{}, ErrInvalidCredentials
		}

		return Authentication{}, fmt.Errorf("serviceaccount: authenticate: %w", err)
	}

	now := s.now()
	presented := tokenhash.Sum(secret)
	// Both digests are always compared, so the time does not say whether an overlap is open.
	currentOK := subtle.ConstantTimeCompare([]byte(presented), []byte(rec.SecretHash)) == 1
	previousOK := subtle.ConstantTimeCompare([]byte(presented), []byte(rec.PreviousSecretHash)) == 1 &&
		rec.PreviousSecretHash != "" && rec.PreviousUntil != nil && now.Before(*rec.PreviousUntil)
	usedLegacy := clientID != rec.ClientID
	legacyOK := !usedLegacy || (rec.LegacyUntil != nil && now.Before(*rec.LegacyUntil))
	if (!currentOK && !previousOK) || rec.RevokedAt != nil || !legacyOK {
		return Authentication{}, ErrInvalidCredentials
	}

	// Last-used is best-effort: a failed write must not fail the exchange.
	_ = s.repo.TouchLastUsed(ctx, rec.ID, now)

	return Authentication{
		Account:            rec.Account,
		UsedPreviousSecret: !currentOK,
		UsedLegacyClientID: usedLegacy,
	}, nil
}

// routable reports whether clientID may be looked up in the pool on the context: a
// prefixed id must name that pool, and a legacy id is allowed only while the service
// accepts them. A malformed id never is.
func (s *Service) routable(ctx context.Context, clientID string) bool {
	if pool, ok := ParseClientID(clientID); ok {
		return pool == scope.Pool(ctx)
	}

	return IsLegacyClientID(clientID) && !s.refuseLegacy
}

// burn spends a constant-time comparison, so a refused id costs about what a wrong
// secret does.
func burn(secret string) {
	_ = subtle.ConstantTimeCompare([]byte(tokenhash.Sum(secret)), []byte(tokenhash.Sum("")))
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

// Lookup returns the live account with the client id (current or legacy) in the pool on
// the context, without a secret: it is how a verified token is tied back to its account.
// An unknown or revoked account is ErrInvalidCredentials.
func (s *Service) Lookup(ctx context.Context, clientID string) (Account, error) {
	if !s.routable(ctx, clientID) {
		return Account{}, ErrInvalidCredentials
	}
	rec, err := s.repo.GetByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Account{}, ErrInvalidCredentials
		}

		return Account{}, fmt.Errorf("serviceaccount: lookup: %w", err)
	}
	if rec.RevokedAt != nil {
		return Account{}, ErrInvalidCredentials
	}

	return rec.Account, nil
}

// RotateSecretKeepPrevious replaces the account's secret and returns the new one. The
// previous secret also authenticates for keep; zero or less (the answer to a leak)
// cuts it at once, like RotateSecret. It is ErrNotSupported over a repository that cannot
// keep a previous secret.
func (s *Service) RotateSecretKeepPrevious(ctx context.Context, id string, keep time.Duration) (string, error) {
	if keep <= 0 {
		return s.RotateSecret(ctx, id)
	}
	rotator, ok := s.repo.(OverlapRotator)
	if !ok {
		return "", ErrNotSupported
	}
	secret, err := newSecret()
	if err != nil {
		return "", err
	}
	if err = rotator.SetSecretHashKeepPrevious(ctx, id, tokenhash.Sum(secret), s.now().Add(keep)); err != nil {
		return "", fmt.Errorf("serviceaccount: rotate secret with overlap: %w", err)
	}

	return secret, nil
}

// RevokeAllForApplication revokes every live account of appID in the pool on the context
// and returns how many it revoked. Call it when an application is removed or its
// credentials are suspected leaked.
func (s *Service) RevokeAllForApplication(ctx context.Context, appID string) (int, error) {
	revoker, ok := s.repo.(ApplicationRevoker)
	if !ok {
		return 0, ErrNotSupported
	}
	n, err := revoker.RevokeApplication(ctx, appID)
	if err != nil {
		return 0, fmt.Errorf("serviceaccount: revoke application accounts: %w", err)
	}

	return n, nil
}

// PrefixAccounts gives every live account of the pool on the context that still has a
// legacy client id the pool-prefixed one, and keeps the old id valid for legacyTTL. With
// dryRun it only reports what it would do. It is ErrNotSupported over a repository without
// the Prefixer capability.
func (s *Service) PrefixAccounts(ctx context.Context, legacyTTL time.Duration, dryRun bool) ([]Renamed, error) {
	prefixer, ok := s.repo.(Prefixer)
	if !ok {
		return nil, ErrNotSupported
	}
	pool := scope.Pool(ctx)
	until := s.now().Add(legacyTTL)

	var out []Renamed
	// The set shrinks as accounts move, so a dry run pages by cursor and a real run by cursor too.
	for after := ""; ; {
		page, err := prefixer.ListUnprefixed(ctx, Page{After: after, Limit: maxPageLimit})
		if err != nil {
			return out, fmt.Errorf("serviceaccount: list unprefixed: %w", err)
		}
		for _, acc := range page {
			random, err := randomHex(clientIDBytes)
			if err != nil {
				return out, err
			}
			renamed := Renamed{ID: acc.ID, OldClientID: acc.ClientID, NewClientID: FormatClientID(pool, random)}
			if !dryRun {
				if err = prefixer.SetClientID(ctx, acc.ID, acc.ClientID, renamed.NewClientID, until); err != nil {
					return out, fmt.Errorf("serviceaccount: prefix %s: %w", acc.ID, err)
				}
			}
			out = append(out, renamed)
		}
		if len(page) < maxPageLimit {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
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
