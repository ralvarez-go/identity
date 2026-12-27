package oauth

import (
	"context"
	"errors"
	"time"
)

// Store errors.
var (
	ErrNotFound       = errors.New("oauth: not found")
	ErrCodeInvalid    = errors.New("oauth: authorization code invalid, expired, or used")
	ErrRefreshInvalid = errors.New("oauth: refresh token invalid or expired")
	ErrRefreshReused  = errors.New("oauth: refresh token reuse detected")
)

// Store persists OAuth 2.1 resources, pre-registered clients, codes,
// rotating refresh tokens, and user consents.
type Store interface { //nolint:interfacebloat // resources, clients, codes, refresh tokens and consents are one persistence port
	UpsertResource(ctx context.Context, res Resource) error
	GetResource(ctx context.Context, uri string) (Resource, error)
	ListResources(ctx context.Context) ([]Resource, error)

	UpsertClient(ctx context.Context, client Client) error
	GetClient(ctx context.Context, clientID string) (Client, error)
	ListClients(ctx context.Context) ([]Client, error)

	CreateAuthCode(ctx context.Context, code AuthCode) error
	ConsumeAuthCode(ctx context.Context, codeHash string, now time.Time) (AuthCode, error)

	CreateRefreshToken(ctx context.Context, tok RefreshToken) error
	RotateRefreshToken(ctx context.Context, oldHash string, next RefreshToken, now time.Time) (RefreshToken, error)
	// RevokeRefreshToken revokes the refresh token family matching tokenHash when
	// owned by clientID. Unknown, already-revoked, or foreign tokens return nil
	// per RFC 7009 so callers cannot probe token existence.
	RevokeRefreshToken(ctx context.Context, clientID, tokenHash string, now time.Time) error

	// ListUserGrants returns one live record per refresh-token family of userID,
	// newest first, excluding revoked and expired families.
	ListUserGrants(ctx context.Context, userID string, now time.Time) ([]RefreshToken, error)
	// RevokeUserGrantFamily revokes every live token of one family owned by
	// userID and forgets the consent remembered for its client and application,
	// or returns ErrNotFound when the family is not live for that user.
	RevokeUserGrantFamily(ctx context.Context, userID, familyID string, now time.Time) error
	// RevokeAllUserGrants revokes every live refresh-token family of userID.
	RevokeAllUserGrants(ctx context.Context, userID string, now time.Time) error

	// ListGrantsByApplications returns one live record per refresh-token family
	// bound to any of appIDs, newest first.
	ListGrantsByApplications(ctx context.Context, appIDs []string, now time.Time) ([]RefreshToken, error)
	// RevokeGrantFamilyInApplications revokes one live family bound to any of
	// appIDs and returns the family's user id, or ErrNotFound when it is not live
	// in those applications. It also forgets the family's remembered consent.
	RevokeGrantFamilyInApplications(
		ctx context.Context, appIDs []string, familyID string, now time.Time,
	) (string, error)
	// RevokeGrantsByApplications revokes every live family bound to any of appIDs
	// and returns how many families ended.
	RevokeGrantsByApplications(ctx context.Context, appIDs []string, now time.Time) (int, error)

	GetConsent(ctx context.Context, userID, clientID, appID string) (Consent, error)
	SaveConsent(ctx context.Context, consent Consent) error
	ListUserConsents(ctx context.Context, userID string) ([]Consent, error)
	DeleteConsent(ctx context.Context, userID, clientID, appID string) error

	PruneExpired(ctx context.Context, before time.Time) error
}
