// Package postgres implements oauth.Store over Postgres using sqlc.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/identity/v3/oauth"
	"go.ralva.dev/identity/v3/oauth/postgres/db"
)

var _ oauth.Store = (*Store)(nil)

// Store is the Postgres-backed oauth.Store.
type Store struct {
	pool *pgxpool.Pool
	q    *db.Queries
}

// New returns a Store backed by pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, q: db.New(pool)}
}

// UpsertResource saves or updates a protected resource mapping.
func (s *Store) UpsertResource(ctx context.Context, res oauth.Resource) error {
	err := s.q.UpsertOAuthResource(ctx, db.UpsertOAuthResourceParams{
		Resource:      res.URI,
		ApplicationID: res.ApplicationID,
		AllowedScopes: nonNilSlice(res.AllowedScopes),
		CimdEnabled:   res.CIMDEnabled,
		CreatedAt:     res.CreatedAt,
	})
	if err != nil {
		return fmt.Errorf("postgres: upsert oauth resource: %w", err)
	}

	return nil
}

// GetResource returns the resource for uri or oauth.ErrNotFound.
func (s *Store) GetResource(ctx context.Context, uri string) (oauth.Resource, error) {
	row, err := s.q.GetOAuthResource(ctx, uri)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return oauth.Resource{}, oauth.ErrNotFound
		}

		return oauth.Resource{}, fmt.Errorf("postgres: get oauth resource: %w", err)
	}

	return oauth.Resource{
		URI:           row.Resource,
		ApplicationID: row.ApplicationID,
		AllowedScopes: row.AllowedScopes,
		CIMDEnabled:   row.CimdEnabled,
		CreatedAt:     row.CreatedAt,
	}, nil
}

// ListResources returns all registered resources ordered by URI.
func (s *Store) ListResources(ctx context.Context) ([]oauth.Resource, error) {
	rows, err := s.q.ListOAuthResources(ctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: list oauth resources: %w", err)
	}
	out := make([]oauth.Resource, 0, len(rows))
	for _, row := range rows {
		out = append(out, oauth.Resource{
			URI:           row.Resource,
			ApplicationID: row.ApplicationID,
			AllowedScopes: row.AllowedScopes,
			CIMDEnabled:   row.CimdEnabled,
			CreatedAt:     row.CreatedAt,
		})
	}

	return out, nil
}

// UpsertClient saves or updates a pre-registered OAuth client.
func (s *Store) UpsertClient(ctx context.Context, client oauth.Client) error {
	err := s.q.UpsertOAuthClient(ctx, db.UpsertOAuthClientParams{
		ClientID:         client.ID,
		ApplicationID:    client.ApplicationID,
		Name:             client.Name,
		ClientSecretHash: client.SecretHash,
		RedirectUris:     nonNilSlice(client.RedirectURIs),
		AllowedResources: nonNilSlice(client.AllowedResources),
		AllowedScopes:    nonNilSlice(client.AllowedScopes),
		CreatedAt:        client.CreatedAt,
	})
	if err != nil {
		return fmt.Errorf("postgres: upsert oauth client: %w", err)
	}

	return nil
}

// GetClient returns the pre-registered client or oauth.ErrNotFound.
func (s *Store) GetClient(ctx context.Context, clientID string) (oauth.Client, error) {
	row, err := s.q.GetOAuthClient(ctx, clientID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return oauth.Client{}, oauth.ErrNotFound
		}

		return oauth.Client{}, fmt.Errorf("postgres: get oauth client: %w", err)
	}

	return oauth.Client{
		ID:               row.ClientID,
		ApplicationID:    row.ApplicationID,
		Name:             row.Name,
		SecretHash:       row.ClientSecretHash,
		RedirectURIs:     row.RedirectUris,
		AllowedResources: row.AllowedResources,
		AllowedScopes:    row.AllowedScopes,
		CreatedAt:        row.CreatedAt,
	}, nil
}

// ListClients returns all pre-registered clients ordered by ID.
func (s *Store) ListClients(ctx context.Context) ([]oauth.Client, error) {
	rows, err := s.q.ListOAuthClients(ctx)
	if err != nil {
		return nil, fmt.Errorf("postgres: list oauth clients: %w", err)
	}
	out := make([]oauth.Client, 0, len(rows))
	for _, row := range rows {
		out = append(out, oauth.Client{
			ID:               row.ClientID,
			ApplicationID:    row.ApplicationID,
			Name:             row.Name,
			SecretHash:       row.ClientSecretHash,
			RedirectURIs:     row.RedirectUris,
			AllowedResources: row.AllowedResources,
			AllowedScopes:    row.AllowedScopes,
			CreatedAt:        row.CreatedAt,
		})
	}

	return out, nil
}

// CreateAuthCode persists a single-use authorization code.
func (s *Store) CreateAuthCode(ctx context.Context, code oauth.AuthCode) error {
	err := s.q.CreateOAuthAuthorizationCode(ctx, db.CreateOAuthAuthorizationCodeParams{
		CodeHash:            code.CodeHash,
		ClientID:            code.ClientID,
		ApplicationID:       code.ApplicationID,
		UserID:              code.UserID,
		RedirectUri:         code.RedirectURI,
		Resource:            code.Resource,
		Scopes:              nonNilSlice(code.Scopes),
		CodeChallenge:       code.CodeChallenge,
		CodeChallengeMethod: code.CodeChallengeMethod,
		AuthTime:            code.AuthTime,
		ExpiresAt:           code.ExpiresAt,
	})
	if err != nil {
		return fmt.Errorf("postgres: create auth code: %w", err)
	}

	return nil
}

// ConsumeAuthCode atomically marks an unused, unexpired code as used.
func (s *Store) ConsumeAuthCode(ctx context.Context, codeHash string, now time.Time) (oauth.AuthCode, error) {
	row, err := s.q.ConsumeOAuthAuthorizationCode(ctx, db.ConsumeOAuthAuthorizationCodeParams{
		CodeHash: codeHash,
		UsedAt:   pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return oauth.AuthCode{}, oauth.ErrCodeInvalid
		}

		return oauth.AuthCode{}, fmt.Errorf("postgres: consume auth code: %w", err)
	}

	return oauth.AuthCode{
		CodeHash:            row.CodeHash,
		ClientID:            row.ClientID,
		ApplicationID:       row.ApplicationID,
		UserID:              row.UserID,
		RedirectURI:         row.RedirectUri,
		Resource:            row.Resource,
		Scopes:              row.Scopes,
		CodeChallenge:       row.CodeChallenge,
		CodeChallengeMethod: row.CodeChallengeMethod,
		AuthTime:            row.AuthTime,
		ExpiresAt:           row.ExpiresAt,
	}, nil
}

// CreateRefreshToken inserts a rotating refresh token.
func (s *Store) CreateRefreshToken(ctx context.Context, tok oauth.RefreshToken) error {
	err := s.q.CreateOAuthRefreshToken(ctx, db.CreateOAuthRefreshTokenParams{
		TokenHash:     tok.TokenHash,
		FamilyID:      tok.FamilyID,
		ClientID:      tok.ClientID,
		ApplicationID: tok.ApplicationID,
		UserID:        tok.UserID,
		Resource:      tok.Resource,
		Scopes:        nonNilSlice(tok.Scopes),
		AuthTime:      tok.AuthTime,
		ExpiresAt:     tok.ExpiresAt,
	})
	if err != nil {
		return fmt.Errorf("postgres: create refresh token: %w", err)
	}

	return nil
}

// RotateRefreshToken atomically revokes oldHash and creates next inside one
// transaction. Reuse of a revoked token revokes the entire family.
func (s *Store) RotateRefreshToken(
	ctx context.Context, oldHash string, next oauth.RefreshToken, now time.Time,
) (oauth.RefreshToken, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return oauth.RefreshToken{}, fmt.Errorf("postgres: begin rotate tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := s.q.WithTx(tx)
	row, err := q.GetOAuthRefreshToken(ctx, oldHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return oauth.RefreshToken{}, oauth.ErrRefreshInvalid
		}

		return oauth.RefreshToken{}, fmt.Errorf("postgres: get refresh token: %w", err)
	}

	revokedTS := pgtype.Timestamptz{Time: now, Valid: true}
	if row.RevokedAt.Valid {
		_ = q.RevokeOAuthRefreshFamily(ctx, db.RevokeOAuthRefreshFamilyParams{
			FamilyID:  row.FamilyID,
			RevokedAt: revokedTS,
		})
		_ = tx.Commit(ctx)

		return oauth.RefreshToken{}, fmt.Errorf("%w: family %s revoked", oauth.ErrRefreshReused, row.FamilyID)
	}
	if !row.ExpiresAt.After(now) {
		return oauth.RefreshToken{}, oauth.ErrRefreshInvalid
	}

	updated, err := q.RevokeOAuthRefreshToken(ctx, db.RevokeOAuthRefreshTokenParams{
		TokenHash: oldHash,
		RevokedAt: revokedTS,
	})
	if err != nil {
		return oauth.RefreshToken{}, fmt.Errorf("postgres: revoke refresh token: %w", err)
	}
	if updated == 0 {
		_ = q.RevokeOAuthRefreshFamily(ctx, db.RevokeOAuthRefreshFamilyParams{
			FamilyID:  row.FamilyID,
			RevokedAt: revokedTS,
		})
		_ = tx.Commit(ctx)

		return oauth.RefreshToken{}, fmt.Errorf("%w: family %s revoked", oauth.ErrRefreshReused, row.FamilyID)
	}

	err = q.CreateOAuthRefreshToken(ctx, db.CreateOAuthRefreshTokenParams{
		TokenHash:     next.TokenHash,
		FamilyID:      row.FamilyID,
		ClientID:      row.ClientID,
		ApplicationID: row.ApplicationID,
		UserID:        row.UserID,
		Resource:      row.Resource,
		Scopes:        nonNilSlice(row.Scopes),
		AuthTime:      row.AuthTime,
		ExpiresAt:     next.ExpiresAt,
	})
	if err != nil {
		return oauth.RefreshToken{}, fmt.Errorf("postgres: create rotated refresh token: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return oauth.RefreshToken{}, fmt.Errorf("postgres: commit rotate tx: %w", err)
	}

	return oauth.RefreshToken{
		TokenHash:     row.TokenHash,
		FamilyID:      row.FamilyID,
		ClientID:      row.ClientID,
		ApplicationID: row.ApplicationID,
		UserID:        row.UserID,
		Resource:      row.Resource,
		Scopes:        row.Scopes,
		AuthTime:      row.AuthTime,
		ExpiresAt:     row.ExpiresAt,
	}, nil
}

// RevokeRefreshToken atomically revokes the refresh token family matching
// tokenHash when owned by clientID. Missing, already-revoked, or foreign tokens
// are no-ops per RFC 7009.
func (s *Store) RevokeRefreshToken(ctx context.Context, clientID, tokenHash string, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres: begin revoke tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := s.q.WithTx(tx)
	row, err := q.GetOAuthRefreshToken(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}

		return fmt.Errorf("postgres: get refresh token for revoke: %w", err)
	}
	if row.ClientID != clientID || row.RevokedAt.Valid {
		return nil
	}
	if err := q.RevokeOAuthRefreshFamily(ctx, db.RevokeOAuthRefreshFamilyParams{
		FamilyID:  row.FamilyID,
		RevokedAt: pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		return fmt.Errorf("postgres: revoke refresh family: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit revoke tx: %w", err)
	}

	return nil
}

// GetConsent returns the saved consent for user+client+app or ErrNotFound.
func (s *Store) GetConsent(ctx context.Context, userID, clientID, appID string) (oauth.Consent, error) {
	row, err := s.q.GetOAuthConsent(ctx, db.GetOAuthConsentParams{
		UserID:        userID,
		ClientID:      clientID,
		ApplicationID: appID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return oauth.Consent{}, oauth.ErrNotFound
		}

		return oauth.Consent{}, fmt.Errorf("postgres: get consent: %w", err)
	}

	return oauth.Consent{
		UserID:        row.UserID,
		ClientID:      row.ClientID,
		ApplicationID: row.ApplicationID,
		Scopes:        row.Scopes,
		GrantedAt:     row.GrantedAt,
	}, nil
}

// SaveConsent inserts or updates user consent.
func (s *Store) SaveConsent(ctx context.Context, consent oauth.Consent) error {
	err := s.q.UpsertOAuthConsent(ctx, db.UpsertOAuthConsentParams{
		UserID:        consent.UserID,
		ClientID:      consent.ClientID,
		ApplicationID: consent.ApplicationID,
		Scopes:        nonNilSlice(consent.Scopes),
		GrantedAt:     consent.GrantedAt,
	})
	if err != nil {
		return fmt.Errorf("postgres: save consent: %w", err)
	}

	return nil
}

// PruneExpired removes codes and refresh tokens expired before before.
func (s *Store) PruneExpired(ctx context.Context, before time.Time) error {
	if err := s.q.PruneOAuthCodes(ctx, before); err != nil {
		return fmt.Errorf("postgres: prune oauth codes: %w", err)
	}
	if err := s.q.PruneOAuthRefreshTokens(ctx, before); err != nil {
		return fmt.Errorf("postgres: prune oauth refresh tokens: %w", err)
	}

	return nil
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}

	return in
}
