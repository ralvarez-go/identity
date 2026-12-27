// Package memory implements oauth.Store in memory for tests and no-DSN mode.
package memory

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"go.ralva.dev/identity/v3/oauth"
)

var _ oauth.Store = (*Store)(nil)

type consentKey struct {
	userID   string
	clientID string
	appID    string
}

// Store is a thread-safe in-memory oauth.Store.
type Store struct {
	resources map[string]oauth.Resource
	clients   map[string]oauth.Client
	codes     map[string]oauth.AuthCode
	refresh   map[string]oauth.RefreshToken
	consents  map[consentKey]oauth.Consent
	mu        sync.Mutex
}

// New returns an empty in-memory Store.
func New() *Store {
	return &Store{
		resources: make(map[string]oauth.Resource),
		clients:   make(map[string]oauth.Client),
		codes:     make(map[string]oauth.AuthCode),
		refresh:   make(map[string]oauth.RefreshToken),
		consents:  make(map[consentKey]oauth.Consent),
	}
}

// UpsertResource saves or updates a resource mapping.
func (s *Store) UpsertResource(_ context.Context, res oauth.Resource) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	res.AllowedScopes = slices.Clone(res.AllowedScopes)
	s.resources[res.URI] = res

	return nil
}

// GetResource returns the resource for uri or oauth.ErrNotFound.
func (s *Store) GetResource(_ context.Context, uri string) (oauth.Resource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, ok := s.resources[uri]
	if !ok {
		return oauth.Resource{}, oauth.ErrNotFound
	}
	res.AllowedScopes = slices.Clone(res.AllowedScopes)

	return res, nil
}

// ListResources returns all registered resources sorted by URI.
func (s *Store) ListResources(_ context.Context) ([]oauth.Resource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]oauth.Resource, 0, len(s.resources))
	for _, res := range s.resources {
		res.AllowedScopes = slices.Clone(res.AllowedScopes)
		out = append(out, res)
	}
	slices.SortFunc(out, func(a, b oauth.Resource) int {
		if a.URI < b.URI {
			return -1
		}
		if a.URI > b.URI {
			return 1
		}

		return 0
	})

	return out, nil
}

// UpsertClient saves or updates a pre-registered OAuth client.
func (s *Store) UpsertClient(_ context.Context, client oauth.Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	client.RedirectURIs = slices.Clone(client.RedirectURIs)
	client.AllowedResources = slices.Clone(client.AllowedResources)
	client.AllowedScopes = slices.Clone(client.AllowedScopes)
	s.clients[client.ID] = client

	return nil
}

// GetClient returns the pre-registered client or oauth.ErrNotFound.
func (s *Store) GetClient(_ context.Context, clientID string) (oauth.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	client, ok := s.clients[clientID]
	if !ok {
		return oauth.Client{}, oauth.ErrNotFound
	}
	client.RedirectURIs = slices.Clone(client.RedirectURIs)
	client.AllowedResources = slices.Clone(client.AllowedResources)
	client.AllowedScopes = slices.Clone(client.AllowedScopes)

	return client, nil
}

// ListClients returns all pre-registered clients sorted by ID.
func (s *Store) ListClients(_ context.Context) ([]oauth.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]oauth.Client, 0, len(s.clients))
	for _, c := range s.clients {
		c.RedirectURIs = slices.Clone(c.RedirectURIs)
		c.AllowedResources = slices.Clone(c.AllowedResources)
		c.AllowedScopes = slices.Clone(c.AllowedScopes)
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b oauth.Client) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}

		return 0
	})

	return out, nil
}

// CreateAuthCode stores a single-use authorization code.
func (s *Store) CreateAuthCode(_ context.Context, code oauth.AuthCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	code.Scopes = slices.Clone(code.Scopes)
	s.codes[code.CodeHash] = code

	return nil
}

// ConsumeAuthCode marks codeHash used atomically if unexpired and unused.
func (s *Store) ConsumeAuthCode(_ context.Context, codeHash string, now time.Time) (oauth.AuthCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	code, ok := s.codes[codeHash]
	if !ok || code.UsedAt != nil || !code.ExpiresAt.After(now) {
		return oauth.AuthCode{}, oauth.ErrCodeInvalid
	}
	used := now
	code.UsedAt = &used
	s.codes[codeHash] = code
	code.Scopes = slices.Clone(code.Scopes)

	return code, nil
}

// CreateRefreshToken stores a new rotating refresh token.
func (s *Store) CreateRefreshToken(_ context.Context, tok oauth.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tok.Scopes = slices.Clone(tok.Scopes)
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = tok.AuthTime
	}
	s.refresh[tok.TokenHash] = tok

	return nil
}

// RotateRefreshToken consumes oldHash and inserts next. Presenting an
// already-revoked token revokes the entire token family.
func (s *Store) RotateRefreshToken(
	_ context.Context, oldHash string, next oauth.RefreshToken, now time.Time,
) (oauth.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev, ok := s.refresh[oldHash]
	if !ok {
		return oauth.RefreshToken{}, oauth.ErrRefreshInvalid
	}
	if prev.RevokedAt != nil {
		for k, v := range s.refresh {
			if v.FamilyID == prev.FamilyID && v.RevokedAt == nil {
				revoked := now
				v.RevokedAt = &revoked
				s.refresh[k] = v
			}
		}

		return oauth.RefreshToken{}, fmt.Errorf("%w: family %s revoked", oauth.ErrRefreshReused, prev.FamilyID)
	}
	if !prev.ExpiresAt.After(now) {
		return oauth.RefreshToken{}, oauth.ErrRefreshInvalid
	}

	revoked := now
	created := prev.CreatedAt
	if created.IsZero() {
		created = prev.AuthTime
	}
	prev.RevokedAt = &revoked
	s.refresh[oldHash] = prev

	next.FamilyID = prev.FamilyID
	next.ClientID = prev.ClientID
	next.ApplicationID = prev.ApplicationID
	next.UserID = prev.UserID
	next.Resource = prev.Resource
	next.Scopes = slices.Clone(prev.Scopes)
	next.AuthTime = prev.AuthTime
	next.CreatedAt = created
	next.LastUsedAt = now
	if next.UserAgent == "" {
		next.UserAgent = prev.UserAgent
	}
	if next.IP == "" {
		next.IP = prev.IP
	}
	s.refresh[next.TokenHash] = next

	prev.Scopes = slices.Clone(prev.Scopes)

	return prev, nil
}

// RevokeRefreshToken revokes the family containing tokenHash when owned by
// clientID. Missing, already-revoked, or foreign tokens are no-ops per RFC 7009.
func (s *Store) RevokeRefreshToken(_ context.Context, clientID, tokenHash string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	target, ok := s.refresh[tokenHash]
	if !ok || target.ClientID != clientID || target.RevokedAt != nil {
		return nil
	}
	for k, v := range s.refresh {
		if v.FamilyID == target.FamilyID && v.RevokedAt == nil {
			revoked := now
			v.RevokedAt = &revoked
			s.refresh[k] = v
		}
	}

	return nil
}

// ListUserGrants returns one live record per family of userID, newest first.
func (s *Store) ListUserGrants(_ context.Context, userID string, now time.Time) ([]oauth.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	newest := make(map[string]oauth.RefreshToken)
	for _, tok := range s.refresh {
		if tok.UserID != userID || tok.RevokedAt != nil || !tok.ExpiresAt.After(now) {
			continue
		}
		if cur, ok := newest[tok.FamilyID]; !ok || tok.ExpiresAt.After(cur.ExpiresAt) {
			newest[tok.FamilyID] = tok
		}
	}
	out := make([]oauth.RefreshToken, 0, len(newest))
	for _, tok := range newest {
		tok.Scopes = slices.Clone(tok.Scopes)
		out = append(out, tok)
	}
	slices.SortFunc(out, func(a, b oauth.RefreshToken) int {
		if !a.CreatedAt.Equal(b.CreatedAt) {
			if a.CreatedAt.After(b.CreatedAt) {
				return -1
			}

			return 1
		}
		if a.FamilyID < b.FamilyID {
			return -1
		}
		if a.FamilyID > b.FamilyID {
			return 1
		}

		return 0
	})

	return out, nil
}

// RevokeUserGrantFamily revokes every live token of one family of userID, or
// returns oauth.ErrNotFound when the family is not live for that user.
func (s *Store) RevokeUserGrantFamily(_ context.Context, userID, familyID string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var target oauth.RefreshToken
	live := false
	for _, tok := range s.refresh {
		if tok.UserID == userID && tok.FamilyID == familyID && tok.RevokedAt == nil && tok.ExpiresAt.After(now) {
			target, live = tok, true
			break
		}
	}
	if !live {
		return oauth.ErrNotFound
	}
	for k, tok := range s.refresh {
		if tok.UserID == userID && tok.FamilyID == familyID && tok.RevokedAt == nil {
			revoked := now
			tok.RevokedAt = &revoked
			s.refresh[k] = tok
		}
	}
	delete(s.consents, consentKey{userID: userID, clientID: target.ClientID, appID: target.ApplicationID})

	return nil
}

// RevokeAllUserGrants revokes every live token family of userID.
func (s *Store) RevokeAllUserGrants(_ context.Context, userID string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for k, tok := range s.refresh {
		if tok.UserID == userID && tok.RevokedAt == nil {
			revoked := now
			tok.RevokedAt = &revoked
			s.refresh[k] = tok
		}
	}

	return nil
}

// ListGrantsByApplications returns one live record per family bound to any of
// appIDs, newest first.
func (s *Store) ListGrantsByApplications(
	_ context.Context, appIDs []string, now time.Time,
) ([]oauth.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	allowed := make(map[string]bool, len(appIDs))
	for _, id := range appIDs {
		allowed[id] = true
	}
	newest := make(map[string]oauth.RefreshToken)
	for _, tok := range s.refresh {
		if !allowed[tok.ApplicationID] || tok.RevokedAt != nil || !tok.ExpiresAt.After(now) {
			continue
		}
		if cur, ok := newest[tok.FamilyID]; !ok || tok.ExpiresAt.After(cur.ExpiresAt) {
			newest[tok.FamilyID] = tok
		}
	}
	out := make([]oauth.RefreshToken, 0, len(newest))
	for _, tok := range newest {
		tok.Scopes = slices.Clone(tok.Scopes)
		out = append(out, tok)
	}
	slices.SortFunc(out, func(a, b oauth.RefreshToken) int {
		if !a.CreatedAt.Equal(b.CreatedAt) {
			if a.CreatedAt.After(b.CreatedAt) {
				return -1
			}

			return 1
		}
		if a.FamilyID < b.FamilyID {
			return -1
		}
		if a.FamilyID > b.FamilyID {
			return 1
		}

		return 0
	})

	return out, nil
}

// RevokeGrantFamilyInApplications revokes one live family bound to any of
// appIDs and returns its user id.
func (s *Store) RevokeGrantFamilyInApplications(
	_ context.Context, appIDs []string, familyID string, now time.Time,
) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	allowed := make(map[string]bool, len(appIDs))
	for _, id := range appIDs {
		allowed[id] = true
	}
	var target oauth.RefreshToken
	for _, tok := range s.refresh {
		if tok.FamilyID == familyID && allowed[tok.ApplicationID] && tok.RevokedAt == nil && tok.ExpiresAt.After(now) {
			target = tok
			break
		}
	}
	if target.UserID == "" {
		return "", oauth.ErrNotFound
	}
	for k, tok := range s.refresh {
		if tok.FamilyID == familyID && tok.RevokedAt == nil {
			revoked := now
			tok.RevokedAt = &revoked
			s.refresh[k] = tok
		}
	}
	delete(s.consents, consentKey{userID: target.UserID, clientID: target.ClientID, appID: target.ApplicationID})

	return target.UserID, nil
}

// RevokeGrantsByApplications revokes every live family bound to any of appIDs
// and returns how many families ended.
func (s *Store) RevokeGrantsByApplications(
	_ context.Context, appIDs []string, now time.Time,
) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	allowed := make(map[string]bool, len(appIDs))
	for _, id := range appIDs {
		allowed[id] = true
	}
	families := make(map[string]bool)
	for _, tok := range s.refresh {
		if allowed[tok.ApplicationID] && tok.RevokedAt == nil && tok.ExpiresAt.After(now) {
			families[tok.FamilyID] = true
		}
	}
	for family := range families {
		for k, tok := range s.refresh {
			if tok.FamilyID == family && tok.RevokedAt == nil {
				revoked := now
				tok.RevokedAt = &revoked
				s.refresh[k] = tok
			}
		}
	}

	return len(families), nil
}

// GetConsent returns the user's saved consent for client+app or ErrNotFound.
func (s *Store) GetConsent(_ context.Context, userID, clientID, appID string) (oauth.Consent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.consents[consentKey{userID: userID, clientID: clientID, appID: appID}]
	if !ok {
		return oauth.Consent{}, oauth.ErrNotFound
	}
	c.Scopes = slices.Clone(c.Scopes)

	return c, nil
}

// SaveConsent records or replaces the user's consent for client+app.
func (s *Store) SaveConsent(_ context.Context, consent oauth.Consent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	consent.Scopes = slices.Clone(consent.Scopes)
	s.consents[consentKey{userID: consent.UserID, clientID: consent.ClientID, appID: consent.ApplicationID}] = consent

	return nil
}

// ListUserConsents returns the user's remembered consents, newest first.
func (s *Store) ListUserConsents(_ context.Context, userID string) ([]oauth.Consent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]oauth.Consent, 0)
	for key, consent := range s.consents {
		if key.userID != userID {
			continue
		}
		consent.Scopes = slices.Clone(consent.Scopes)
		out = append(out, consent)
	}
	slices.SortFunc(out, func(a, b oauth.Consent) int {
		if !a.GrantedAt.Equal(b.GrantedAt) {
			if a.GrantedAt.After(b.GrantedAt) {
				return -1
			}

			return 1
		}
		if a.ClientID != b.ClientID {
			if a.ClientID < b.ClientID {
				return -1
			}

			return 1
		}
		if a.ApplicationID < b.ApplicationID {
			return -1
		}
		if a.ApplicationID > b.ApplicationID {
			return 1
		}

		return 0
	})

	return out, nil
}

// DeleteConsent removes the consent for user+client+app (idempotent).
func (s *Store) DeleteConsent(_ context.Context, userID, clientID, appID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.consents, consentKey{userID: userID, clientID: clientID, appID: appID})

	return nil
}

// PruneExpired removes codes and refresh tokens expired before before.
func (s *Store) PruneExpired(_ context.Context, before time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for k, v := range s.codes {
		if v.ExpiresAt.Before(before) {
			delete(s.codes, k)
		}
	}
	for k, v := range s.refresh {
		if v.ExpiresAt.Before(before) {
			delete(s.refresh, k)
		}
	}

	return nil
}
