package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/tokenhash"
)

// boundSeparator splits the random part of a bound one-time token from the digest
// of its value. It is not in the base64url alphabet.
const boundSeparator = "."

// IssueOTT implements Authenticator.
func (s *Service) IssueOTT(ctx context.Context, userID string, kind OTTKind, ttl time.Duration) (string, error) {
	return s.saveNewOTT(ctx, userID, kind, ttl, generateToken(TokenLength))
}

// saveNewOTT stores the digest of raw as an unused token of userID.
func (s *Service) saveNewOTT(
	ctx context.Context, userID string, kind OTTKind, ttl time.Duration, raw string,
) (string, error) {
	id := uuid.NewV7()
	t := OneTimeToken{
		ID:        id.String(),
		UserID:    userID,
		Kind:      kind,
		Raw:       raw,
		Hash:      tokenhash.Sum(raw),
		ExpiresAt: time.Now().Add(ttl),
		Shared:    s.sharedOrFalse(ctx),
	}
	if err := s.otts.SaveOTT(ctx, t); err != nil {
		return "", fmt.Errorf("auth: save OTT: %w", err)
	}
	return raw, nil
}

// IssueBoundOTT is IssueOTT for a token that confirms one particular value, such
// as the address of an email change. The digest of bound is part of the raw token
// and so of its stored hash: altering it makes the token unknown. The consumer
// checks it with OTTBoundTo after ConsumeOTT.
func (s *Service) IssueBoundOTT(
	ctx context.Context, userID string, kind OTTKind, ttl time.Duration, bound string,
) (string, error) {
	return s.saveNewOTT(ctx, userID, kind, ttl, generateToken(TokenLength)+boundSeparator+tokenhash.Sum(bound))
}

// OTTBoundTo reports whether raw was issued by IssueBoundOTT for bound. It proves
// nothing about a token that has not been accepted by ConsumeOTT.
func OTTBoundTo(raw, bound string) bool {
	_, digest, ok := strings.Cut(raw, boundSeparator)

	return ok && digest == tokenhash.Sum(bound)
}

// RevokeOTTs marks every unused one-time token of userID and kind as used, so
// an outstanding link (for example a password-reset email) stops working.
// Returns ErrUnsupported when the OTTStore does not implement OTTRevoker.
func (s *Service) RevokeOTTs(ctx context.Context, userID string, kind OTTKind) error {
	revoker, ok := s.otts.(OTTRevoker)
	if !ok {
		return ErrUnsupported
	}
	if err := revoker.RevokeOTTsByUser(ctx, userID, kind); err != nil {
		return fmt.Errorf("auth: revoke OTTs: %w", err)
	}
	return nil
}

// ConsumeOTT implements Authenticator. The token must belong to a user of the pool the call is scoped to (package
// scope); another pool's token is answered with ErrTokenInvalid and stays unspent.
func (s *Service) ConsumeOTT(ctx context.Context, raw string, kind OTTKind) (string, error) {
	t, err := s.otts.FindOTTByHash(ctx, tokenhash.Sum(raw), kind)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			s.missInScope(ctx)

			return "", ErrTokenInvalid
		}
		return "", fmt.Errorf("auth: find OTT: %w", err)
	}
	// A token of a user of another pool is unknown here, whatever its state: the pool is checked before the used and
	// expired answers, which would tell the caller the token exists.
	if inScope, scopeErr := s.userInScope(ctx, t.UserID); scopeErr != nil {
		return "", scopeErr
	} else if !inScope {
		return "", ErrTokenInvalid
	}
	if t.UsedAt != nil {
		return "", ErrTokenUsed
	}
	if time.Now().After(t.ExpiresAt) {
		return "", ErrTokenExpired
	}
	if err := s.otts.MarkOTTUsed(ctx, t.ID); err != nil {
		if errors.Is(err, ErrTokenUsed) {
			return "", ErrTokenUsed // lost a race with a concurrent consumer
		}
		return "", fmt.Errorf("auth: mark OTT used: %w", err)
	}
	return t.UserID, nil
}
