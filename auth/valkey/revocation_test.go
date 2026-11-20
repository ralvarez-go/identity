package valkey

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.ralva.dev/identity/v3/auth"
)

// countingStore records what the projector delegates, and reports every token
// active.
type countingStore struct {
	revokedID  string
	revokedAll string
}

// ownedStore adds the optional owner lookup to countingStore.
type ownedStore struct {
	*countingStore
}

func uniqueKey(t *testing.T) string {
	t.Helper()

	return fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano())
}

func TestRevocationTokenAndEpoch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rev := NewRevocation(testClient, time.Minute)

	tokenID := uniqueKey(t)
	if revoked, err := rev.IsTokenRevoked(ctx, tokenID); err != nil || revoked {
		t.Fatalf("fresh token: revoked=%v err=%v", revoked, err)
	}
	if err := rev.RevokeToken(ctx, tokenID); err != nil {
		t.Fatal(err)
	}
	if revoked, err := rev.IsTokenRevoked(ctx, tokenID); err != nil || !revoked {
		t.Fatalf("after revoke: revoked=%v err=%v", revoked, err)
	}

	userID := uniqueKey(t)
	if epoch, err := rev.InvalidBefore(ctx, userID); err != nil || !epoch.IsZero() {
		t.Fatalf("fresh user epoch=%v err=%v", epoch, err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	if err := rev.RevokeUserInvalidBefore(ctx, userID, at); err != nil {
		t.Fatal(err)
	}
	if epoch, err := rev.InvalidBefore(ctx, userID); err != nil || !epoch.Equal(at) {
		t.Fatalf("epoch=%v want %v err=%v", epoch, at, err)
	}
}

func TestServiceAccountEpochHasItsOwnFamily(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rev := NewRevocation(testClient, time.Minute)
	id := uniqueKey(t)

	if epoch, err := rev.ServiceAccountInvalidBefore(ctx, id); err != nil || !epoch.IsZero() {
		t.Fatalf("fresh account epoch=%v err=%v", epoch, err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	if err := rev.RevokeServiceAccountInvalidBefore(ctx, id, at); err != nil {
		t.Fatal(err)
	}
	if epoch, err := rev.ServiceAccountInvalidBefore(ctx, id); err != nil || !epoch.Equal(at) {
		t.Fatalf("account epoch=%v want %v err=%v", epoch, at, err)
	}

	// The same id read as a user has no epoch: the families do not overlap.
	if epoch, err := rev.InvalidBefore(ctx, id); err != nil || !epoch.IsZero() {
		t.Fatalf("a service account's epoch must not be a user's: epoch=%v err=%v", epoch, err)
	}
	if got := revokedServiceAccountEpochKey("x"); got != "revoked:sa:x:invalid_before" {
		t.Fatalf("key layout changed: %s", got)
	}
}

func (s *countingStore) SaveAccessToken(context.Context, auth.AccessToken) error {
	return nil
}

func (s *countingStore) IsAccessTokenActive(context.Context, string) (bool, error) {
	return true, nil
}

func (s *countingStore) RevokeAccessToken(_ context.Context, id string) error {
	s.revokedID = id

	return nil
}

func (s *countingStore) RevokeAllAccessTokens(_ context.Context, userID string) error {
	s.revokedAll = userID

	return nil
}

func TestAccessTokenProjectorWritesProjection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rev := NewRevocation(testClient, time.Minute)
	inner := &countingStore{}
	projector := NewAccessTokenProjector(inner, rev)

	tokenID := uniqueKey(t)
	if err := projector.RevokeAccessToken(ctx, tokenID); err != nil {
		t.Fatal(err)
	}
	if inner.revokedID != tokenID {
		t.Fatalf("inner store not called: %q", inner.revokedID)
	}
	if revoked, err := rev.IsTokenRevoked(ctx, tokenID); err != nil || !revoked {
		t.Fatalf("projection not written: revoked=%v err=%v", revoked, err)
	}

	userID := uniqueKey(t)
	before := time.Now().UTC().Add(-time.Minute)
	if err := projector.RevokeAllAccessTokens(ctx, userID); err != nil {
		t.Fatal(err)
	}
	if inner.revokedAll != userID {
		t.Fatalf("inner store not called: %q", inner.revokedAll)
	}
	epoch, err := rev.InvalidBefore(ctx, userID)
	if err != nil || epoch.Before(before) {
		t.Fatalf("epoch=%v err=%v", epoch, err)
	}
}

func (ownedStore) FindAccessTokenOwner(_ context.Context, id string) (string, error) {
	if id == "known" {
		return "user-1", nil
	}

	return "", auth.ErrNotFound
}

func TestAccessTokenProjectorForwardsTheOwnerLookup(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rev := NewRevocation(testClient, time.Minute)

	withOwners := NewAccessTokenProjector(ownedStore{&countingStore{}}, rev)
	if owner, err := withOwners.FindAccessTokenOwner(ctx, "known"); err != nil || owner != "user-1" {
		t.Fatalf("known = %q, %v", owner, err)
	}
	if _, err := withOwners.FindAccessTokenOwner(ctx, "other"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("unknown = %v, want ErrNotFound", err)
	}

	// A wrapped store that cannot name the owner makes the service fall back to revoking unscoped.
	without := NewAccessTokenProjector(&countingStore{}, rev)
	if _, err := without.FindAccessTokenOwner(ctx, "known"); !errors.Is(err, auth.ErrUnsupported) {
		t.Fatalf("store without lookup = %v, want ErrUnsupported", err)
	}
}
