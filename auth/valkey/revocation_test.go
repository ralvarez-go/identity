package valkey

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// countingStore records what the projector delegates, and reports every token
// active.
type countingStore struct {
	revokedID  string
	revokedAll string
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

func (s *countingStore) SaveAccessToken(context.Context, auth.AccessToken) error { return nil }

func (s *countingStore) IsAccessTokenActive(context.Context, string) (bool, error) { return true, nil }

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
