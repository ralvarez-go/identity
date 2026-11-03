package identity_test

import (
	"errors"
	"testing"

	"go.ralvarez.dev/identity/v3"
	"go.ralvarez.dev/identity/v3/identitytest"
	"go.ralvarez.dev/identity/v3/pat"
)

func TestAPATSpendsItsBudget(t *testing.T) {
	t.Parallel()

	k := newScopedPATKit(t, identitytest.WithOptions(identity.WithPATRateLimiter(identity.NewMemoryPATLimiter())))
	created, err := k.CreatePATSpec(t.Context(), k.userID, identity.CreatePATSpec{Name: "budgeted", RateLimit: 2})
	if err != nil {
		t.Fatalf("create PAT: %v", err)
	}
	if created.Token.RateLimit != 2 {
		t.Fatalf("stored budget = %d, want 2", created.Token.RateLimit)
	}

	for i := range 2 {
		if _, err := k.AuthenticatePAT(t.Context(), created.Raw); err != nil {
			t.Fatalf("authentication %d: %v", i+1, err)
		}
	}
	if _, err := k.AuthenticatePAT(t.Context(), created.Raw); !errors.Is(err, pat.ErrRateLimited) {
		t.Fatalf("third authentication = %v, want ErrRateLimited", err)
	}
}

func TestAnUnbudgetedPATIsNotLimited(t *testing.T) {
	t.Parallel()

	k := newScopedPATKit(t, identitytest.WithOptions(identity.WithPATRateLimiter(identity.NewMemoryPATLimiter())))
	created, err := k.CreatePATSpec(t.Context(), k.userID, identity.CreatePATSpec{Name: "unbudgeted"})
	if err != nil {
		t.Fatalf("create PAT: %v", err)
	}
	for i := range 5 {
		if _, err := k.AuthenticatePAT(t.Context(), created.Raw); err != nil {
			t.Fatalf("authentication %d: %v", i+1, err)
		}
	}
}

func TestCreatePATRefusesAnInvalidBudget(t *testing.T) {
	t.Parallel()

	k := newScopedPATKit(t)
	for _, budget := range []int{-1, pat.MaxRateLimit + 1} {
		_, err := k.CreatePATSpec(t.Context(), k.userID, identity.CreatePATSpec{Name: "bad", RateLimit: budget})
		if !errors.Is(err, pat.ErrInvalidRateLimit) {
			t.Errorf("budget %d: CreatePATSpec = %v, want ErrInvalidRateLimit", budget, err)
		}
	}
}
