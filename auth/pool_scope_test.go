package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tokenhash"
)

const (
	poolA = "00000000-0000-7000-8000-0000000000aa"
	poolB = "00000000-0000-7000-8000-0000000000bb"
)

type (
	// poolLookup: see FindByID.
	poolLookup struct {
		*memLookup

		pools map[string]string
	}

	// ownedAccess adds the optional AccessTokenOwnerFinder to the in-memory access store.
	ownedAccess struct {
		*memAccess

		owners map[string]string
	}

	// twoPools is a Service over two pools: "alice" lives in pool A, "bob" in pool B. Calls are scoped with
	// inA / inB.
	twoPools struct {
		*rig

		access *ownedAccess
		otts   *memOTT
	}
)

// poolLookup is a UserLookup that, like the real one, answers ErrNotFound for a user that belongs to a pool other
// than the one the call is scoped to.

func (l *poolLookup) FindByID(ctx context.Context, id string) (UserIdentity, error) {
	u, err := l.memLookup.FindByID(ctx, id)
	if err != nil {
		return UserIdentity{}, err
	}
	pool, ok := l.pools[id]
	if !ok {
		pool = scope.DefaultPoolID
	}
	if pool != scope.Pool(ctx) {
		return UserIdentity{}, ErrNotFound
	}

	return u, nil
}

func (a *ownedAccess) FindAccessTokenOwner(_ context.Context, id string) (string, error) {
	owner, ok := a.owners[id]
	if !ok {
		return "", ErrNotFound
	}

	return owner, nil
}

func newTwoPools() *twoPools {
	r := newRig(Config{}, activeUser("alice"), activeUser("bob"))
	lookup := &poolLookup{memLookup: r.lookup, pools: map[string]string{"alice": poolA, "bob": poolB}}
	access := &ownedAccess{memAccess: r.access, owners: map[string]string{}}
	otts := &memOTT{}
	r.svc.lookup = lookup
	r.svc.access = access
	r.svc.owners = access
	r.svc.otts = otts

	return &twoPools{rig: r, access: access, otts: otts}
}

func (p *twoPools) inA() context.Context {
	return scope.WithPool(context.Background(), poolA)
}

func (p *twoPools) inB() context.Context {
	return scope.WithPool(context.Background(), poolB)
}

// session opens a session of "alice" in pool A and returns the raw refresh token and the access token id.
func (p *twoPools) session(t *testing.T) (rawRefresh, accessID string) {
	t.Helper()

	res, err := p.svc.Authenticate(p.inA(), "alice@x.io", "pw", DeviceInfo{})
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	claims, err := p.svc.ValidateAccess(p.inA(), res.Pair.Access)
	if err != nil {
		t.Fatalf("ValidateAccess: %v", err)
	}
	p.access.owners[claims.TokenID] = "alice"

	return res.Pair.Refresh, claims.TokenID
}

func TestLogout_AnotherPoolsRefreshTokenIsAsGoodAsUnknown(t *testing.T) {
	t.Parallel()
	p := newTwoPools()
	raw, _ := p.session(t)

	// Pool B's caller holds pool A's refresh token: the answer is the unknown-token one (nil) and nothing is revoked.
	if err := p.svc.Logout(p.inB(), "", raw); err != nil {
		t.Fatalf("cross-pool Logout = %v, want nil", err)
	}
	if err := p.svc.Logout(p.inB(), "", "never-issued"); err != nil {
		t.Fatalf("unknown-token Logout = %v, want nil", err)
	}
	if p.refresh.tokens[tokenhash.Sum(raw)].RevokedAt != nil {
		t.Fatal("another pool's Logout revoked the refresh token")
	}

	// The owner's pool still ends it.
	if err := p.svc.Logout(p.inA(), "", raw); err != nil {
		t.Fatalf("Logout in the owning pool = %v", err)
	}
	if p.refresh.tokens[tokenhash.Sum(raw)].RevokedAt == nil {
		t.Error("the owning pool's Logout did not revoke the refresh token")
	}
}

func TestLogout_AnotherPoolsAccessTokenIdIsAsGoodAsUnknown(t *testing.T) {
	t.Parallel()
	p := newTwoPools()
	_, id := p.session(t)

	if err := p.svc.Logout(p.inB(), id, ""); err != nil {
		t.Fatalf("cross-pool Logout = %v, want nil", err)
	}
	if err := p.svc.Logout(p.inB(), "no-such-id", ""); err != nil {
		t.Fatalf("unknown-id Logout = %v, want nil", err)
	}
	if active, _ := p.access.IsAccessTokenActive(p.inA(), id); !active {
		t.Fatal("another pool's Logout revoked the access token")
	}

	if err := p.svc.Logout(p.inA(), id, ""); err != nil {
		t.Fatalf("Logout in the owning pool = %v", err)
	}
	if active, _ := p.access.IsAccessTokenActive(p.inA(), id); active {
		t.Error("the owning pool's Logout did not revoke the access token")
	}
}

func TestLogout_StoreWithoutOwnerLookupKeepsRevoking(t *testing.T) {
	t.Parallel()
	p := newTwoPools()
	_, id := p.session(t)
	p.svc.access = p.access.memAccess // no AccessTokenOwnerFinder: the unscoped behavior of 2.12

	if err := p.svc.Logout(p.inA(), id, ""); err != nil {
		t.Fatal(err)
	}
	if active, _ := p.access.IsAccessTokenActive(p.inA(), id); active {
		t.Error("a store that cannot name the owner must keep revoking")
	}
}

func TestConsumeOTT_AnotherPoolsTokenIsAsGoodAsUnknown(t *testing.T) {
	t.Parallel()

	for _, kind := range []OTTKind{OTTEmailVerification, OTTPasswordReset, OTTEmailChange} {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()
			p := newTwoPools()
			raw, err := p.svc.IssueOTT(p.inA(), "alice", kind, time.Hour)
			if err != nil {
				t.Fatal(err)
			}

			_, unknown := p.svc.ConsumeOTT(p.inB(), "never-issued", kind)
			_, cross := p.svc.ConsumeOTT(p.inB(), raw, kind)
			if !errors.Is(unknown, ErrTokenInvalid) || !errors.Is(cross, ErrTokenInvalid) {
				t.Fatalf("unknown = %v, cross-pool = %v, want both ErrTokenInvalid", unknown, cross)
			}
			if p.otts.m[tokenhash.Sum(raw)].UsedAt != nil {
				t.Fatal("another pool's call spent the token")
			}

			uid, err := p.svc.ConsumeOTT(p.inA(), raw, kind)
			if err != nil || uid != "alice" {
				t.Fatalf("ConsumeOTT in the owning pool = %q, %v", uid, err)
			}
		})
	}
}

func TestConsumeOTT_AnotherPoolsSpentOrExpiredTokenStillReadsAsUnknown(t *testing.T) {
	t.Parallel()
	p := newTwoPools()
	spent, _ := p.svc.IssueOTT(p.inA(), "alice", OTTPasswordReset, time.Hour)
	if _, err := p.svc.ConsumeOTT(p.inA(), spent, OTTPasswordReset); err != nil {
		t.Fatal(err)
	}
	expired, _ := p.svc.IssueOTT(p.inA(), "alice", OTTEmailChange, -time.Minute)

	// ErrTokenUsed / ErrTokenExpired would tell the caller the token exists.
	if _, err := p.svc.ConsumeOTT(p.inB(), spent, OTTPasswordReset); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("spent, cross-pool = %v, want ErrTokenInvalid", err)
	}
	if _, err := p.svc.ConsumeOTT(p.inB(), expired, OTTEmailChange); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("expired, cross-pool = %v, want ErrTokenInvalid", err)
	}
}
