package auth

import (
	"context"
	"errors"
	"testing"
)

// poolRefresh is a refresh store that also offers the pool-wide surface.
type poolRefresh struct {
	RefreshTokenStore

	sessions []PoolSession
	revoked  []string
}

func (p *poolRefresh) ListSessionsByPool(_ context.Context, _, after string, limit int) ([]PoolSession, error) {
	var out []PoolSession
	for _, s := range p.sessions {
		if after != "" && s.ID >= after {
			continue
		}
		out = append(out, s)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

func (p *poolRefresh) CountSessionsByPool(context.Context, string) (int, error) {
	return len(p.sessions), nil
}

func (p *poolRefresh) RevokeSessionInPool(_ context.Context, _, id string) (string, error) {
	for _, s := range p.sessions {
		if s.ID == id {
			p.revoked = append(p.revoked, id)
			return s.UserID, nil
		}
	}
	return "", ErrNotFound
}

func (p *poolRefresh) RevokeSessionsByPool(context.Context, string) ([]string, error) {
	users := make([]string, 0, len(p.sessions))
	for _, s := range p.sessions {
		users = append(users, s.UserID)
	}
	return users, nil
}

func TestPoolSessions_PageWithACursorAndNoGaps(t *testing.T) {
	t.Parallel()
	store := &poolRefresh{}
	for _, id := range []string{"e", "d", "c", "b", "a"} {
		store.sessions = append(store.sessions, PoolSession{ID: id, UserID: "u-" + id})
	}
	svc := &Service{refresh: store}

	first, next, err := svc.ListPoolSessions(context.Background(), "pool", "", 2)
	if err != nil || len(first) != 2 || next != "d" {
		t.Fatalf("first = %v next=%q err=%v; want 2 rows and cursor d", first, next, err)
	}
	second, next, err := svc.ListPoolSessions(context.Background(), "pool", next, 2)
	if err != nil || len(second) != 2 || second[0].ID != "c" || next != "b" {
		t.Fatalf("second = %v next=%q err=%v", second, next, err)
	}
	last, next, err := svc.ListPoolSessions(context.Background(), "pool", next, 2)
	if err != nil || len(last) != 1 || next != "" {
		t.Fatalf("last = %v next=%q err=%v; want 1 row and no cursor", last, next, err)
	}
}

func TestPoolSessions_RevokeAllAlsoRevokesEachUsersAccessTokens(t *testing.T) {
	t.Parallel()
	store := &poolRefresh{sessions: []PoolSession{
		{ID: "s1", UserID: "ann"},
		{ID: "s2", UserID: "ann"},
		{ID: "s3", UserID: "bob"},
	}}
	access := &memAccess{active: map[string]bool{"a1": true, "b1": true, "c1": true}, byUser: map[string][]string{
		"ann": {"a1"}, "bob": {"b1"}, "cat": {"c1"},
	}}
	svc := &Service{refresh: store, access: access}

	n, err := svc.RevokePoolSessions(context.Background(), "pool")
	if err != nil || n != 3 {
		t.Fatalf("revoked = %d, %v; want 3 sessions", n, err)
	}
	if access.active["a1"] || access.active["b1"] {
		t.Error("an affected user's access token is still active")
	}
	if !access.active["c1"] {
		t.Error("a user with no session in the pool lost their access token")
	}
}

func TestPoolSessions_UnsupportedOverAPlainStore(t *testing.T) {
	t.Parallel()
	svc := &Service{refresh: &memRefresh{}}
	ctx := context.Background()

	if _, _, err := svc.ListPoolSessions(ctx, "p", "", 10); !errors.Is(err, ErrUnsupported) {
		t.Errorf("list = %v, want ErrUnsupported", err)
	}
	if err := svc.RevokePoolSession(ctx, "p", "s"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("revoke = %v, want ErrUnsupported", err)
	}
	if _, err := svc.RevokePoolSessions(ctx, "p"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("revoke all = %v, want ErrUnsupported", err)
	}
}
