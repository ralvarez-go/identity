// Package storetest is the behavioral suite every PAT repository must pass.
// The in-memory and Postgres adapters run it, so the repository consumers test
// against cannot drift from the one they deploy. A third-party adapter can run
// it too.
package storetest

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"testing"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/scope"
)

// ttl and skew size the expiry cases.
const (
	ttl  = time.Hour
	skew = time.Minute
	// rateLimitBudget is the token budget the rate-limit round trip stores.
	rateLimitBudget = 120
)

// Harness is one isolated repository for one test. A write that violates a
// constraint can abort the transaction a Postgres harness runs in, so a test
// makes such a write its last step.
type Harness struct {
	// Store starts empty as far as the test can see.
	Store pat.Repository
	// NewUser creates the user row a repository with foreign keys needs and
	// returns its id, in the default pool. The repository does not check users
	// itself.
	NewUser func() string
	// NewUserInPool creates the user row in pool, for the isolation case.
	NewUserInPool func(pool string) string
	// NewPool creates a user pool and returns its id.
	NewPool func() string
}

// suiteCase is one named test function in the store suite.
type suiteCase struct {
	fn   func(t *testing.T, h Harness)
	name string
}

// Run executes the suite. newHarness is called once per test and must return
// an isolated repository: a fresh instance, or one inside a rolled-back
// transaction.
func Run(t *testing.T, newHarness func(t *testing.T) Harness) {
	t.Helper()

	cases := []suiteCase{
		{insertRoundTrip, "InsertRoundTrip"},
		{insertWithoutExpiry, "InsertWithoutExpiry"},
		{permissionsRoundTrip, "PermissionsRoundTrip"},
		{rateLimitRoundTrip, "RateLimitRoundTrip"},
		{unknownHash, "UnknownHash"},
		{expired, "Expired"},
		{revoke, "Revoke"},
		{revokeAllForUser, "RevokeAllForUser"},
		{lastUsed, "LastUsed"},
		{listByUser, "ListByUser"},
		{duplicateHash, "DuplicateHash"},
		{otherPoolIsolation, "OtherPoolIsolation"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.fn(t, newHarness(t))
		})
	}
}

// tokenHash returns a unique token hash for a row.
func tokenHash() string {
	return "hash-" + uuid.New().String()
}

// insert creates a PAT for userID and returns its record and hash.
func insert(t *testing.T, h Harness, userID string, expiresAt *time.Time) (rec pat.PersonalAccessToken, hash string) {
	t.Helper()

	return insertIn(t, h, context.Background(), userID, expiresAt)
}

// insertIn is insert acting in the pool of c.
func insertIn(
	t *testing.T,
	h Harness,
	c context.Context, //nolint:revive // c is the scoped context, as in the user suite
	userID string,
	expiresAt *time.Time,
) (rec pat.PersonalAccessToken, hash string) {
	t.Helper()

	hash = tokenHash()
	var err error
	rec, err = h.Store.Insert(c, pat.InsertParams{
		ID: uuid.New().String(), UserID: userID, Name: "mcp-server",
		TokenHash: hash, TokenPrefix: "pat_xxxx", ExpiresAt: expiresAt,
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}

	return rec, hash
}

func wantErr(t *testing.T, op string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s = %v, want %v", op, got, want)
	}
}

func insertRoundTrip(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user := h.NewUser()
	expires := time.Now().UTC().Add(ttl).Truncate(time.Microsecond)
	rec, hash := insert(t, h, user, &expires)

	if rec.ID == "" || rec.CreatedAt.IsZero() {
		t.Fatalf("Insert returned an incomplete record: %+v", rec)
	}
	if rec.RevokedAt != nil || rec.LastUsedAt != nil {
		t.Errorf("fresh record has RevokedAt=%v LastUsedAt=%v", rec.RevokedAt, rec.LastUsedAt)
	}
	got, err := h.Store.GetByHash(ctx, hash)
	if err != nil {
		t.Fatalf("GetByHash: %v", err)
	}
	if got.ID != rec.ID || got.UserID != user || got.Name != "mcp-server" ||
		got.TokenHash != hash || got.TokenPrefix != "pat_xxxx" {
		t.Errorf("GetByHash = %+v, want %+v", got, rec)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, expires)
	}
}

// permissionsRoundTrip proves the scopes a token is narrowed to survive the
// store: the record and the lookup by hash return them, and an unscoped token
// keeps an empty list (which the domain reads as "no narrowing").
func permissionsRoundTrip(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user := h.NewUser()
	hash := tokenHash()
	want := []string{"movements:read", "sessions:read"}
	rec, err := h.Store.Insert(ctx, pat.InsertParams{
		ID: uuid.New().String(), UserID: user, Name: "scoped",
		TokenHash: hash, TokenPrefix: "pat_scoped", Permissions: want,
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if !slices.Equal(rec.Permissions, want) {
		t.Errorf("Insert returned %v, want %v", rec.Permissions, want)
	}
	got, err := h.Store.GetByHash(ctx, hash)
	if err != nil {
		t.Fatalf("GetByHash: %v", err)
	}
	if !slices.Equal(got.Permissions, want) {
		t.Errorf("GetByHash returned %v, want %v", got.Permissions, want)
	}
	if !got.Allows("movements:read") || got.Allows("movements:write") {
		t.Errorf("Allows disagrees with the stored scopes %v", got.Permissions)
	}

	unscoped, _ := insert(t, h, user, nil)
	if len(unscoped.Permissions) != 0 {
		t.Errorf("unscoped token carries %v, want none", unscoped.Permissions)
	}
	if !unscoped.Allows("anything:at-all") {
		t.Error("an unscoped token narrows something")
	}
}

// rateLimitRoundTrip proves the token's own budget survives the store, and that
// a token created without one stores zero (no budget).
func rateLimitRoundTrip(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user := h.NewUser()
	hash := tokenHash()
	rec, err := h.Store.Insert(ctx, pat.InsertParams{
		ID: uuid.New().String(), UserID: user, Name: "budgeted",
		TokenHash: hash, TokenPrefix: "pat_rate", RateLimit: rateLimitBudget,
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if rec.RateLimit != rateLimitBudget {
		t.Errorf("Insert returned %d, want %d", rec.RateLimit, rateLimitBudget)
	}
	got, err := h.Store.GetByHash(ctx, hash)
	if err != nil {
		t.Fatalf("GetByHash: %v", err)
	}
	if got.RateLimit != rateLimitBudget {
		t.Errorf("GetByHash returned %d, want %d", got.RateLimit, rateLimitBudget)
	}

	unbudgeted, _ := insert(t, h, user, nil)
	if unbudgeted.RateLimit != 0 {
		t.Errorf("unbudgeted token carries %d, want 0", unbudgeted.RateLimit)
	}
}

func insertWithoutExpiry(t *testing.T, h Harness) {
	t.Helper()

	rec, hash := insert(t, h, h.NewUser(), nil)
	if rec.ExpiresAt != nil {
		t.Errorf("ExpiresAt = %v, want nil", rec.ExpiresAt)
	}
	if got, err := h.Store.GetByHash(context.Background(), hash); err != nil || got.ExpiresAt != nil {
		t.Errorf("a token without expiry = %+v, %v", got, err)
	}
}

func unknownHash(t *testing.T, h Harness) {
	t.Helper()

	_, err := h.Store.GetByHash(context.Background(), tokenHash())
	wantErr(t, "GetByHash of an unknown token", err, pat.ErrNotFound)
}

func expired(t *testing.T, h Harness) {
	t.Helper()

	user := h.NewUser()
	past := time.Now().UTC().Add(-skew)
	rec, hash := insert(t, h, user, &past)

	_, err := h.Store.GetByHash(context.Background(), hash)
	wantErr(t, "GetByHash of an expired token", err, pat.ErrExpired)
	wantErr(t, "Revoke an expired token", h.Store.Revoke(context.Background(), rec.ID, user), nil)
}

func revoke(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	rec, hash := insert(t, h, user, nil)

	// Another user cannot revoke it.
	wantErr(t, "Revoke from another user", h.Store.Revoke(ctx, rec.ID, other), pat.ErrNotFound)
	if _, err := h.Store.GetByHash(ctx, hash); err != nil {
		t.Fatalf("a foreign revoke revoked the token: %v", err)
	}

	if err := h.Store.Revoke(ctx, rec.ID, user); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	_, err := h.Store.GetByHash(ctx, hash)
	wantErr(t, "GetByHash of a revoked token", err, pat.ErrRevoked)
	wantErr(t, "Revoke twice", h.Store.Revoke(ctx, rec.ID, user), pat.ErrNotFound)

	list, err := h.Store.ListByUser(ctx, user)
	if err != nil || len(list) != 0 {
		t.Errorf("ListByUser after revoke = %+v, %v; want none", list, err)
	}
}

func revokeAllForUser(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	first, firstHash := insert(t, h, user, nil)
	_, secondHash := insert(t, h, user, nil)
	_, foreignHash := insert(t, h, other, nil)

	if err := h.Store.RevokeAllForUser(ctx, user); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	for name, hash := range map[string]string{"first": firstHash, "second": secondHash} {
		if _, err := h.Store.GetByHash(ctx, hash); !errors.Is(err, pat.ErrRevoked) {
			t.Errorf("%s token after RevokeAllForUser = %v, want pat.ErrRevoked", name, err)
		}
	}
	if _, err := h.Store.GetByHash(ctx, foreignHash); err != nil {
		t.Errorf("another user's token was revoked: %v", err)
	}
	if err := h.Store.RevokeAllForUser(ctx, user); err != nil {
		t.Errorf("RevokeAllForUser is not idempotent: %v", err)
	}
	if err := h.Store.Revoke(ctx, first.ID, user); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("revoking an already revoked token = %v, want pat.ErrNotFound", err)
	}
}

func lastUsed(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	rec, hash := insert(t, h, h.NewUser(), nil)
	if err := h.Store.TouchLastUsed(ctx, rec.ID); err != nil {
		t.Fatalf("TouchLastUsed: %v", err)
	}
	got, err := h.Store.GetByHash(ctx, hash)
	if err != nil || got.LastUsedAt == nil {
		t.Fatalf("LastUsedAt = %v, %v; want a time", got.LastUsedAt, err)
	}
	if err := h.Store.TouchLastUsed(ctx, uuid.New().String()); err != nil {
		t.Errorf("TouchLastUsed on an unknown token = %v, want nil", err)
	}
}

func listByUser(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	user, other := h.NewUser(), h.NewUser()
	for range 3 {
		insert(t, h, user, nil)
	}
	insert(t, h, other, nil)

	got, err := h.Store.ListByUser(ctx, user)
	if err != nil || len(got) != 3 {
		t.Fatalf("ListByUser = %d rows, %v; want 3", len(got), err)
	}
	if !slices.IsSortedFunc(got, newestFirst) {
		t.Errorf("ListByUser is not newest first: %+v", got)
	}
	if got, _ = h.Store.ListByUser(ctx, h.NewUser()); len(got) != 0 {
		t.Errorf("a user without tokens = %+v", got)
	}
}

// newestFirst orders like the query: created_at DESC, id DESC.
func newestFirst(a, b pat.PersonalAccessToken) int {
	return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID))
}

func duplicateHash(t *testing.T, h Harness) {
	t.Helper()

	user := h.NewUser()
	_, hash := insert(t, h, user, nil)

	// Last step: a unique violation aborts a Postgres transaction.
	_, err := h.Store.Insert(context.Background(), pat.InsertParams{
		ID: uuid.New().String(), UserID: user, Name: "clone", TokenHash: hash, TokenPrefix: "pat_yyyy",
	})
	if err == nil {
		t.Fatal("Insert with a duplicate token hash succeeded, want an error")
	}
}

// otherPoolIsolation proves a call scoped to one pool neither reads nor changes
// a PAT of another, even with its id or hash in hand.
func otherPoolIsolation(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	poolA := h.NewPool()
	owner, other := scope.WithPool(ctx, poolA), scope.WithPool(ctx, h.NewPool())
	userA := h.NewUserInPool(poolA)

	rec, hash := insertIn(t, h, owner, userA, nil)

	// Reads from the other pool see nothing.
	if _, err := h.Store.GetByHash(other, hash); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("GetByHash from another pool = %v, want pat.ErrNotFound", err)
	}
	if got, _ := h.Store.GetByHash(owner, hash); got.ID != rec.ID {
		t.Errorf("GetByHash in the owning pool = %+v, want the token", got)
	}
	if got, _ := h.Store.ListByUser(other, userA); len(got) != 0 {
		t.Errorf("ListByUser from another pool = %d tokens, want 0", len(got))
	}

	// Writes by id or by user from the other pool must do nothing.
	if err := h.Store.Revoke(other, rec.ID, userA); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("Revoke from another pool = %v, want pat.ErrNotFound", err)
	}
	if err := h.Store.RevokeAllForUser(other, userA); err != nil {
		t.Errorf("RevokeAllForUser from another pool = %v, want nil", err)
	}
	if err := h.Store.TouchLastUsed(other, rec.ID); err != nil {
		t.Errorf("TouchLastUsed from another pool = %v, want nil", err)
	}
	got, err := h.Store.GetByHash(owner, hash)
	if err != nil {
		t.Fatalf("GetByHash in the owning pool after the foreign writes: %v", err)
	}
	if got.RevokedAt != nil || got.LastUsedAt != nil {
		t.Errorf("the token changed from another pool: revoked %v, last used %v", got.RevokedAt, got.LastUsedAt)
	}
	if err := h.Store.Revoke(owner, rec.ID, userA); err != nil {
		t.Errorf("Revoke in the owning pool: %v", err)
	}
}
