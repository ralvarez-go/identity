package valkey

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/auth"
)

func ttlOf(t *testing.T, key string) int64 {
	t.Helper()
	n, err := testClient.Do(context.Background(), testClient.B().Ttl().Key(key).Build()).AsInt64()
	if err != nil {
		t.Fatalf("TTL %s: %v", key, err)
	}
	return n
}

// Not parallel: InvalidateAll bumps a global epoch, and parallel tests only
// resume after every serial test has finished.
func TestPermCache_InvalidateAll(t *testing.T) { //nolint:paralleltest // bumps a global epoch; see above
	ctx := context.Background()
	cache := NewPermCache(testClient)
	var _ auth.PermCacheInvalidator = cache
	a, b := uuid.New().String(), uuid.New().String()
	for _, id := range []string{a, b} {
		if err := cache.Set(ctx, id, []string{"x"}, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := cache.InvalidateAll(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a, b} {
		if _, ok, err := cache.Get(ctx, id); err != nil || ok {
			t.Errorf("Get(%s) after InvalidateAll = ok %v, err %v; want miss", id, ok, err)
		}
	}
	if err := cache.Set(ctx, a, []string{"y"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	got, ok, err := cache.Get(ctx, a)
	if err != nil || !ok || len(got) != 1 || got[0] != "y" {
		t.Errorf("entry written after invalidation = %v, %v, %v", got, ok, err)
	}
}

func TestPermCache_LegacyEntryIsMiss(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	id := uuid.New().String()
	if err := testClient.Do(ctx, testClient.B().Set().Key(permKey(id)).Value(`["a"]`).Build()).
		Error(); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := NewPermCache(testClient).Get(ctx, id); ok || err != nil {
		t.Errorf("legacy entry = ok %v, err %v; want silent miss", ok, err)
	}
}

func TestZeroTTLsAreSafe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	id := uuid.New().String()

	if err := NewPermCache(testClient).Set(ctx, id, []string{"a"}, 0); err != nil {
		t.Fatalf("perm Set ttl=0: %v", err)
	}
	if n := ttlOf(t, permKey(id)); n <= 0 || n > int64(auth.DefaultPermCacheTTL.Seconds()) {
		t.Errorf("perm ttl = %d", n)
	}
	if err := NewPermCache(testClient).Set(ctx, id, []string{"a"}, 300*time.Millisecond); err != nil {
		t.Fatalf("perm Set sub-second: %v", err)
	}
	if n := ttlOf(t, permKey(id)); n != 1 {
		t.Errorf("sub-second ttl rounded to %d, want 1", n)
	}

	if err := NewPreAuth(testClient).Set(ctx, id, "u", -time.Second); err != nil {
		t.Fatalf("preauth Set ttl<0: %v", err)
	}
	if n := ttlOf(t, preAuthKey(id)); n <= 0 {
		t.Errorf("preauth ttl = %d", n)
	}

	if err := NewCeremonies(testClient).SaveCeremony(ctx, id, "u", []byte("s"), 0); err != nil {
		t.Fatalf("ceremony ttl=0: %v", err)
	}
	if n := ttlOf(t, ceremonyKey(id)); n <= 0 {
		t.Errorf("ceremony ttl = %d", n)
	}
}

func TestThrottle_FixedWindowNotExtended(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := NewThrottle(testClient, 100, 10*time.Second)
	key := uuid.New().String()
	k := throttleKey(key)

	if err := th.RecordFailure(ctx, key); err != nil {
		t.Fatal(err)
	}
	// Age the window, then fail again: the TTL must not be refreshed.
	if err := testClient.Do(ctx, testClient.B().Expire().Key(k).Seconds(3).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := th.RecordFailure(ctx, key); err != nil {
		t.Fatal(err)
	}
	if n := ttlOf(t, k); n > 3 {
		t.Errorf("ttl = %d after second failure, want <= 3 (window must not slide)", n)
	}
	if n, err := th.Attempts(ctx, key); err != nil || n != 2 {
		t.Errorf("Attempts = %d, %v; want 2", n, err)
	}
}

func TestThrottle_HealsKeyWithoutTTL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := NewThrottle(testClient, 100, 30*time.Second)
	key := uuid.New().String()
	k := throttleKey(key)
	if err := testClient.Do(ctx, testClient.B().Set().Key(k).Value("5").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := th.RecordFailure(ctx, key); err != nil {
		t.Fatal(err)
	}
	if n := ttlOf(t, k); n <= 0 {
		t.Errorf("ttl = %d, want a TTL armed on a key that had none", n)
	}
	if n, _ := th.Attempts(ctx, key); n != 6 {
		t.Errorf("Attempts = %d, want 6", n)
	}
}

func TestThrottle_AttemptsAndSubSecondWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := NewThrottle(testClient, 3, 0) // zero window must not produce EXPIRE 0
	var _ auth.AttemptCounter = th
	key := uuid.New().String()
	if n, err := th.Attempts(ctx, key); err != nil || n != 0 {
		t.Fatalf("Attempts on empty = %d, %v", n, err)
	}
	if err := th.RecordFailure(ctx, key); err != nil {
		t.Fatalf("RecordFailure zero window: %v", err)
	}
	if n := ttlOf(t, throttleKey(key)); n <= 0 {
		t.Errorf("ttl = %d", n)
	}
}

func TestTOTPReplay_ClaimOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := NewTOTPReplay(testClient, 0)
	var _ auth.TOTPReplayGuard = g
	user := uuid.New().String()

	for i, want := range []bool{true, false, false} {
		got, err := g.ClaimTOTPCode(ctx, user, "123456")
		if err != nil || got != want {
			t.Fatalf("claim #%d = %v, %v; want %v", i, got, err, want)
		}
	}
	if ok, _ := g.ClaimTOTPCode(ctx, user, "654321"); !ok {
		t.Error("a different code must be claimable")
	}
	if ok, _ := g.ClaimTOTPCode(ctx, uuid.New().String(), "123456"); !ok {
		t.Error("the same code for another user must be claimable")
	}
	if n := ttlOf(t, totpReplayKey(user, "123456")); n <= 0 || n > 90 {
		t.Errorf("ttl = %d, want (0, 90]", n)
	}
}

func TestCeremonies_SingleUse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := NewCeremonies(testClient)
	var _ auth.CeremonyStore = c
	id := uuid.New().String()

	if _, _, ok, err := c.TakeCeremony(ctx, id); ok || err != nil {
		t.Fatalf("take missing = ok %v, err %v", ok, err)
	}
	if err := c.SaveCeremony(ctx, id, "user", []byte{0, 1, 2}, time.Minute); err != nil {
		t.Fatal(err)
	}
	uid, state, ok, err := c.TakeCeremony(ctx, id)
	if err != nil || !ok || uid != "user" || string(state) != "\x00\x01\x02" {
		t.Fatalf("take = %q %v %v %v", uid, state, ok, err)
	}
	if _, _, ok, _ = c.TakeCeremony(ctx, id); ok {
		t.Error("ceremony consumed twice")
	}
	if err = c.SaveCeremony(ctx, id, "u", nil, time.Second); err != nil {
		t.Fatal(err)
	}
	awaitGone(t, "expired ceremony key still present", func() bool {
		n, err := testClient.Do(ctx, testClient.B().Exists().Key(ceremonyKey(id)).Build()).AsInt64()
		return err == nil && n == 0
	})
	if _, _, ok, _ = c.TakeCeremony(ctx, id); ok {
		t.Error("expired ceremony returned")
	}
}

func TestThrottle_CheckErrorPropagation(t *testing.T) {
	t.Parallel()
	th := NewThrottle(testClient, 1, time.Minute)
	key := uuid.New().String()
	_ = th.RecordFailure(context.Background(), key)
	if err := th.Check(context.Background(), key); !errors.Is(err, auth.ErrLockedOut) {
		t.Errorf("err = %v", err)
	}
}

func TestPermCache_SetIfEpoch_RejectsWriteAfterInvalidate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cache := NewPermCache(testClient)
	var _ auth.PermCacheEpoch = cache
	id := uuid.New().String()

	_, ok, epoch, err := cache.GetWithEpoch(ctx, id)
	if err != nil || ok {
		t.Fatalf("GetWithEpoch on empty = ok %v, err %v", ok, err)
	}
	// The stale set: DB was read at epoch, then a role change invalidated.
	if err = cache.Invalidate(ctx, id); err != nil {
		t.Fatal(err)
	}
	stored, err := cache.SetIfEpoch(ctx, id, []string{"stale"}, time.Minute, epoch)
	if err != nil || stored {
		t.Fatalf("SetIfEpoch after Invalidate = stored %v, err %v; want rejected", stored, err)
	}
	if _, hit, _ := cache.Get(ctx, id); hit {
		t.Fatal("stale permission set was cached after Invalidate")
	}

	// A fresh epoch stores, is readable, and is invalidated again.
	_, _, epoch, _ = cache.GetWithEpoch(ctx, id)
	if stored, err = cache.SetIfEpoch(ctx, id, []string{"fresh"}, time.Minute, epoch); err != nil || !stored {
		t.Fatalf("SetIfEpoch with current epoch = stored %v, err %v", stored, err)
	}
	got, hit, _, err := cache.GetWithEpoch(ctx, id)
	if err != nil || !hit || len(got) != 1 || got[0] != "fresh" {
		t.Fatalf("GetWithEpoch = %v, %v, %v", got, hit, err)
	}
	if err = cache.Invalidate(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, hit, _ = cache.Get(ctx, id); hit {
		t.Error("entry survived Invalidate")
	}
	if stored, _ = cache.SetIfEpoch(ctx, id, nil, time.Minute, "garbage"); stored {
		t.Error("SetIfEpoch accepted a malformed epoch token")
	}
}

// Not parallel: bumps the global epoch (see TestPermCache_InvalidateAll).
func TestPermCache_SetIfEpoch_RejectsWriteAfterInvalidateAll(t *testing.T) { //nolint:paralleltest // global epoch
	ctx := context.Background()
	cache := NewPermCache(testClient)
	id := uuid.New().String()
	_, _, epoch, err := cache.GetWithEpoch(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = cache.InvalidateAll(ctx); err != nil {
		t.Fatal(err)
	}
	if stored, err := cache.SetIfEpoch(ctx, id, []string{"stale"}, time.Minute, epoch); err != nil || stored {
		t.Fatalf("SetIfEpoch after InvalidateAll = stored %v, err %v; want rejected", stored, err)
	}
}

func TestPermCache_VersionTTLIsConfigurable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	id := uuid.New().String()
	cache := NewPermCacheWithVersionTTL(testClient, time.Minute)
	if err := cache.Invalidate(ctx, id); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	if n := ttlOf(t, permVersionKey(id)); n <= 0 || n > 60 {
		t.Errorf("version key TTL = %d, want at most 60 seconds", n)
	}
	if got := NewPermCache(testClient).versionTTL; got != DefaultPermVersionTTL {
		t.Errorf("default version TTL = %v, want %v", got, DefaultPermVersionTTL)
	}
}
