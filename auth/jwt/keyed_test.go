package jwt_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/scope"
)

const legacySecret = "0123456789abcdef0123456789abcdef"

// jwksOutageRig serves one key and can be taken down; the client runs on a
// clock the test moves.
type jwksOutageRig struct {
	client *jwt.JWKSClient
	down   *atomic.Bool
	clock  *atomic.Int64 // nanoseconds since the base time
	kid    string
}

func newKeyed(t *testing.T, mutate func(*jwt.KeyedConfig)) (*jwt.KeyedIssuer, jwt.SigningKey) {
	t.Helper()

	key, err := jwt.GenerateKey()
	require.NoError(t, err)

	cfg := jwt.KeyedConfig{
		Active:     key,
		AccessTTL:  time.Minute,
		RefreshTTL: time.Hour,
	} //nolint:exhaustruct // optional fields default
	if mutate != nil {
		mutate(&cfg)
	}
	issuer, err := jwt.NewKeyedIssuer(cfg)
	require.NoError(t, err)

	return issuer, key
}

func mintAccess(t *testing.T, issuer auth.TokenIssuer) string {
	t.Helper()

	token, err := issuer.IssueAccess(
		t.Context(),
		"user-1",
		auth.Claims{UserID: "user-1"},
	) //nolint:exhaustruct // only the user matters
	require.NoError(t, err)

	return token.Raw
}

func TestKeyedIssuer_roundTripCarriesKid(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, nil)
	raw := mintAccess(t, issuer)

	parsed, _, err := gojwt.NewParser().ParseUnverified(raw, gojwt.MapClaims{})
	require.NoError(t, err)
	require.Equal(t, jwt.AlgEdDSA, parsed.Method.Alg())
	require.Equal(t, key.KID, parsed.Header["kid"])
	require.Equal(t, jwt.KeyID(key.Public().Key), key.KID, "kid is the RFC 7638 thumbprint")

	claims, err := issuer.ValidateAccess(t.Context(), raw)
	require.NoError(t, err)
	require.Equal(t, "user-1", claims.UserID)
}

func TestKeyedIssuer_carriesAuthTime(t *testing.T) {
	t.Parallel()

	issuer, _ := newKeyed(t, nil)
	authTime := time.Now().Add(-time.Minute).Truncate(time.Second)
	tok, err := issuer.IssueAccess(t.Context(), "sub", auth.Claims{UserID: "u1", AuthTime: authTime})
	if err != nil {
		t.Fatalf("IssueAccess: %v", err)
	}
	claims, err := issuer.ValidateAccess(t.Context(), tok.Raw)
	if err != nil {
		t.Fatalf("ValidateAccess: %v", err)
	}
	if !claims.AuthTime.Equal(authTime) {
		t.Errorf("AuthTime = %v, want %v", claims.AuthTime, authTime)
	}
}

func TestVerifier_cannotMintAndChecksWithPublicKeysOnly(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, nil)
	raw := mintAccess(t, issuer)

	verifier, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public())},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)

	claims, err := verifier.ValidateAccess(t.Context(), raw)
	require.NoError(t, err)
	require.Equal(t, "user-1", claims.Subject)

	// A Verifier has no IssueAccess: it is not an auth.TokenIssuer.
	var v any = verifier
	_, mints := v.(auth.TokenIssuer)
	require.False(t, mints)
}

func TestVerifier_rejectsHS256AndNoneAndWrongKeys(t *testing.T) {
	t.Parallel()

	_, key := newKeyed(t, nil)
	verifier, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public())},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)

	claims := gojwt.RegisteredClaims{
		Subject:   "u",
		ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Minute)),
	} //nolint:exhaustruct // minimal claims

	hs, err := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims).SignedString([]byte(legacySecret))
	require.NoError(t, err)
	_, err = verifier.ValidateAccess(t.Context(), hs)
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "a verifier never accepts the shared secret")

	none, err := gojwt.NewWithClaims(gojwt.SigningMethodNone, claims).SignedString(gojwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	_, err = verifier.ValidateAccess(t.Context(), none)
	require.ErrorIs(t, err, auth.ErrTokenInvalid)

	// Ed25519 token whose public key (by kid) is wrong for the signer.
	other, otherKey := newKeyed(t, nil)
	_ = otherKey
	_, err = verifier.ValidateAccess(t.Context(), mintAccess(t, other))
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "an unknown kid is rejected")
}

func TestKeyedIssuer_rotationKeepsRetiredKeysVerifying(t *testing.T) {
	t.Parallel()

	oldIssuer, oldKey := newKeyed(t, nil)
	oldToken := mintAccess(t, oldIssuer)

	newKey, err := jwt.GenerateKey()
	require.NoError(t, err)

	rotated, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{ //nolint:exhaustruct // optional fields default
		Active: newKey, Retired: []jwt.PublicKey{oldKey.Public()}, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	})
	require.NoError(t, err)

	_, err = rotated.ValidateAccess(t.Context(), oldToken)
	require.NoError(t, err, "a token signed before the rotation still verifies")
	_, err = rotated.ValidateAccess(t.Context(), mintAccess(t, rotated))
	require.NoError(t, err)

	require.Len(t, rotated.JWKS().Keys, 2, "the JWKS publishes the active and the retired key")

	dropped, err := jwt.NewKeyedIssuer(
		jwt.KeyedConfig{Active: newKey, AccessTTL: time.Minute, RefreshTTL: time.Hour},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)
	_, err = dropped.ValidateAccess(t.Context(), oldToken)
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "once the retired key is dropped its tokens stop verifying")
}

func mustKey(t *testing.T) jwt.SigningKey {
	t.Helper()

	key, err := jwt.GenerateKey()
	require.NoError(t, err)

	return key
}

func TestKeyedIssuer_audienceIsEnforced(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, func(c *jwt.KeyedConfig) { c.Audience = []string{"app-one"} })
	raw := mintAccess(t, issuer)

	first, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public()), Audience: []string{"app-one"}},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)
	_, err = first.ValidateAccess(t.Context(), raw)
	require.NoError(t, err)

	second, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public()), Audience: []string{"app-two"}},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)
	_, err = second.ValidateAccess(t.Context(), raw)
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "a token minted for another application is rejected")
}

func TestKeyedIssuer_expiredTokenIsReported(t *testing.T) {
	t.Parallel()

	issuer, _ := newKeyed(t, func(c *jwt.KeyedConfig) { c.AccessTTL = -time.Minute })
	_, err := issuer.ValidateAccess(t.Context(), mintAccess(t, issuer))
	require.ErrorIs(t, err, auth.ErrTokenExpired)
}

func TestKeyedIssuer_rejectsMissingKey(t *testing.T) {
	t.Parallel()

	_, err := jwt.NewKeyedIssuer(
		jwt.KeyedConfig{AccessTTL: time.Minute},
	) //nolint:exhaustruct // optional fields default
	require.ErrorIs(t, err, jwt.ErrNoSigningKey)
}

func TestJWKS_roundTripHasNoPrivateMaterial(t *testing.T) {
	t.Parallel()

	key := mustKey(t)
	data, err := jwt.NewJWKS(key.Public()).JSON()
	require.NoError(t, err)

	var generic map[string][]map[string]any
	require.NoError(t, json.Unmarshal(data, &generic))
	require.NotContains(t, generic["keys"][0], "d", "the private scalar is never published")

	keys, err := jwt.ParseJWKS(data)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, key.KID, keys[0].KID)
	require.True(t, key.Public().Key.Equal(keys[0].Key))
}

func TestParsePrivateKeyPEM_rejectsGarbage(t *testing.T) {
	t.Parallel()

	_, err := jwt.ParsePrivateKeyPEM([]byte("not pem"))
	require.ErrorIs(t, err, jwt.ErrInvalidKey)
}

func TestJWKSClient_picksUpARotationAndSurvivesAnOutage(t *testing.T) {
	t.Parallel()

	first := mustKey(t)
	second := mustKey(t)

	var current atomic.Pointer[jwt.JWKS]
	set := jwt.NewJWKS(first.Public())
	current.Store(&set)

	var down atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)

			return
		}
		_ = json.NewEncoder(w).Encode(current.Load())
	}))
	t.Cleanup(srv.Close)

	client, err := jwt.NewJWKSClient(
		jwt.JWKSClientConfig{URL: srv.URL, TTL: time.Hour, MinRefresh: time.Millisecond},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)

	// The rate limit reads the clock: each step moves it past MinRefresh
	// instead of waiting on the wall clock.
	var elapsed atomic.Int64
	base := time.Now()
	client.SetClock(func() time.Time { return base.Add(time.Duration(elapsed.Load())) })

	_, ok := client.Key(t.Context(), first.KID)
	require.True(t, ok)
	_, ok = client.Key(t.Context(), first.KID)
	require.True(t, ok)
	require.Equal(t, int32(1), hits.Load(), "a cached key does not refetch")

	// Rotation: the issuer now publishes a new key; an unknown kid refreshes.
	rotated := jwt.NewJWKS(second.Public(), first.Public())
	current.Store(&rotated)
	elapsed.Add(int64(time.Second))
	_, ok = client.Key(t.Context(), second.KID)
	require.True(t, ok, "an unknown kid triggers a refresh")

	// Outage: the cached set keeps serving known keys.
	down.Store(true)
	elapsed.Add(int64(time.Second))
	_, ok = client.Key(t.Context(), "unknown")
	require.False(t, ok)
	_, ok = client.Key(t.Context(), second.KID)
	require.True(t, ok, "a failed refresh keeps the cached keys")
}

func newJWKSOutageRig(t *testing.T, cfg jwt.JWKSClientConfig) *jwksOutageRig {
	t.Helper()

	key := mustKey(t)
	set := jwt.NewJWKS(key.Public())
	rig := &jwksOutageRig{kid: key.KID, down: new(atomic.Bool), clock: new(atomic.Int64)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if rig.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)

			return
		}
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(srv.Close)

	cfg.URL = srv.URL
	client, err := jwt.NewJWKSClient(cfg)
	require.NoError(t, err)
	base := time.Now()
	client.SetClock(func() time.Time { return base.Add(time.Duration(rig.clock.Load())) })
	rig.client = client

	return rig
}

func (r *jwksOutageRig) advance(d time.Duration) {
	r.clock.Add(int64(d))
}

func (r *jwksOutageRig) has(t *testing.T, kid string) bool {
	t.Helper()
	_, ok := r.client.Key(t.Context(), kid)

	return ok
}

func TestJWKSClient_failsClosedOnceTheCacheIsTooStale(t *testing.T) {
	t.Parallel()

	rig := newJWKSOutageRig(
		t,
		jwt.JWKSClientConfig{TTL: time.Minute, MinRefresh: time.Second, MaxStale: time.Hour},
	) //nolint:exhaustruct // URL is set by the rig
	require.True(t, rig.has(t, rig.kid))

	rig.down.Store(true)
	rig.advance(10 * time.Minute)
	require.True(t, rig.has(t, rig.kid), "a short outage keeps verifying from the cache")
	rig.advance(49 * time.Minute) // 59 minutes since the last good fetch
	require.True(t, rig.has(t, rig.kid), "still inside MaxStale")
	rig.advance(2 * time.Minute) // 61 minutes
	require.False(t, rig.has(t, rig.kid), "past MaxStale the cache is not trusted")

	rig.down.Store(false)
	rig.advance(time.Minute)
	require.True(t, rig.has(t, rig.kid), "the issuer is back: the set refreshes and verifies again")
}

func TestJWKSClient_failsClosedEvenWhileTheCachedSetLooksFresh(t *testing.T) {
	t.Parallel()

	// A TTL longer than MaxStale: only a failed refresh (an unknown kid forces
	// one) marks the cache as living on borrowed time.
	rig := newJWKSOutageRig(
		t,
		jwt.JWKSClientConfig{TTL: 1000 * time.Hour, MinRefresh: time.Second, MaxStale: time.Hour},
	) //nolint:exhaustruct // URL is set by the rig
	require.True(t, rig.has(t, rig.kid))

	rig.down.Store(true)
	rig.advance(30 * time.Minute)
	require.False(t, rig.has(t, "unknown"))
	require.True(t, rig.has(t, rig.kid))
	rig.advance(2 * time.Hour)
	require.False(t, rig.has(t, rig.kid), "a failing refresh older than MaxStale closes the cache")
}

func TestJWKSClient_negativeMaxStaleKeepsServingTheCache(t *testing.T) {
	t.Parallel()

	rig := newJWKSOutageRig(
		t,
		jwt.JWKSClientConfig{TTL: time.Minute, MinRefresh: time.Second, MaxStale: -1},
	) //nolint:exhaustruct // URL is set by the rig
	require.True(t, rig.has(t, rig.kid))

	rig.down.Store(true)
	rig.advance(1000 * time.Hour)
	require.True(t, rig.has(t, rig.kid), "a negative MaxStale disables the limit")
}

func TestJWKSClient_defaultMaxStaleIsADay(t *testing.T) {
	t.Parallel()

	rig := newJWKSOutageRig(
		t,
		jwt.JWKSClientConfig{TTL: time.Minute, MinRefresh: time.Second},
	) //nolint:exhaustruct // URL is set by the rig
	require.True(t, rig.has(t, rig.kid))

	rig.down.Store(true)
	rig.advance(23 * time.Hour)
	require.True(t, rig.has(t, rig.kid))
	rig.advance(2 * time.Hour)
	require.False(t, rig.has(t, rig.kid))
}

func TestJWKSClient_requiresURL(t *testing.T) {
	t.Parallel()

	_, err := jwt.NewJWKSClient(jwt.JWKSClientConfig{}) //nolint:exhaustruct // the zero value is the case under test
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "JWKS URL"))
}

func TestKeyedIssuer_serviceAccessCarriesTheRequestedAudience(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, func(c *jwt.KeyedConfig) { c.Audience = []string{"ignored-default"} })

	token, err := issuer.IssueServiceAccess(t.Context(), "sa_123", []string{"app-one"})
	require.NoError(t, err)

	first, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public()), Audience: []string{"app-one"}},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)
	claims, err := first.ValidateAccess(t.Context(), token.Raw)
	require.NoError(t, err)
	require.Equal(t, jwt.ServiceSubjectPrefix+"sa_123", claims.Subject)
	require.Empty(t, claims.UserID, "a service account has no user")

	second, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public()), Audience: []string{"app-two"}},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)
	_, err = second.ValidateAccess(t.Context(), token.Raw)
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "another application rejects it")
}

func TestVerifier_validateAccessForChecksThePerCallAudience(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, nil)
	token, err := issuer.IssueServiceAccess(t.Context(), "sa_1", []string{"app-one"})
	require.NoError(t, err)

	verifier, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public())},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)

	_, err = verifier.ValidateAccessFor(t.Context(), token.Raw, "app-one")
	require.NoError(t, err)

	_, err = verifier.ValidateAccessFor(t.Context(), token.Raw, "app-two")
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "a token minted for app-one cannot act for app-two")
}

func TestKeyedIssuer_userTokenAudienceFollowsTheScopedApplication(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, func(c *jwt.KeyedConfig) { c.Audience = []string{"fallback"} })
	verifier, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public())},
	) //nolint:exhaustruct // the audience is per call
	require.NoError(t, err)

	scoped := scope.WithApplication(t.Context(), "app-id", "app-one")
	token, err := issuer.IssueAccess(
		scoped,
		"user-1",
		auth.Claims{UserID: "user-1"},
	) //nolint:exhaustruct // only the user matters
	require.NoError(t, err)

	_, err = verifier.ValidateAccessFor(t.Context(), token.Raw, "app-one")
	require.NoError(t, err, "a token minted while serving app-one is for app-one")
	_, err = verifier.ValidateAccessFor(t.Context(), token.Raw, "fallback")
	require.ErrorIs(t, err, auth.ErrTokenInvalid)

	unscoped, err := issuer.IssueAccess(
		t.Context(),
		"user-1",
		auth.Claims{UserID: "user-1"},
	) //nolint:exhaustruct // only the user matters
	require.NoError(t, err)
	_, err = verifier.ValidateAccessFor(t.Context(), unscoped.Raw, "fallback")
	require.NoError(t, err, "no scope keeps the configured audience")
}

func TestKeyedIssuer_validationRequiresTheScopedApplicationsAudience(t *testing.T) {
	t.Parallel()

	issuer, _ := newKeyed(t, func(c *jwt.KeyedConfig) { c.Audience = []string{"fallback"} })
	scoped := scope.WithApplication(t.Context(), "app-one-id", "app-one")
	other := scope.WithApplication(t.Context(), "other-id", "other")

	token, err := issuer.IssueAccess(
		scoped,
		"user-1",
		auth.Claims{UserID: "user-1"},
	) //nolint:exhaustruct // only the user matters
	require.NoError(t, err)

	_, err = issuer.ValidateAccess(scoped, token.Raw)
	require.NoError(t, err, "a token is valid for the application it was minted for")
	_, err = issuer.ValidateAccess(other, token.Raw)
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "and for no other")
	_, err = issuer.ValidateAccess(t.Context(), token.Raw)
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "an unscoped call still requires the configured audience")

	unscoped, err := issuer.IssueAccess(
		t.Context(),
		"user-1",
		auth.Claims{UserID: "user-1"},
	) //nolint:exhaustruct // only the user matters
	require.NoError(t, err)
	_, err = issuer.ValidateAccess(t.Context(), unscoped.Raw)
	require.NoError(t, err, "no scope keeps the configured audience")
}

func TestKeyedIssuer_carriesTheActorToIssuerAndVerifier(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, nil)
	tok, err := issuer.IssueAccess(t.Context(), "customer", auth.Claims{UserID: "customer", Actor: "admin-1"})
	require.NoError(t, err)

	claims, err := issuer.ValidateAccess(t.Context(), tok.Raw)
	require.NoError(t, err)
	require.Equal(t, "admin-1", claims.Actor)

	// A service that only verifies (JWKS) sees the actor too.
	verifier, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public())},
	) //nolint:exhaustruct // optional fields default
	require.NoError(t, err)
	got, err := verifier.ValidateAccess(t.Context(), tok.Raw)
	require.NoError(t, err)
	require.Equal(t, "admin-1", got.Actor)
	require.Equal(t, "customer", got.UserID)

	// A service-account token has no actor.
	svc, err := issuer.IssueServiceAccess(t.Context(), "client-1", []string{"app"})
	require.NoError(t, err)
	sc, err := verifier.ValidateAccessFor(t.Context(), svc.Raw, "app")
	require.NoError(t, err)
	require.Empty(t, sc.Actor)
}

func TestKeyedIssuer_serviceTokenBindsTheApplication(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, nil)
	token, err := issuer.IssueServiceToken(t.Context(), "pool.abc", "app-1", "app-one")
	require.NoError(t, err)

	verifier, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public())},
	) //nolint:exhaustruct // the audience is per call
	require.NoError(t, err)

	sub, ok := verifier.PeekSubject(token.Raw)
	require.True(t, ok)
	require.Equal(t, jwt.ServiceSubjectPrefix+"pool.abc", sub)

	claims, err := verifier.ValidateAccessForApplication(t.Context(), token.Raw, "app-one", "app-1")
	require.NoError(t, err)
	require.Equal(t, "app-1", claims.ClientID, "client_id is the application id")
	require.Empty(t, claims.UserID)

	_, err = verifier.ValidateAccessForApplication(t.Context(), token.Raw, "app-one", "app-2")
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "another application id is refused")
	_, err = verifier.ValidateAccessForApplication(t.Context(), token.Raw, "app-two", "app-1")
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "another audience is refused")
}

func TestVerifier_peekSubjectReadsWithoutTrusting(t *testing.T) {
	t.Parallel()

	verifier, err := jwt.NewVerifier(
		jwt.VerifierConfig{Keys: jwt.NewStaticKeys()},
	) //nolint:exhaustruct // only the peek is under test
	require.NoError(t, err)
	_, ok := verifier.PeekSubject("not a jwt")
	require.False(t, ok)
	_, ok = verifier.PeekSubject("")
	require.False(t, ok)
}
