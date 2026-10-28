package jwt_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/ralvarezdev/identity/v2/auth"
	authjwt "github.com/ralvarezdev/identity/v2/auth/jwt"
)

var secret = []byte(strings.Repeat("s", authjwt.MinSecretLen))

func newIssuer(t *testing.T, mut func(*authjwt.Config)) *authjwt.Issuer {
	t.Helper()
	cfg := authjwt.Config{Secret: secret, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	if mut != nil {
		mut(&cfg)
	}
	i, err := authjwt.NewChecked(cfg)
	if err != nil {
		t.Fatalf("NewChecked: %v", err)
	}
	return i
}

func issue(t *testing.T, i *authjwt.Issuer) string {
	t.Helper()
	tok, err := i.IssueAccess(context.Background(), "sub", auth.Claims{UserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	return tok.Raw
}

func TestNewChecked_RejectsShortSecret(t *testing.T) {
	t.Parallel()
	_, err := authjwt.NewChecked(authjwt.Config{Secret: []byte("short")})
	if !errors.Is(err, authjwt.ErrWeakSecret) {
		t.Fatalf("err = %v, want ErrWeakSecret", err)
	}
	if _, err := authjwt.NewChecked(authjwt.Config{Secret: secret}); err != nil {
		t.Errorf("32-byte secret rejected: %v", err)
	}
}

func TestValidateAccess_RoundTrip(t *testing.T) {
	t.Parallel()
	i := newIssuer(t, nil)
	claims, err := i.ValidateAccess(context.Background(), issue(t, i))
	if err != nil {
		t.Fatalf("ValidateAccess: %v", err)
	}
	if claims.UserID != "u1" || claims.Subject != "sub" || claims.TokenID == "" {
		t.Errorf("claims = %+v", claims)
	}
}

func TestValidateAccess_RoundTripsAuthTime(t *testing.T) {
	t.Parallel()

	i := newIssuer(t, nil)
	authTime := time.Now().Add(-time.Minute).Truncate(time.Second)
	tok, err := i.IssueAccess(context.Background(), "sub", auth.Claims{UserID: "u1", AuthTime: authTime})
	if err != nil {
		t.Fatalf("IssueAccess: %v", err)
	}
	claims, err := i.ValidateAccess(context.Background(), tok.Raw)
	if err != nil {
		t.Fatalf("ValidateAccess: %v", err)
	}
	if !claims.AuthTime.Equal(authTime) {
		t.Errorf("AuthTime = %v, want %v", claims.AuthTime, authTime)
	}
}

func TestIssueAccess_OmitsAuthTimeWhenZero(t *testing.T) {
	t.Parallel()

	i := newIssuer(t, nil)
	token, _, err := gojwt.NewParser().ParseUnverified(issue(t, i), gojwt.MapClaims{})
	if err != nil {
		t.Fatalf("ParseUnverified: %v", err)
	}
	parsed, ok := token.Claims.(gojwt.MapClaims)
	if !ok {
		t.Fatalf("claims = %T, want MapClaims", token.Claims)
	}
	if _, present := parsed["auth_time"]; present {
		t.Error("a token without AuthTime carries an auth_time claim")
	}
}

func TestValidateAccess_PinsHS256(t *testing.T) {
	t.Parallel()
	i := newIssuer(t, nil)
	mk := func(m gojwt.SigningMethod, key any) string {
		jc := gojwt.RegisteredClaims{Subject: "s", ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Minute))}
		raw, err := gojwt.NewWithClaims(m, jc).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, raw := range map[string]string{
		"HS384": mk(gojwt.SigningMethodHS384, secret),
		"HS512": mk(gojwt.SigningMethodHS512, secret),
		"none":  mk(gojwt.SigningMethodNone, gojwt.UnsafeAllowNoneSignatureType),
	} {
		if _, err := i.ValidateAccess(context.Background(), raw); !errors.Is(err, auth.ErrTokenInvalid) {
			t.Errorf("%s: err = %v, want ErrTokenInvalid", name, err)
		}
	}
}

func TestValidateAccess_RejectsExpiredAndTampered(t *testing.T) {
	t.Parallel()
	expired := newIssuer(t, func(c *authjwt.Config) { c.AccessTTL = -time.Minute })
	if _, err := expired.ValidateAccess(
		context.Background(),
		issue(t, expired),
	); !errors.Is(
		err,
		auth.ErrTokenExpired,
	) {
		t.Errorf("expired: err = %v, want ErrTokenExpired", err)
	}
	i := newIssuer(t, nil)
	if _, err := i.ValidateAccess(context.Background(), issue(t, i)+"x"); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("tampered: err = %v, want ErrTokenInvalid", err)
	}
}

func TestValidateAccess_IssuerAudienceNotBefore(t *testing.T) {
	t.Parallel()
	cfg := func(c *authjwt.Config) { c.Issuer = "idp"; c.Audience = []string{"api"}; c.NotBefore = true }
	i := newIssuer(t, cfg)
	raw := issue(t, i)
	if _, err := i.ValidateAccess(context.Background(), raw); err != nil {
		t.Fatalf("configured issuer rejects own token: %v", err)
	}

	parsed, _, err := gojwt.NewParser().ParseUnverified(raw, &gojwt.RegisteredClaims{})
	if err != nil {
		t.Fatal(err)
	}
	rc, ok := parsed.Claims.(*gojwt.RegisteredClaims)
	if !ok {
		t.Fatalf("claims type %T", parsed.Claims)
	}
	if rc.Issuer != "idp" || len(rc.Audience) != 1 || rc.NotBefore == nil {
		t.Errorf("claims iss=%q aud=%v nbf=%v", rc.Issuer, rc.Audience, rc.NotBefore)
	}

	// A token without iss/aud (the zero-config issuer) must not satisfy a strict validator.
	plain := newIssuer(t, nil)
	if _, err := i.ValidateAccess(context.Background(), issue(t, plain)); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("token lacking iss/aud: err = %v, want ErrTokenInvalid", err)
	}
	other := newIssuer(t, func(c *authjwt.Config) { c.Issuer = "other"; c.Audience = []string{"api"} })
	if _, err := i.ValidateAccess(context.Background(), issue(t, other)); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("wrong issuer: err = %v, want ErrTokenInvalid", err)
	}
}

func TestNew_LegacyConstructorStillWorks(t *testing.T) {
	t.Parallel()
	i := authjwt.New([]byte("tiny"), time.Minute, time.Hour)
	if _, err := i.ValidateAccess(context.Background(), issue(t, i)); err != nil {
		t.Errorf("legacy New round trip: %v", err)
	}
}

func TestActor_IsTheActClaimAndRoundTrips(t *testing.T) {
	t.Parallel()
	i := newIssuer(t, nil)
	ctx := context.Background()

	tok, err := i.IssueAccess(ctx, "customer", auth.Claims{UserID: "customer", Actor: "admin-1"})
	if err != nil {
		t.Fatalf("IssueAccess: %v", err)
	}
	claims, err := i.ValidateAccess(ctx, tok.Raw)
	if err != nil || claims.Actor != "admin-1" || claims.UserID != "customer" {
		t.Fatalf("claims = %+v, %v, want the actor carried", claims, err)
	}

	// RFC 8693: "act" is an object naming the actor in "sub".
	parsedTok, _, err := gojwt.NewParser().ParseUnverified(tok.Raw, gojwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	mapClaims, ok := parsedTok.Claims.(gojwt.MapClaims)
	if !ok {
		t.Fatalf("claims = %T, want MapClaims", parsedTok.Claims)
	}
	act, ok := mapClaims["act"].(map[string]any)
	if !ok || act["sub"] != "admin-1" {
		t.Errorf("act claim = %v, want {sub: admin-1}", mapClaims["act"])
	}

	// An ordinary token has no act claim and no actor.
	plain, err := i.IssueAccess(ctx, "u", auth.Claims{UserID: "u"})
	if err != nil {
		t.Fatal(err)
	}
	pt, _, _ := gojwt.NewParser().ParseUnverified(plain.Raw, gojwt.MapClaims{})
	plainClaims, _ := pt.Claims.(gojwt.MapClaims)
	if _, present := plainClaims["act"]; present {
		t.Error("a token without an actor carries an act claim")
	}
	if got, _ := i.ValidateAccess(ctx, plain.Raw); got.Actor != "" {
		t.Errorf("Actor = %q on an ordinary token", got.Actor)
	}
}

func TestIssueAccessFor_ShortensAndCapsTheTTL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	i := newIssuer(t, nil) // AccessTTL one minute

	short := 10 * time.Second
	tok, err := i.IssueAccessFor(ctx, "sub", auth.Claims{UserID: "u1"}, short)
	if err != nil {
		t.Fatalf("IssueAccessFor: %v", err)
	}
	if d := time.Until(tok.ExpiresAt); d > short || d < short/2 {
		t.Errorf("ExpiresAt in %v, want about %v", d, short)
	}

	// A TTL above the issuer's access lifetime is capped to it.
	tok, err = i.IssueAccessFor(ctx, "sub", auth.Claims{UserID: "u1"}, time.Hour)
	if err != nil {
		t.Fatalf("IssueAccessFor with a long TTL: %v", err)
	}
	if d := time.Until(tok.ExpiresAt); d > time.Minute || d < time.Minute-time.Second {
		t.Errorf("ExpiresAt in %v, want the access lifetime (one minute)", d)
	}
	if claims, err := i.ValidateAccess(ctx, tok.Raw); err != nil || claims.UserID != "u1" {
		t.Errorf("the short token must validate: %+v, %v", claims, err)
	}
}
