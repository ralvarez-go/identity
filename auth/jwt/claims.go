package jwt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/scope"
)

// compactJWTDots is the number of dot separators in a compact JWS/JWT.
const compactJWTDots = 2

// claimRules are the claim checks every verifier in this package applies.
type claimRules struct {
	issuer   string
	audience []string
	// accept is the algorithm allow-list. Empty means EdDSA only.
	accept []Algorithm
	leeway time.Duration
}

// IsCompactJWT reports whether raw has the three-segment compact JWT shape.
func IsCompactJWT(raw string) bool {
	return strings.Count(raw, ".") == compactJWTDots
}

// parse verifies raw against rules. keyFor resolves the verification key for
// a parsed token.
func (r claimRules) parse(
	raw string,
	keyFor func(kid string) (VerificationKey, bool),
) (*jwtClaims, error) {
	accept := r.accept
	if len(accept) == 0 {
		accept = []Algorithm{AlgorithmEdDSA}
	}
	methods := make([]string, len(accept))
	for i, alg := range accept {
		methods[i] = string(alg)
	}
	opts := []gojwt.ParserOption{
		gojwt.WithValidMethods(methods),
		gojwt.WithExpirationRequired(),
	}
	if r.issuer != "" {
		opts = append(opts, gojwt.WithIssuer(r.issuer))
	}
	if len(r.audience) > 0 {
		opts = append(opts, gojwt.WithAllAudiences(r.audience...))
	}
	if r.leeway > 0 {
		opts = append(opts, gojwt.WithLeeway(r.leeway))
	}

	token, err := gojwt.ParseWithClaims(raw, &jwtClaims{}, func(token *gojwt.Token) (any, error) {
		// The allow-list decides what is accepted, and the key decides which
		// algorithm it verifies; the token header only has to agree with both,
		// so a public key can never be used under another algorithm.
		alg := Algorithm(token.Method.Alg())
		if !slices.Contains(accept, alg) {
			return nil, auth.ErrTokenInvalid
		}
		kid, _ := token.Header["kid"].(string)
		key, ok := keyFor(kid)
		if !ok || key.Algorithm != alg {
			return nil, auth.ErrTokenInvalid
		}

		return key.Key, nil
	}, opts...)
	if err != nil {
		if errors.Is(err, gojwt.ErrTokenExpired) {
			return nil, auth.ErrTokenExpired
		}

		return nil, auth.ErrTokenInvalid
	}

	claims, ok := token.Claims.(*jwtClaims)
	if !ok || !token.Valid {
		return nil, auth.ErrTokenInvalid
	}

	return claims, nil
}

// claimTime converts an optional NumericDate to a time.Time; zero when unset.
func claimTime(t *gojwt.NumericDate) time.Time {
	if t == nil {
		return time.Time{}
	}

	return t.Time
}

// applicationScope returns the application the token must be bound to: the one
// on ctx, or an error under a strict issuer. A non-strict issuer outside an
// application keeps the deployment-wide behavior and returns empty strings.
func applicationScope(ctx context.Context, require bool) (id, code string, err error) {
	if scope.HasApplication(ctx) {
		id, code, _ = scope.RequireApplication(ctx)

		return id, code, nil
	}
	if require {
		return "", "", scope.ErrNoApplication
	}

	return "", "", nil
}

// checkClientID compares the token's client_id (RFC 9068) with the application
// the call acts for; the application id is the client id in this deployment. A
// token minted for an application is accepted only there: an empty client_id
// did not exist when the token was minted, and both a mismatch and a missing
// application on the validating side are a refusal.
func checkClientID(jc *jwtClaims, appID string) error {
	switch {
	case appID == "" && jc.ClientID == "":
		return nil
	case appID == "":
		return fmt.Errorf("%w: %w", auth.ErrApplicationMismatch, auth.ErrTokenInvalid)
	case jc.ClientID != appID:
		return fmt.Errorf("%w: %w", auth.ErrApplicationMismatch, auth.ErrTokenInvalid)
	default:
		return nil
	}
}

// checkClientIDOrOAuthScope accepts OAuth 2.1 access tokens that omit client_id
// when they carry a non-empty scope claim (their application binding is
// enforced by checkAudience). Legacy client_id-less session tokens carry no
// scope and remain refused.
func checkClientIDOrOAuthScope(jc *jwtClaims, appID string) error {
	if appID != "" && jc.ClientID == "" && strings.TrimSpace(jc.Scope) != "" {
		return nil
	}

	return checkClientID(jc, appID)
}

// checkAudience requires the token's audience to name appCode. A scoped
// verification parses with no configured audience and calls this, so a token
// minted for one application is reported as an application mismatch rather than
// as a generic invalid token.
func checkAudience(jc *jwtClaims, appCode string) error {
	if appCode == "" {
		return nil
	}
	if slices.Contains(jc.Audience, appCode) {
		return nil
	}

	// Join the old sentinel: a caller that already maps ErrTokenInvalid keeps
	// answering 401, and a multi-pool caller can tell this refusal apart.
	return fmt.Errorf("%w: %w", auth.ErrApplicationMismatch, auth.ErrTokenInvalid)
}
