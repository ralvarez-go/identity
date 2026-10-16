package jwt

import (
	"crypto/ed25519"
	"errors"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/ralvarezdev/identity/v2/auth"
)

// claimRules are the claim checks every verifier in this package applies.
type claimRules struct {
	issuer   string
	audience []string
	leeway   time.Duration
}

// parse verifies raw against rules. keyFor resolves the verification key for
// a parsed token; legacySecret is the secret that may verify HS256
// tokens, or nil when HS256 is rejected outright.
func (r claimRules) parse(
	raw string,
	keyFor func(kid string) (ed25519.PublicKey, bool),
	legacySecret []byte,
) (*jwtClaims, error) {
	methods := []string{AlgEdDSA}
	if len(legacySecret) > 0 {
		methods = append(methods, gojwt.SigningMethodHS256.Alg())
	}

	opts := []gojwt.ParserOption{gojwt.WithValidMethods(methods), gojwt.WithExpirationRequired()}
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
		// The key type follows the token's algorithm, never the other way
		// round, so a public key can never be used as an HMAC secret.
		switch token.Method.Alg() {
		case AlgEdDSA:
			kid, _ := token.Header["kid"].(string)
			key, ok := keyFor(kid)
			if !ok {
				return nil, auth.ErrTokenInvalid
			}

			return key, nil
		case gojwt.SigningMethodHS256.Alg():
			return legacySecret, nil
		default:
			return nil, auth.ErrTokenInvalid
		}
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
