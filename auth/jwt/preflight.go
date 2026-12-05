package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	gojwt "github.com/golang-jwt/jwt/v5"

	"go.ralva.dev/identity/v3/auth"
)

const (
	// PreflightSubject is the "sub" of a preflight token, which names no user.
	PreflightSubject = "identity-preflight"

	// preflightAge is how long before it is issued a preflight token expired, far
	// past any leeway a verifier allows.
	preflightAge = 24 * time.Hour
	// maxPreflightToken bounds the body PreflightHandler reads.
	maxPreflightToken = 16 << 10
)

var (
	_ PreflightVerifier = (*Verifier)(nil)
	_ PreflightVerifier = (*KeyedIssuer)(nil)
)

// PreflightVerifier is what PreflightHandler reports on: a Verifier, or a
// KeyedIssuer validating its own tokens.
type PreflightVerifier interface {
	// AcceptedAlgorithms is the allow-list.
	AcceptedAlgorithms() []Algorithm
	// CheckPreflight reports whether a preflight token verifies.
	CheckPreflight(ctx context.Context, raw string) bool
}

// PreflightReport is what a consumer answers about the algorithms it takes.
type PreflightReport struct {
	// Verified says, for a posted preflight token, that its signature verified.
	Verified *bool `json:"verified,omitempty"`
	// Accepted is the consumer's allow-list.
	Accepted []Algorithm `json:"accepted_algorithms"`
}

// PreflightToken signs a token that asks a consumer whether it would accept s
// before an issuer signs with it. It grants nothing: it expired a day before it
// was made and names no user, so every validation refuses it. Only the reason
// for the refusal, "expired" rather than "invalid", shows that the algorithm is
// allowed, the key is known and the signature verifies.
func (s Signer) PreflightToken() (string, error) {
	if s.IsZero() {
		return "", ErrNoSigningKey
	}
	expired := time.Now().Add(-preflightAge)

	return s.sign(jwtClaims{
		ID:        uuid.NewV7().String(),
		Subject:   PreflightSubject,
		IssuedAt:  gojwt.NewNumericDate(expired.Add(-time.Minute)),
		ExpiresAt: gojwt.NewNumericDate(expired),
	})
}

// CheckPreflight reports whether raw, a token of Signer.PreflightToken, verifies
// under the verifier's allow-list and keys. It never accepts the token.
func (v *Verifier) CheckPreflight(ctx context.Context, raw string) bool {
	return checkPreflight(v.rules.accept, raw, v.keyFor(ctx))
}

// CheckPreflight is Verifier.CheckPreflight over the issuer's own keys.
func (i *KeyedIssuer) CheckPreflight(ctx context.Context, raw string) bool {
	return checkPreflight(i.rules.accept, raw, func(kid string) (VerificationKey, bool) {
		return i.keys.VerificationKey(ctx, kid)
	})
}

// PreflightHandler serves the preflight of a consumer, which
// "identity crypto preflight" calls: GET reports the allow-list, and POST with a
// preflight token as the body also reports whether it verifies. It answers
// nothing secret and grants nothing, so it needs no authentication.
func PreflightHandler(v PreflightVerifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		report := PreflightReport{Accepted: v.AcceptedAlgorithms()}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPreflightToken))
			if err != nil {
				http.Error(w, "unreadable body", http.StatusBadRequest)

				return
			}
			verified := v.CheckPreflight(r.Context(), strings.TrimSpace(string(body)))
			report.Verified = &verified
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)

			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(report)
	})
}

// Missing returns an error naming what the report lacks for alg: the algorithm
// in the allow-list and, when a token was posted, its verification.
func (r PreflightReport) Missing(alg Algorithm, posted bool) error {
	switch {
	case !slices.Contains(r.Accepted, alg):
		return fmt.Errorf("%w: %s is not accepted (accepts %s)",
			ErrAlgorithmNotAllowed, alg, joinAlgorithms(r.Accepted))
	case posted && (r.Verified == nil || !*r.Verified):
		return errors.New("jwt: the preflight token did not verify: is the new key in the keys it reads?")
	default:
		return nil
	}
}

// checkPreflight verifies a preflight token's signature. The parser checks the
// signature before the claims, so "expired" proves it.
func checkPreflight(accept []Algorithm, raw string, keyFor func(kid string) (VerificationKey, bool)) bool {
	subject := &jwtClaims{}
	if _, _, err := gojwt.NewParser().ParseUnverified(raw, subject); err != nil || subject.Subject != PreflightSubject {
		return false
	}
	_, err := claimRules{accept: accept}.parse(raw, keyFor)

	return errors.Is(err, auth.ErrTokenExpired)
}
