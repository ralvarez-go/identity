package identitytest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"sync"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
)

// FakeOAuthCode is the authorization code an OAuthProvider accepts.
const FakeOAuthCode = "fake-code"

// ErrFakeOAuthRejected is what an OAuthProvider's Exchange returns for a code,
// verifier, nonce or redirect URI it does not accept.
var ErrFakeOAuthRejected = errors.New("identitytest: fake provider rejected the exchange")

// OAuthProvider is an in-memory auth.OAuthProvider for tests: no network, and
// it enforces what a real provider does, so a bug in the flow shows up. Its
// Exchange accepts only FakeOAuthCode, with the PKCE verifier that matches the
// challenge, the nonce and the redirect URI it was given by AuthCodeURL, and
// each flow once.
type OAuthProvider struct {
	// Err, when set, makes Exchange fail with it.
	Err   error
	flows map[string]fakeFlow
	name  string
	// Identity is what Exchange returns. Set it before finishing a flow.
	Identity auth.OAuthIdentity
	mu       sync.Mutex
}

// fakeFlow is what AuthCodeURL recorded for one nonce.
type fakeFlow struct {
	challenge   string
	redirectURI string
}

// NewOAuthProvider returns a provider registered under id that signs in the
// given identity (who).
func NewOAuthProvider(id string, who auth.OAuthIdentity) *OAuthProvider {
	return &OAuthProvider{name: id, Identity: who, flows: make(map[string]fakeFlow)}
}

// ID implements auth.OAuthProvider.
func (p *OAuthProvider) ID() string {
	return p.name
}

// AuthCodeURL implements auth.OAuthProvider.
func (p *OAuthProvider) AuthCodeURL(state, nonce, codeChallenge, redirectURI string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.flows[nonce] = fakeFlow{challenge: codeChallenge, redirectURI: redirectURI}
	q := url.Values{
		"state": {state}, "nonce": {nonce}, "code_challenge": {codeChallenge},
		"code_challenge_method": {"S256"}, "redirect_uri": {redirectURI}, "response_type": {"code"},
	}

	return "https://idp.example.test/authorize/" + url.PathEscape(p.name) + "?" + q.Encode()
}

// Exchange implements auth.OAuthProvider.
func (p *OAuthProvider) Exchange(
	_ context.Context,
	code, verifier, redirectURI, nonce string,
) (auth.OAuthIdentity, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Err != nil {
		return auth.OAuthIdentity{}, p.Err
	}
	flow, ok := p.flows[nonce]
	delete(p.flows, nonce)
	sum := sha256.Sum256([]byte(verifier))
	switch {
	case code != FakeOAuthCode:
		return auth.OAuthIdentity{}, fmt.Errorf("%w: code", ErrFakeOAuthRejected)
	case !ok:
		return auth.OAuthIdentity{}, fmt.Errorf("%w: nonce", ErrFakeOAuthRejected)
	case base64.RawURLEncoding.EncodeToString(sum[:]) != flow.challenge:
		return auth.OAuthIdentity{}, fmt.Errorf("%w: PKCE verifier", ErrFakeOAuthRejected)
	case redirectURI != flow.redirectURI:
		return auth.OAuthIdentity{}, fmt.Errorf("%w: redirect URI", ErrFakeOAuthRejected)
	}

	return p.Identity, nil
}

// OAuthRoundTrip runs a whole OAuth sign-in through provider: it begins the
// flow, then finishes it as the browser that started it would, with the
// fake's code. It returns the error either step reports, so a test can assert
// on it.
func (s *Service) OAuthRoundTrip(
	ctx context.Context,
	provider *OAuthProvider,
	returnTo string,
) (identity.OAuthOutcome, error) {
	begin, err := s.BeginOAuth(ctx, provider.ID(), returnTo)
	if err != nil {
		return identity.OAuthOutcome{}, fmt.Errorf("identitytest: begin oauth: %w", err)
	}
	out, err := s.FinishOAuth(ctx, provider.ID(), FakeOAuthCode, begin.State, begin.Binding, auth.DeviceInfo{})
	if err != nil {
		return identity.OAuthOutcome{}, fmt.Errorf("identitytest: finish oauth: %w", err)
	}

	return out, nil
}
