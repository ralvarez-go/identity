package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/user"
)

const (
	// DefaultOAuthStateTTL is how long a started OAuth flow may take to come
	// back from the provider.
	DefaultOAuthStateTTL = 10 * time.Minute

	// oauthCeremonyPrefix tells an OAuth ceremony id from a WebAuthn one in the
	// shared CeremonyStore.
	oauthCeremonyPrefix = "oauth:"

	// oauthSecretCount is how many of them a flow needs: state, nonce, PKCE
	// verifier and binding token.
	oauthSecretCount = 4

	// oauthSecretBytes is the size of the random state, nonce, PKCE verifier
	// and binding token (43 base64url characters, the PKCE minimum).
	oauthSecretBytes = 32

	// providerPlaceholder in OAuthConfig.RedirectURL is replaced by the id of
	// the provider the flow is for.
	providerPlaceholder = "{provider}"
)

// ErrOAuthConfig is returned by New for an OAuth configuration that cannot
// work: no providers, a redirect URL that is not absolute http(s), no linked
// account store or CeremonyStore, or token storage without a SecretBox.
var ErrOAuthConfig = errors.New("app: invalid OAuth config")

// OAuthConfig turns on sign-in through external providers (ADR 0004). Off
// unless passed to New with WithOAuth.
type OAuthConfig struct {
	// RedirectURL is the callback the provider returns the browser to, fixed
	// here and never taken from a request. "{provider}" is replaced by the
	// provider id, so one value serves several providers.
	RedirectURL string
	// Providers are the configured providers, each registered under its ID.
	Providers []auth.OAuthProvider
	// TrustedOrigins are the origins ("https://app.example.com") a return URL
	// may point at besides relative paths. An exact match is required.
	TrustedOrigins []string
	// StateTTL bounds how long a flow may take; zero means DefaultOAuthStateTTL.
	StateTTL time.Duration
	// AllowSignUp lets a provider identity with no account create one. Off by
	// default so enabling OAuth does not open registration; when on, the
	// BeforeRegister hooks run for it.
	AllowSignUp bool
	// StoreTokens keeps the provider's tokens, sealed with the SecretBox, in the
	// account. Off by default; it needs a SecretBox.
	StoreTokens bool
}

// oauthRuntime is the validated OAuth wiring of a Service.
type oauthRuntime struct {
	providers map[string]auth.OAuthProvider
	accounts  auth.AccountStore
	store     auth.CeremonyStore
	sealer    *auth.TOTPSealer
	trusted   map[string]struct{}
	cfg       OAuthConfig
}

// OAuthBegin is what BeginOAuth returns.
type OAuthBegin struct {
	// URL is where to send the browser: the provider's authorization endpoint.
	URL string
	// State is the ceremony id, the "state" the provider echoes back.
	State string
	// Binding is a secret to keep in the browser that started the flow (a
	// short-lived, HttpOnly, Secure, SameSite=Lax, __Host- cookie) and pass back
	// to FinishOAuth, so a callback finished from another browser is refused.
	Binding string
}

// OAuthOutcome is what FinishOAuth returns.
type OAuthOutcome struct {
	// ReturnTo is the validated destination the flow started with, or "".
	ReturnTo string
	// Result is the sign-in: a TokenPair, or NeedsTwoFA with a pre-auth token
	// when the user has TOTP enabled (finish it with CompleteTwoFA).
	Result auth.Result
	// Created is true when the sign-in created the account, Linked when it
	// linked the provider identity to an existing one.
	Created bool
	Linked  bool
	// Link is true when the flow was an explicit link started by a signed-in
	// user (BeginOAuthLink): the identity is now linked to that user, nobody was
	// signed in by it and Result is empty.
	Link bool
}

// oauthCeremony is what a flow keeps in the CeremonyStore between begin and
// finish. Binding is the hash of the binding token, never the token.
type oauthCeremony struct {
	Provider string `json:"provider"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	ReturnTo string `json:"return_to,omitempty"`
	Binding  string `json:"binding"`
	// PoolID and AppID bind the ceremony to the tenant that began it; a
	// callback finished under another pool or application is refused.
	PoolID string `json:"pool_id,omitempty"`
	AppID  string `json:"app_id,omitempty"`
	// Link marks a flow a signed-in user started to link a provider; the user is
	// the ceremony's user id, held by the store.
	Link bool `json:"link,omitempty"`
}

// WithOAuth enables sign-in through external providers. New fails with
// ErrOAuthConfig unless Deps.Accounts and a CeremonyStore (through
// Config.AuthExtensions) are set, and, with StoreTokens, a SecretBox.
func WithOAuth(oauth OAuthConfig) Option {
	return func(c *Config) { c.oauth = &oauth }
}

// initOAuth validates the OAuth configuration and wires the runtime. It does
// nothing when OAuth is not enabled.
func (a *Service) initOAuth(d Deps) error {
	cfg := a.cfg.oauth
	if cfg == nil {
		return nil
	}
	ext := a.cfg.AuthExtensions
	switch {
	case len(cfg.Providers) == 0:
		return fmt.Errorf("%w: no providers", ErrOAuthConfig)
	case d.Accounts == nil:
		return fmt.Errorf("%w: Deps.Accounts is required", ErrOAuthConfig)
	case ext.CeremonyStore == nil:
		return fmt.Errorf("%w: a CeremonyStore is required (Config.AuthExtensions)", ErrOAuthConfig)
	case cfg.StoreTokens && ext.SecretBox == nil:
		return fmt.Errorf("%w: StoreTokens needs a SecretBox (Config.AuthExtensions)", ErrOAuthConfig)
	}
	if u, err := url.Parse(cfg.RedirectURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: RedirectURL must be an absolute http(s) URL", ErrOAuthConfig)
	}
	rt := &oauthRuntime{
		providers: make(map[string]auth.OAuthProvider, len(cfg.Providers)),
		accounts:  d.Accounts,
		store:     ext.CeremonyStore,
		trusted:   make(map[string]struct{}, len(cfg.TrustedOrigins)),
		cfg:       *cfg,
	}
	if rt.cfg.StateTTL <= 0 {
		rt.cfg.StateTTL = DefaultOAuthStateTTL
	}
	if cfg.StoreTokens {
		rt.sealer = auth.NewTOTPSealer(ext.SecretBox)
	}
	for _, p := range cfg.Providers {
		if p == nil || p.ID() == "" {
			return fmt.Errorf("%w: a provider has no ID", ErrOAuthConfig)
		}
		if _, dup := rt.providers[p.ID()]; dup {
			return fmt.Errorf("%w: duplicate provider %q", ErrOAuthConfig, p.ID())
		}
		rt.providers[p.ID()] = p
	}
	for _, raw := range cfg.TrustedOrigins {
		origin, ok := originOf(raw)
		if !ok {
			return fmt.Errorf("%w: trusted origin %q is not an http(s) origin", ErrOAuthConfig, raw)
		}
		rt.trusted[origin] = struct{}{}
	}
	a.oauth = rt

	return nil
}

// originOf returns the lower-cased scheme://host[:port] of an absolute http(s)
// URL, and false for anything else (or for a URL with credentials).
func originOf(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}

	return strings.ToLower(u.Scheme + "://" + u.Host), true
}

// validateReturnTo accepts "" , a relative path (one leading slash, not two, no
// backslash or control characters) or an absolute URL whose origin exactly
// matches a trusted origin. It returns the value to keep.
func (o *oauthRuntime) validateReturnTo(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "", auth.ErrOAuthReturnToNotTrusted
		}
	}
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return "", auth.ErrOAuthReturnToNotTrusted
		}
		if u, err := url.Parse(raw); err != nil || u.Scheme != "" || u.Host != "" {
			return "", auth.ErrOAuthReturnToNotTrusted
		}

		return raw, nil
	}
	origin, ok := originOf(raw)
	if !ok {
		return "", auth.ErrOAuthReturnToNotTrusted
	}
	if _, trusted := o.trusted[origin]; !trusted {
		return "", auth.ErrOAuthReturnToNotTrusted
	}

	return raw, nil
}

// redirectURI is the callback for provider.
func (o *oauthRuntime) redirectURI(provider string) string {
	return strings.ReplaceAll(o.cfg.RedirectURL, providerPlaceholder, url.PathEscape(provider))
}

// oauthSecret returns a random base64url string of oauthSecretBytes bytes.
func oauthSecret() (string, error) {
	b := make([]byte, oauthSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("app: oauth: random: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

// digest is the hex SHA-256 of s.
func digest(s string) string {
	sum := sha256.Sum256([]byte(s))

	return hex.EncodeToString(sum[:])
}

// BeginOAuth starts a sign-in through provider. returnTo, when set, must be a
// relative path or an origin in OAuthConfig.TrustedOrigins
// (auth.ErrOAuthReturnToNotTrusted otherwise); it is kept with the flow and
// handed back by FinishOAuth, never read from the callback. It returns
// auth.ErrUnsupported when OAuth is not enabled and
// auth.ErrOAuthProviderUnknown for a provider that is not configured.
func (a *Service) BeginOAuth(ctx context.Context, provider, returnTo string) (OAuthBegin, error) {
	return a.beginOAuth(ctx, provider, returnTo, "")
}

// BeginOAuthLink starts a flow for the signed-in user in claims to link a
// provider to their account. It needs a fresh session (auth.ErrStaleSession
// beyond Config.FreshSessionAge): a link is a new way to sign in, and one added
// from a stolen session would outlive it. The user is kept in the server-held
// ceremony and FinishOAuth reads it from there, never from a cookie; the same
// state, binding token and return-URL rules as BeginOAuth apply. Finish it with
// FinishOAuth: it returns an outcome with Link set and signs nobody in.
func (a *Service) BeginOAuthLink(
	ctx context.Context,
	claims auth.Claims,
	provider, returnTo string,
) (OAuthBegin, error) {
	if a.oauth == nil {
		return OAuthBegin{}, auth.ErrUnsupported
	}
	if claims.UserID == "" {
		return OAuthBegin{}, fmt.Errorf("app: begin oauth link: %w", auth.ErrTokenInvalid)
	}
	if err := auth.RequireFresh(claims, a.cfg.FreshSessionAge); err != nil {
		return OAuthBegin{}, fmt.Errorf("app: begin oauth link: %w", err)
	}

	return a.beginOAuth(ctx, provider, returnTo, claims.UserID)
}

// beginOAuth starts a flow; a non-empty userID makes it an explicit link for
// that user.
func (a *Service) beginOAuth(ctx context.Context, provider, returnTo, userID string) (OAuthBegin, error) {
	o := a.oauth
	if o == nil {
		return OAuthBegin{}, auth.ErrUnsupported
	}
	p, ok := o.providers[provider]
	if !ok {
		return OAuthBegin{}, auth.ErrOAuthProviderUnknown
	}
	dest, err := o.validateReturnTo(returnTo)
	if err != nil {
		return OAuthBegin{}, fmt.Errorf("app: begin oauth: %w", err)
	}
	secrets := make([]string, oauthSecretCount)
	for i := range secrets {
		if secrets[i], err = oauthSecret(); err != nil {
			return OAuthBegin{}, err
		}
	}
	state, nonce, verifier, binding := oauthCeremonyPrefix+secrets[0], secrets[1], secrets[2], secrets[3]
	payload, err := json.Marshal(oauthCeremony{
		Provider: provider, Nonce: nonce, Verifier: verifier, ReturnTo: dest, Binding: digest(binding),
		Link: userID != "", PoolID: scope.Pool(ctx), AppID: scope.ApplicationID(ctx),
	})
	if err != nil {
		return OAuthBegin{}, fmt.Errorf("app: begin oauth: encode: %w", err)
	}
	if err = o.store.SaveCeremony(ctx, state, userID, payload, o.cfg.StateTTL); err != nil {
		return OAuthBegin{}, fmt.Errorf("app: begin oauth: save ceremony: %w", err)
	}
	challenge := base64.RawURLEncoding.EncodeToString(sha256Sum(verifier))

	return OAuthBegin{
		URL:     p.AuthCodeURL(state, nonce, challenge, o.redirectURI(provider)),
		State:   state,
		Binding: binding,
	}, nil
}

// sha256Sum is the raw SHA-256 of s.
func sha256Sum(s string) []byte {
	sum := sha256.Sum256([]byte(s))

	return sum[:]
}

// takeOAuthCeremony consumes the ceremony for state and checks it belongs to
// provider and to the browser holding binding. Every failure is
// auth.ErrOAuthStateInvalid: the ceremony is single-use, so a wrong guess
// burns it.
func (o *oauthRuntime) takeCeremony(
	ctx context.Context,
	provider, state, binding string,
) (c oauthCeremony, userID string, err error) {
	if !strings.HasPrefix(state, oauthCeremonyPrefix) {
		return oauthCeremony{}, "", auth.ErrOAuthStateInvalid
	}
	userID, raw, ok, err := o.store.TakeCeremony(ctx, state)
	if err != nil {
		return oauthCeremony{}, "", fmt.Errorf("app: finish oauth: take ceremony: %w", err)
	}
	if !ok {
		return oauthCeremony{}, "", auth.ErrOAuthStateInvalid
	}
	if err = json.Unmarshal(raw, &c); err != nil || c.Provider != provider {
		return oauthCeremony{}, "", auth.ErrOAuthStateInvalid
	}
	if binding == "" || subtle.ConstantTimeCompare([]byte(digest(binding)), []byte(c.Binding)) != 1 {
		return oauthCeremony{}, "", auth.ErrOAuthStateInvalid
	}
	// A link flow always carries its user, and a sign-in flow never does: a
	// ceremony that disagrees with its own marker is not one this code wrote.
	if c.Link != (userID != "") {
		return oauthCeremony{}, "", auth.ErrOAuthStateInvalid
	}
	if (c.PoolID != "" && c.PoolID != scope.Pool(ctx)) ||
		(c.AppID != "" && c.AppID != scope.ApplicationID(ctx)) {
		return oauthCeremony{}, "", auth.ErrOAuthStateInvalid
	}

	return c, userID, nil
}

// FinishOAuth completes a sign-in the provider sent the browser back for. It
// takes the ceremony for state (single use), checks it was started by the
// browser holding binding, exchanges code, and resolves the user:
//
//   - a linked (provider, subject) account signs that user in;
//   - otherwise a provider-verified email is required (auth.ErrOAuthAccountNotLinked
//     when it is missing or unverified), and then
//   - no user with that email: an account is created if OAuthConfig.AllowSignUp
//     (auth.ErrOAuthSignUpDisabled otherwise), after the BeforeRegister hooks;
//   - an active user: the identity is linked;
//   - a pending user: its password and sessions are cleared first (so whoever
//     pre-registered the address with a known password cannot inherit the
//     login), then it is verified and linked;
//   - a suspended user: auth.ErrUserInactive.
//
// A flow started with BeginOAuthLink is finished by the same call, but only
// links the identity to the ceremony's user (see OAuthOutcome.Link).
//
// The sign-in is a first factor: a user with TOTP enabled gets NeedsTwoFA and
// a pre-auth token. A provider failure is auth.ErrOAuthExchangeFailed, its cause
// wrapped for logs only. FlowOAuthCallback, when limited, is charged once the
// state and binding check out, per provider and client address.
func (a *Service) FinishOAuth(
	ctx context.Context,
	provider, code, state, binding string,
	device auth.DeviceInfo,
) (OAuthOutcome, error) {
	o := a.oauth
	if o == nil {
		return OAuthOutcome{}, auth.ErrUnsupported
	}
	p, ok := o.providers[provider]
	if !ok {
		return OAuthOutcome{}, auth.ErrOAuthProviderUnknown
	}
	external, ok := a.authn.(auth.ExternalAuthenticator)
	if !ok {
		return OAuthOutcome{}, auth.ErrUnsupported
	}
	ceremony, ceremonyUser, err := o.takeCeremony(ctx, provider, state, binding)
	if err != nil {
		return OAuthOutcome{}, err
	}
	if err = a.allowFlow(ctx, FlowOAuthCallback, oauthLimitSubject(provider, device.IP)); err != nil {
		return OAuthOutcome{}, fmt.Errorf("app: finish oauth: %w", err)
	}
	identity, err := p.Exchange(ctx, code, ceremony.Verifier, o.redirectURI(provider), ceremony.Nonce)
	if err != nil {
		return OAuthOutcome{}, fmt.Errorf("%w: %w", auth.ErrOAuthExchangeFailed, err)
	}
	if identity.Subject == "" {
		return OAuthOutcome{}, fmt.Errorf("%w: no subject", auth.ErrOAuthExchangeFailed)
	}

	if ceremony.Link {
		return a.finishOAuthLink(ctx, ceremonyUser, p.ID(), identity, ceremony.ReturnTo)
	}

	userID, created, linked, err := a.resolveOAuthUser(ctx, p.ID(), identity)
	if err != nil {
		return OAuthOutcome{}, err
	}
	result, err := external.AuthenticateExternal(ctx, userID, device)
	if err != nil {
		return OAuthOutcome{}, fmt.Errorf("app: finish oauth: %w", err)
	}
	if !result.NeedsTwoFA {
		a.fireAfterLogin(ctx, result, identity.Email, device, false)
	}

	return OAuthOutcome{Result: result, ReturnTo: ceremony.ReturnTo, Created: created, Linked: linked}, nil
}

// oauthLimitSubject keys FlowOAuthCallback by provider and client, so one client
// cannot exhaust another's budget.
func oauthLimitSubject(provider, clientIP string) string {
	return provider + "|" + clientIP
}

// finishOAuthLink links the identity to the user the link flow was started for.
// The user must still be active. An identity linked to another user is
// auth.ErrAccountAlreadyLinked and nothing moves; one already linked to this
// user is a success. The provider's email need not match the user's or be
// verified: a fresh session proved who the user is and the provider proved the
// subject, which is all a link needs, and nothing the provider says about the
// email changes the user.
func (a *Service) finishOAuthLink(
	ctx context.Context,
	userID, provider string,
	identity auth.OAuthIdentity,
	returnTo string,
) (OAuthOutcome, error) {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return OAuthOutcome{}, auth.ErrUserInactive
		}
		return OAuthOutcome{}, fmt.Errorf("app: finish oauth link: find user: %w", err)
	}
	if u.Status != user.StatusActive {
		return OAuthOutcome{}, auth.ErrUserInactive
	}
	if linkErr := a.linkOAuthAccount(ctx, u.ID, provider, identity); linkErr != nil {
		return OAuthOutcome{}, linkErr
	}

	return OAuthOutcome{Link: true, Linked: true, ReturnTo: returnTo}, nil
}

// resolveOAuthUser finds, links or creates the user a provider identity is.
func (a *Service) resolveOAuthUser(
	ctx context.Context,
	provider string,
	identity auth.OAuthIdentity,
) (userID string, created, linked bool, err error) {
	o := a.oauth
	acct, err := o.accounts.FindAccountBySubject(ctx, provider, identity.Subject)
	switch {
	case err == nil:
		_ = o.accounts.TouchAccountLastUsed(ctx, acct.ID)
		return acct.UserID, false, false, nil
	case !errors.Is(err, auth.ErrAccountNotFound):
		return "", false, false, fmt.Errorf("app: finish oauth: find account: %w", err)
	}

	if !identity.EmailVerified || identity.Email == "" {
		return "", false, false, auth.ErrOAuthAccountNotLinked
	}
	em, err := user.NewEmail(identity.Email)
	if err != nil {
		return "", false, false, auth.ErrOAuthAccountNotLinked
	}

	u, err := a.users.GetByEmail(ctx, em.String())
	switch {
	case errors.Is(err, user.ErrNotFound):
		u, err = a.createOAuthUser(ctx, em, identity)
		if err != nil {
			return "", false, false, err
		}
		created = true
	case err != nil:
		return "", false, false, fmt.Errorf("app: finish oauth: find user: %w", err)
	case u.Status == user.StatusPending:
		if claimErr := a.claimPendingUser(ctx, u.ID); claimErr != nil {
			return "", false, false, claimErr
		}
	case u.Status != user.StatusActive:
		return "", false, false, auth.ErrUserInactive
	}

	if linkErr := a.linkOAuthAccount(ctx, u.ID, provider, identity); linkErr != nil {
		return "", false, false, linkErr
	}

	return u.ID, created, !created, nil
}

// createOAuthUser creates a verified account with no password for a provider
// identity, when sign-up is allowed and the BeforeRegister hooks agree.
func (a *Service) createOAuthUser(ctx context.Context, em user.Email, identity auth.OAuthIdentity) (user.User, error) {
	if !a.oauth.cfg.AllowSignUp {
		return user.User{}, auth.ErrOAuthSignUpDisabled
	}
	name := identity.Name
	if name == "" {
		name = em.String()
	}
	if err := runBefore(ctx, "app: finish oauth", a.cfg.hooks.beforeRegister,
		RegisterInput{Email: em.String(), Name: name}); err != nil {
		return user.User{}, err
	}
	var u user.User
	err := a.withinTx(ctx, func(ctx context.Context) error {
		created, createErr := a.users.Create(ctx, em, "", name)
		if createErr != nil {
			return fmt.Errorf("create user: %w", createErr)
		}
		u = created
		if err := a.users.MarkVerified(ctx, u.ID); err != nil {
			return fmt.Errorf("verify user: %w", err)
		}

		return a.appendEvent(ctx, EventUserRegistered, u.ID, eventPayload{UserID: u.ID})
	})
	if err != nil {
		if errors.Is(err, user.ErrEmailTaken) {
			// Another request created the account first; a retry of the
			// callback finds it and links to it.
			return user.User{}, auth.ErrOAuthAccountNotLinked
		}
		return user.User{}, fmt.Errorf("app: finish oauth: create user: %w", err)
	}
	runAfter(ctx, a.logger(), "register", a.cfg.hooks.afterRegister,
		RegisterEvent{UserID: u.ID, Email: em.String(), Name: name})

	return u, nil
}

// claimPendingUser hands a pending account to whoever the provider proved
// owns its address: it clears the password hash and every session first, so a
// password set by whoever pre-registered the address stops working, then
// verifies the account.
func (a *Service) claimPendingUser(ctx context.Context, userID string) error {
	if err := a.users.SetPasswordHash(ctx, userID, ""); err != nil {
		return fmt.Errorf("app: finish oauth: clear password: %w", err)
	}
	if err := a.cancelEmailChange(ctx, userID); err != nil {
		return fmt.Errorf("app: finish oauth: %w", err)
	}
	if err := a.revokeAllCredentials(ctx, userID); err != nil {
		return fmt.Errorf("app: finish oauth: revoke sessions: %w", err)
	}
	if err := a.users.MarkVerified(ctx, userID); err != nil {
		return fmt.Errorf("app: finish oauth: verify user: %w", err)
	}

	return nil
}

// linkOAuthAccount links a provider identity to a user. A concurrent link of
// the same subject to the same user is fine; to another user is an error.
func (a *Service) linkOAuthAccount(ctx context.Context, userID, provider string, identity auth.OAuthIdentity) error {
	o := a.oauth
	acct := auth.Account{
		ID:            uuid.NewV7().String(),
		UserID:        userID,
		Provider:      provider,
		Subject:       identity.Subject,
		Email:         identity.Email,
		EmailVerified: identity.EmailVerified,
	}
	if o.cfg.StoreTokens {
		raw, err := json.Marshal(identity.Tokens) //nolint:gosec // marshaled solely for immediate AEAD sealing
		if err != nil {
			return fmt.Errorf("app: finish oauth: encode tokens: %w", err)
		}
		owner := auth.SecretBinding{Purpose: auth.PurposeOAuthTokens, PoolID: scope.Pool(ctx), UserID: userID}
		if acct.SealedTokens, err = o.sealer.SealFor(owner, string(raw)); err != nil {
			return fmt.Errorf("app: finish oauth: %w", err)
		}
	}
	if _, err := o.accounts.SaveAccount(ctx, acct); err != nil {
		if errors.Is(err, auth.ErrAccountAlreadyLinked) {
			existing, findErr := o.accounts.FindAccountBySubject(ctx, provider, identity.Subject)
			if findErr == nil && existing.UserID == userID {
				return nil
			}
			return auth.ErrAccountAlreadyLinked
		}
		return fmt.Errorf("app: finish oauth: link account: %w", err)
	}

	return nil
}
