package identity_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pquerna/otp/totp"
	"go.ralva.dev/lib/ratelimit"
	"go.ralva.dev/lib/ratelimit/memory"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/user"
)

const (
	redirectTemplate = "https://app.example.com/auth/callback/{provider}"
	adaEmail         = "ada@example.com"
)

// oauthRig is a test service with OAuth on and one fake provider.
type oauthRig struct {
	*identitytest.Service
	idp *identitytest.OAuthProvider
}

// newOAuthRig builds a service with a provider that signs in a verified Ada.
// cfg may adjust the OAuth config; opts add identity options.
func newOAuthRig(t *testing.T, cfg func(*identity.OAuthConfig), opts ...identity.Option) oauthRig {
	t.Helper()
	idp := identitytest.NewOAuthProvider("fake", auth.OAuthIdentity{
		Subject: "subject-ada", Email: adaEmail, EmailVerified: true, Name: "Ada",
		Tokens: auth.OAuthTokens{AccessToken: "access-1", RefreshToken: "refresh-1"},
	})
	oc := identity.OAuthConfig{
		RedirectURL:    redirectTemplate,
		Providers:      []auth.OAuthProvider{idp},
		TrustedOrigins: []string{"https://app.example.com"},
	}
	if cfg != nil {
		cfg(&oc)
	}

	return oauthRig{
		Service: identitytest.NewTestService(t, identitytest.WithOptions(append(opts, identity.WithOAuth(oc))...)),
		idp:     idp,
	}
}

func TestOAuth_BeginBuildsTheFlow(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)

	begin, err := r.BeginOAuth(context.Background(), "fake", "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(begin.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("state") != begin.State || !strings.HasPrefix(begin.State, "oauth:") {
		t.Errorf("state = %q (url state %q)", begin.State, q.Get("state"))
	}
	if q.Get("redirect_uri") != "https://app.example.com/auth/callback/fake" {
		t.Errorf("redirect_uri = %q: the provider id replaces the placeholder", q.Get("redirect_uri"))
	}
	if q.Get("nonce") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		t.Errorf("missing nonce or PKCE challenge: %v", q)
	}
	if begin.Binding == "" || strings.Contains(begin.URL, begin.Binding) {
		t.Errorf("binding must be set and kept out of the URL: %q", begin.Binding)
	}
	// Two flows share nothing.
	other, _ := r.BeginOAuth(context.Background(), "fake", "")
	if other.State == begin.State || other.Binding == begin.Binding {
		t.Error("two flows share a state or binding")
	}
}

func TestOAuth_BeginRejectsWhatItCannotTrust(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()

	if _, err := r.BeginOAuth(ctx, "nope", ""); !errors.Is(err, auth.ErrOAuthProviderUnknown) {
		t.Errorf("unknown provider: %v", err)
	}
	for _, bad := range []string{
		"//evil.example/x", "https://evil.example/x", "http://app.example.com/x", "javascript:alert(1)",
		"/\\evil.example", "/ok\r\nSet-Cookie: a=b", "https://app.example.com@evil.example/", "app.example.com/x",
		"https://app.example.com.evil.example/", "data:text/html,x", "/%2e%2e/\\x",
	} {
		if _, err := r.BeginOAuth(ctx, "fake", bad); !errors.Is(err, auth.ErrOAuthReturnToNotTrusted) {
			t.Errorf("returnTo %q: err = %v, want ErrOAuthReturnToNotTrusted", bad, err)
		}
	}
	for _, good := range []string{"", "/", "/dashboard?tab=1#x", "https://app.example.com/after", "HTTPS://APP.example.com/after"} {
		if _, err := r.BeginOAuth(ctx, "fake", good); err != nil {
			t.Errorf("returnTo %q rejected: %v", good, err)
		}
	}

	off := identitytest.NewTestService(t)
	if _, err := off.BeginOAuth(ctx, "fake", ""); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("OAuth not enabled: %v, want ErrUnsupported", err)
	}
}

func TestOAuth_SignUpIsOffByDefault(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()

	if _, err := r.OAuthRoundTrip(ctx, r.idp, ""); !errors.Is(err, auth.ErrOAuthSignUpDisabled) {
		t.Fatalf("err = %v, want ErrOAuthSignUpDisabled", err)
	}
	if _, err := r.Users.FindByEmail(ctx, adaEmail); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("the refused sign-up created an account: %v", err)
	}
}

func TestOAuth_SignUpCreatesAVerifiedPasswordlessAccount(t *testing.T) {
	t.Parallel()
	var registered []identity.RegisterEvent
	var signedIn []identity.LoginEvent
	r := newOAuthRig(
		t,
		func(c *identity.OAuthConfig) { c.AllowSignUp = true },
		identity.WithAfterRegister(
			func(_ context.Context, ev identity.RegisterEvent) { registered = append(registered, ev) },
		),
		identity.WithAfterLogin(func(_ context.Context, ev identity.LoginEvent) { signedIn = append(signedIn, ev) }),
	)
	ctx := context.Background()

	out, err := r.OAuthRoundTrip(ctx, r.idp, "/welcome")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Created || out.Linked || out.ReturnTo != "/welcome" || out.Result.Pair == nil || out.Result.User == nil {
		t.Fatalf("outcome = %+v", out)
	}
	u, err := r.Users.FindByEmail(ctx, adaEmail)
	if err != nil {
		t.Fatal(err)
	}
	if u.Status != user.StatusActive || u.PasswordHash != "" || u.Name != "Ada" || out.Result.User.ID != u.ID {
		t.Errorf("user = %+v", u)
	}
	accounts, err := r.Store.ListAccountsByUser(ctx, u.ID)
	if err != nil || len(accounts) != 1 || accounts[0].Provider != "fake" || accounts[0].Subject != "subject-ada" ||
		!accounts[0].EmailVerified || accounts[0].SealedTokens != "" {
		t.Errorf("accounts = %+v, %v; want one linked account with no stored tokens", accounts, err)
	}
	if len(registered) != 1 || registered[0].UserID != u.ID || len(signedIn) != 1 || signedIn[0].UserID != u.ID {
		t.Errorf("hooks: registered = %+v, signedIn = %+v", registered, signedIn)
	}
	if _, err = r.Login(ctx, adaEmail, "anything-at-all-12", auth.DeviceInfo{}); err == nil {
		t.Error("a passwordless account accepted a password")
	}

	// The next time the account is found by subject: nothing is created or linked again.
	again, err := r.OAuthRoundTrip(ctx, r.idp, "")
	if err != nil || again.Created || again.Linked || again.Result.User.ID != u.ID {
		t.Fatalf("second sign-in = %+v, %v", again, err)
	}
	if len(registered) != 1 {
		t.Errorf("AfterRegister fired again: %+v", registered)
	}
	if accounts, _ = r.Store.ListAccountsByUser(ctx, u.ID); len(accounts) != 1 || accounts[0].LastUsedAt == nil {
		t.Errorf("accounts after the second sign-in = %+v, want one with last_used_at set", accounts)
	}
}

func TestOAuth_BeforeRegisterHookCoversTheProviderDoor(t *testing.T) {
	t.Parallel()
	errBlocked := errors.New("domain not allowed")
	r := newOAuthRig(t, func(c *identity.OAuthConfig) { c.AllowSignUp = true },
		identity.WithBeforeRegister(func(_ context.Context, in identity.RegisterInput) error {
			if !strings.HasSuffix(in.Email, "@corp.example") {
				return errBlocked
			}
			return nil
		}),
	)
	ctx := context.Background()

	if _, err := r.OAuthRoundTrip(ctx, r.idp, ""); !errors.Is(err, errBlocked) {
		t.Fatalf("err = %v, want the hook's error", err)
	}
	if _, err := r.Users.FindByEmail(ctx, adaEmail); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("a vetoed sign-up created an account: %v", err)
	}
	r.idp.Identity.Email = "ada@corp.example"
	if _, err := r.OAuthRoundTrip(ctx, r.idp, ""); err != nil {
		t.Errorf("an allowed domain was refused: %v", err)
	}
}

func TestOAuth_LinksAnActiveUserOnAVerifiedEmail(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()
	existing := r.CreateUser(t, adaEmail)

	out, err := r.OAuthRoundTrip(ctx, r.idp, "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Created || !out.Linked || out.Result.User.ID != existing.ID {
		t.Fatalf("outcome = %+v, want the existing user linked", out)
	}
	// The password keeps working: nothing was cleared.
	if _, err = r.Login(ctx, adaEmail, r.Password, auth.DeviceInfo{}); err != nil {
		t.Errorf("linking broke the password login: %v", err)
	}
}

func TestOAuth_WontLinkOrCreateOnAnUntrustedEmail(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, func(c *identity.OAuthConfig) { c.AllowSignUp = true })
	ctx := context.Background()
	victim := r.CreateUser(t, adaEmail)

	for name, mutate := range map[string]func(*auth.OAuthIdentity){
		"unverified": func(i *auth.OAuthIdentity) { i.EmailVerified = false },
		"no email":   func(i *auth.OAuthIdentity) { i.Email = "" },
		"bad email":  func(i *auth.OAuthIdentity) { i.Email = "not-an-email" },
	} {
		r.idp.Identity = auth.OAuthIdentity{Subject: "attacker", Email: adaEmail, EmailVerified: true}
		mutate(&r.idp.Identity)
		if _, err := r.OAuthRoundTrip(ctx, r.idp, ""); !errors.Is(err, auth.ErrOAuthAccountNotLinked) {
			t.Errorf("%s: err = %v, want ErrOAuthAccountNotLinked", name, err)
		}
	}
	if accounts, _ := r.Store.ListAccountsByUser(ctx, victim.ID); len(accounts) != 0 {
		t.Errorf("an untrusted identity got linked to the victim: %+v", accounts)
	}
}

func TestOAuth_PendingUserIsClaimedNotInherited(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()
	// An attacker pre-registers the victim's address with a password they know.
	if err := r.Register(ctx, adaEmail, "stolen-known-password", "Attacker"); err != nil {
		t.Fatal(err)
	}
	pending, err := r.Users.FindByEmail(ctx, adaEmail)
	if err != nil || pending.Status != user.StatusPending || pending.PasswordHash == "" {
		t.Fatalf("pending = %+v, %v", pending, err)
	}

	out, err := r.OAuthRoundTrip(ctx, r.idp, "")
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := r.Users.FindByEmail(ctx, adaEmail)
	if err != nil {
		t.Fatal(err)
	}
	if claimed.ID != pending.ID || claimed.Status != user.StatusActive || claimed.PasswordHash != "" || !out.Linked {
		t.Errorf("claimed = %+v, outcome %+v: the password must be cleared and the account verified", claimed, out)
	}
	if _, err = r.Login(ctx, adaEmail, "stolen-known-password", auth.DeviceInfo{}); err == nil {
		t.Error("the attacker's password still signs in after the real owner claimed the account")
	}
}

func TestOAuth_SuspendedUserCannotSignIn(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()
	u := r.CreateUser(t, adaEmail)
	if err := r.SuspendAccount(ctx, u.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := r.OAuthRoundTrip(ctx, r.idp, ""); !errors.Is(err, auth.ErrUserInactive) {
		t.Fatalf("err = %v, want ErrUserInactive", err)
	}
	if accounts, _ := r.Store.ListAccountsByUser(ctx, u.ID); len(accounts) != 0 {
		t.Errorf("a suspended user got an account linked: %+v", accounts)
	}
}

func TestOAuth_ProviderLoginNeverSkipsTwoFactor(t *testing.T) {
	t.Parallel()
	var signedIn []identity.LoginEvent
	r := newOAuthRig(t, nil, identity.WithAfterLogin(func(_ context.Context, ev identity.LoginEvent) {
		signedIn = append(signedIn, ev)
	}))
	ctx := context.Background()
	u := r.CreateUser(t, adaEmail)
	setup, err := r.GenerateTOTP(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = r.EnableTOTP(ctx, u.ID, code); err != nil {
		t.Fatal(err)
	}

	out, err := r.OAuthRoundTrip(ctx, r.idp, "")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Result.NeedsTwoFA || out.Result.Pair != nil || out.Result.PreAuthToken == "" {
		t.Fatalf("result = %+v, want the second-factor step", out.Result)
	}
	if len(signedIn) != 0 {
		t.Errorf("AfterLogin fired before the second factor: %+v", signedIn)
	}
}

func TestOAuth_StateIsSingleUseAndBoundToTheBrowser(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, func(c *identity.OAuthConfig) { c.AllowSignUp = true })
	ctx := context.Background()
	finish := func(state, binding string) error {
		_, err := r.FinishOAuth(ctx, "fake", identitytest.FakeOAuthCode, state, binding, auth.DeviceInfo{})
		if err != nil {
			return fmt.Errorf("finish: %w", err)
		}

		return nil
	}

	begin, _ := r.BeginOAuth(ctx, "fake", "")
	if err := finish(begin.State, "someone-elses-binding"); !errors.Is(err, auth.ErrOAuthStateInvalid) {
		t.Errorf("wrong binding: %v", err)
	}
	// The wrong guess burned the ceremony: the right binding no longer works.
	if err := finish(begin.State, begin.Binding); !errors.Is(err, auth.ErrOAuthStateInvalid) {
		t.Errorf("after a wrong binding: %v, want the state to be spent", err)
	}

	begin, _ = r.BeginOAuth(ctx, "fake", "")
	if err := finish(begin.State, ""); !errors.Is(err, auth.ErrOAuthStateInvalid) {
		t.Errorf("empty binding: %v", err)
	}
	begin, _ = r.BeginOAuth(ctx, "fake", "")
	if err := finish(begin.State, begin.Binding); err != nil {
		t.Fatalf("first finish: %v", err)
	}
	if err := finish(begin.State, begin.Binding); !errors.Is(err, auth.ErrOAuthStateInvalid) {
		t.Errorf("replay: %v, want ErrOAuthStateInvalid", err)
	}
	for _, bogus := range []string{"", "oauth:unknown", "not-oauth-prefixed", "webauthn:abc"} {
		if err := finish(bogus, "b"); !errors.Is(err, auth.ErrOAuthStateInvalid) {
			t.Errorf("state %q: %v", bogus, err)
		}
	}
	if _, err := r.FinishOAuth(
		ctx,
		"other",
		identitytest.FakeOAuthCode,
		begin.State,
		begin.Binding,
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrOAuthProviderUnknown,
	) {
		t.Errorf("unknown provider on finish: %v", err)
	}
}

func TestOAuth_StateExpires(t *testing.T) {
	t.Parallel()
	// The bubble's clock is virtual: the state ages past its TTL without the
	// test waiting on the wall clock.
	synctest.Test(t, func(t *testing.T) {
		r := newOAuthRig(t, func(c *identity.OAuthConfig) { c.StateTTL = 20 * time.Millisecond })
		begin, err := r.BeginOAuth(context.Background(), "fake", "")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond)

		_, err = r.FinishOAuth(
			context.Background(),
			"fake",
			identitytest.FakeOAuthCode,
			begin.State,
			begin.Binding,
			auth.DeviceInfo{},
		)
		if !errors.Is(err, auth.ErrOAuthStateInvalid) {
			t.Errorf("err = %v, want ErrOAuthStateInvalid for an expired flow", err)
		}
	})
}

func TestOAuth_ExchangeFailureIsWrappedForLogsOnly(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, func(c *identity.OAuthConfig) { c.AllowSignUp = true })
	ctx := context.Background()
	cause := errors.New("provider said invalid_grant")
	r.idp.Err = cause

	_, err := r.OAuthRoundTrip(ctx, r.idp, "")
	if !errors.Is(err, auth.ErrOAuthExchangeFailed) || !errors.Is(err, cause) {
		t.Fatalf("err = %v, want ErrOAuthExchangeFailed wrapping the cause", err)
	}
	if _, findErr := r.Users.FindByEmail(ctx, adaEmail); !errors.Is(findErr, user.ErrNotFound) {
		t.Errorf("a failed exchange created an account: %v", findErr)
	}

	r.idp.Err = nil
	r.idp.Identity.Subject = ""
	if _, err = r.OAuthRoundTrip(ctx, r.idp, ""); !errors.Is(err, auth.ErrOAuthExchangeFailed) {
		t.Errorf("an identity with no subject: %v, want ErrOAuthExchangeFailed", err)
	}
}

func TestOAuth_StoresProviderTokensSealedOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	box := newTestBox(t)
	r := newOAuthRigWithBox(t, box, func(c *identity.OAuthConfig) { c.AllowSignUp, c.StoreTokens = true, true })

	if _, err := r.OAuthRoundTrip(ctx, r.idp, ""); err != nil {
		t.Fatal(err)
	}
	u, _ := r.Users.FindByEmail(ctx, adaEmail)
	accounts, err := r.Store.ListAccountsByUser(ctx, u.ID)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("accounts = %+v, %v", accounts, err)
	}
	sealed := accounts[0].SealedTokens
	if !auth.IsSealedTOTPSecret(sealed) || strings.Contains(sealed, "access-1") ||
		strings.Contains(sealed, "refresh-1") {
		t.Fatalf("SealedTokens = %q, want an enc:v<N>: value with no plaintext token", sealed)
	}
	owner := auth.SecretBinding{Purpose: auth.PurposeOAuthTokens, PoolID: scope.DefaultPoolID, UserID: u.ID}
	plain, err := auth.NewTOTPSealer(box).OpenFor(owner, sealed)
	if err != nil || !strings.Contains(plain, "access-1") || !strings.Contains(plain, "refresh-1") {
		t.Errorf("opened = %q, %v", plain, err)
	}
}

func TestOAuth_CallbackLimitIsPerProviderAndSkipsGarbage(t *testing.T) {
	t.Parallel()
	limiter, err := memory.New(ratelimit.PerWindow(2, time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r := newOAuthRig(t, func(c *identity.OAuthConfig) { c.AllowSignUp = true },
		identity.WithFlowLimit(identity.FlowOAuthCallback, limiter))
	ctx := context.Background()

	// Made-up states do not spend the budget.
	for range 5 {
		_, _ = r.FinishOAuth(ctx, "fake", identitytest.FakeOAuthCode, "oauth:made-up", "b", auth.DeviceInfo{})
	}
	for i := range 2 {
		if _, err = r.OAuthRoundTrip(ctx, r.idp, ""); err != nil {
			t.Fatalf("flow %d: %v", i+1, err)
		}
	}
	_, err = r.OAuthRoundTrip(ctx, r.idp, "")
	var limited *identity.RateLimitedError
	if !errors.Is(err, identity.ErrRateLimited) || !errors.As(err, &limited) ||
		limited.Flow != identity.FlowOAuthCallback {
		t.Fatalf("third flow = %v, want ErrRateLimited for the callback flow", err)
	}
}
