package identity_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	authmemory "github.com/ralvarezdev/identity/v2/auth/memory"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// finishLink completes a link flow the way the callback would.
func finishLink(ctx context.Context, r oauthRig, begin identity.OAuthBegin) (identity.OAuthOutcome, error) {
	out, err := r.FinishOAuth(ctx, "fake", identitytest.FakeOAuthCode, begin.State, begin.Binding, auth.DeviceInfo{})
	if err != nil {
		return identity.OAuthOutcome{}, fmt.Errorf("finish: %w", err)
	}

	return out, nil
}

func TestOAuthLink_AddsAProviderToTheSignedInUser(t *testing.T) {
	t.Parallel()
	var signedIn []identity.LoginEvent
	r := newOAuthRig(t, nil, identity.WithAfterLogin(func(_ context.Context, ev identity.LoginEvent) {
		signedIn = append(signedIn, ev)
	}))
	ctx := context.Background()
	u := r.CreateUser(t, "me@example.com") // the provider's email is Ada's, not theirs
	claims := claimsFor(t, r.Service, "me@example.com")
	signedIn = nil // the setup login above is not the flow under test

	begin, err := r.BeginOAuthLink(ctx, claims, "fake", "/settings")
	if err != nil {
		t.Fatal(err)
	}
	out, err := finishLink(ctx, r, begin)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Link || !out.Linked || out.Created || out.ReturnTo != "/settings" || out.Result.Pair != nil ||
		out.Result.User != nil {
		t.Fatalf("outcome = %+v, want a link that signs nobody in", out)
	}
	if len(signedIn) != 0 {
		t.Errorf("AfterLogin fired for a link: %+v", signedIn)
	}
	got, err := r.LinkedAccounts(ctx, u.ID)
	if err != nil || len(got) != 1 || got[0].Provider != "fake" || got[0].Email != adaEmail {
		t.Fatalf("linked = %+v, %v; want the provider linked with the provider's own email", got, err)
	}
	// The user's own email is untouched by what the provider said.
	if again, _ := r.Users.FindByID(ctx, u.ID); again.Email.String() != "me@example.com" {
		t.Errorf("the link changed the user's email to %q", again.Email)
	}

	// Linking again is a success and adds nothing.
	begin, _ = r.BeginOAuthLink(ctx, claims, "fake", "")
	if _, err = finishLink(ctx, r, begin); err != nil {
		t.Errorf("idempotent re-link: %v", err)
	}
	if got, _ = r.LinkedAccounts(ctx, u.ID); len(got) != 1 {
		t.Errorf("a repeated link added an account: %+v", got)
	}

	// And the provider now signs the user in, to the same account.
	signIn, err := r.OAuthRoundTrip(ctx, r.idp, "")
	if err != nil || signIn.Link || signIn.Result.User == nil || signIn.Result.User.ID != u.ID {
		t.Errorf("sign-in after the link = %+v, %v", signIn, err)
	}
}

func TestOAuthLink_LinksAnUnverifiedProviderEmail(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()
	u := r.CreateUser(t, "me@example.com")
	r.idp.Identity = auth.OAuthIdentity{Subject: "s-unverified", Email: "x@y.example", EmailVerified: false}

	begin, err := r.BeginOAuthLink(ctx, claimsFor(t, r.Service, "me@example.com"), "fake", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = finishLink(ctx, r, begin); err != nil {
		t.Fatalf("a signed-in user could not link an unverified-email identity: %v", err)
	}
	if got, _ := r.LinkedAccounts(ctx, u.ID); len(got) != 1 || got[0].EmailVerified {
		t.Errorf("linked = %+v, want one account with email_verified false as reported", got)
	}
}

func TestOAuthLink_NeverMovesAnIdentityFromItsOwner(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()
	owner := r.CreateUser(t, "owner@example.com")
	thief := r.CreateUser(t, "thief@example.com")
	link(t, r.Service, owner.ID, "fake", "subject-ada")

	begin, err := r.BeginOAuthLink(ctx, claimsFor(t, r.Service, "thief@example.com"), "fake", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = finishLink(ctx, r, begin); !errors.Is(err, auth.ErrAccountAlreadyLinked) {
		t.Fatalf("err = %v, want ErrAccountAlreadyLinked", err)
	}
	if got, _ := r.LinkedAccounts(ctx, owner.ID); len(got) != 1 {
		t.Errorf("the owner lost the account: %+v", got)
	}
	if got, _ := r.LinkedAccounts(ctx, thief.ID); len(got) != 0 {
		t.Errorf("the account moved to the other user: %+v", got)
	}
}

func TestOAuthLink_NeedsAFreshSignedInUser(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()
	r.CreateUser(t, "me@example.com")
	claims := claimsFor(t, r.Service, "me@example.com")

	stale := claims
	stale.AuthTime = time.Now().Add(-time.Hour)
	if _, err := r.BeginOAuthLink(ctx, stale, "fake", ""); !errors.Is(err, auth.ErrStaleSession) {
		t.Errorf("stale session: err = %v, want ErrStaleSession", err)
	}
	if _, err := r.BeginOAuthLink(
		ctx,
		auth.Claims{AuthTime: time.Now()},
		"fake",
		"",
	); !errors.Is(
		err,
		auth.ErrTokenInvalid,
	) {
		t.Errorf("claims with no user: err = %v, want ErrTokenInvalid", err)
	}
	if _, err := r.BeginOAuthLink(ctx, claims, "nope", ""); !errors.Is(err, auth.ErrOAuthProviderUnknown) {
		t.Errorf("unknown provider: err = %v", err)
	}
	if _, err := r.BeginOAuthLink(
		ctx,
		claims,
		"fake",
		"https://evil.example/",
	); !errors.Is(
		err,
		auth.ErrOAuthReturnToNotTrusted,
	) {
		t.Errorf("untrusted return URL: err = %v", err)
	}
	off := identitytest.NewTestService(t)
	if _, err := off.BeginOAuthLink(ctx, claims, "fake", ""); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("OAuth off: err = %v, want ErrUnsupported", err)
	}
}

func TestOAuthLink_StateRulesStillApplyAndTheUserMustStayActive(t *testing.T) {
	t.Parallel()
	r := newOAuthRig(t, nil)
	ctx := context.Background()
	u := r.CreateUser(t, "me@example.com")
	claims := claimsFor(t, r.Service, "me@example.com")

	// The browser binding applies to a link too.
	begin, _ := r.BeginOAuthLink(ctx, claims, "fake", "")
	if _, err := r.FinishOAuth(
		ctx,
		"fake",
		identitytest.FakeOAuthCode,
		begin.State,
		"other-browser",
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrOAuthStateInvalid,
	) {
		t.Errorf("wrong binding: err = %v, want ErrOAuthStateInvalid", err)
	}
	if got, _ := r.LinkedAccounts(ctx, u.ID); len(got) != 0 {
		t.Errorf("a wrong binding linked the account: %+v", got)
	}

	// A user suspended between begin and finish is not linked to.
	begin, _ = r.BeginOAuthLink(ctx, claims, "fake", "")
	if err := r.SuspendAccount(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := finishLink(ctx, r, begin); !errors.Is(err, auth.ErrUserInactive) {
		t.Errorf("suspended user: err = %v, want ErrUserInactive", err)
	}
	if got, _ := r.LinkedAccounts(ctx, u.ID); len(got) != 0 {
		t.Errorf("a suspended user got an account: %+v", got)
	}
}

func TestOAuthLink_RefusesACeremonyThatContradictsItsMarker(t *testing.T) {
	t.Parallel()
	store := authmemory.NewCeremonies()
	idp := identitytest.NewOAuthProvider("fake", auth.OAuthIdentity{Subject: "s", Email: adaEmail, EmailVerified: true})
	svc := identitytest.NewTestService(t,
		identitytest.WithConfig(identity.Config{AuthExtensions: auth.Extensions{CeremonyStore: store}}),
		identitytest.WithOptions(identity.WithOAuth(identity.OAuthConfig{
			RedirectURL: redirectTemplate, Providers: []auth.OAuthProvider{idp}, AllowSignUp: true,
		})),
	)
	ctx := context.Background()
	sum := sha256.Sum256([]byte("binding"))
	payload := func(link bool) []byte {
		raw, _ := json.Marshal(map[string]any{
			"provider": "fake", "nonce": "n", "verifier": "v", "binding": hex.EncodeToString(sum[:]), "link": link,
		})

		return raw
	}

	// A link marker with no user, and a user with no link marker: neither is a
	// ceremony BeginOAuth or BeginOAuthLink wrote.
	for name, tc := range map[string]struct {
		userID string
		link   bool
	}{"link without a user": {"", true}, "user without link": {"someone", false}} {
		id := "oauth:" + name
		if err := store.SaveCeremony(ctx, id, tc.userID, payload(tc.link), time.Minute); err != nil {
			t.Fatal(err)
		}
		_, err := svc.FinishOAuth(ctx, "fake", identitytest.FakeOAuthCode, id, "binding", auth.DeviceInfo{})
		if !errors.Is(err, auth.ErrOAuthStateInvalid) {
			t.Errorf("%s: err = %v, want ErrOAuthStateInvalid", name, err)
		}
	}
	if _, err := svc.Users.FindByEmail(ctx, adaEmail); err == nil {
		t.Error("a contradictory ceremony signed someone up")
	}
}
