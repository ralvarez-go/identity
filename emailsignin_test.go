package identity_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pquerna/otp/totp"
	"go.ralva.dev/lib/ratelimit"
	"go.ralva.dev/lib/ratelimit/memory"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
	"go.ralva.dev/identity/v3/user"
)

const meEmail = "me@example.com"

// newEmailRig builds a service with both email sign-in flows on; cfg may adjust
// the config, opts add identity options.
func newEmailRig(t *testing.T, cfg func(*identity.EmailSignInConfig), opts ...identity.Option) *identitytest.Service {
	t.Helper()
	ec := identity.EmailSignInConfig{MagicLink: true, EmailCode: true}
	if cfg != nil {
		cfg(&ec)
	}

	return identitytest.NewTestService(t, identitytest.WithOptions(append(opts, identity.WithEmailSignIn(ec))...))
}

// lastCode requests a code and reads it from the recorded mail.
func requestCode(t *testing.T, svc *identitytest.Service, addr string) string {
	t.Helper()
	svc.Mailer.Reset()
	if err := svc.RequestEmailCode(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	code, ok := svc.Mailer.LastToken()
	if !ok {
		t.Fatal("no code was mailed")
	}

	return code
}

func requestLink(t *testing.T, svc *identitytest.Service, addr string) string {
	t.Helper()
	svc.Mailer.Reset()
	if err := svc.RequestMagicLink(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	token, ok := svc.Mailer.LastToken()
	if !ok {
		t.Fatal("no link was mailed")
	}

	return token
}

func TestMagicLink_SignsInOnceAndSupersedesTheOldLink(t *testing.T) {
	t.Parallel()
	var signedIn []identity.LoginEvent
	svc := newEmailRig(t, nil, identity.WithAfterLogin(func(_ context.Context, ev identity.LoginEvent) {
		signedIn = append(signedIn, ev)
	}))
	ctx := context.Background()
	u := svc.CreateUser(t, meEmail)

	first := requestLink(t, svc, meEmail)
	second := requestLink(t, svc, meEmail)
	if _, err := svc.FinishMagicLink(ctx, first, auth.DeviceInfo{}); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("the superseded link: err = %v, want ErrTokenUsed (revoked)", err)
	}
	res, err := svc.FinishMagicLink(ctx, second, auth.DeviceInfo{UserAgent: "ua"})
	if err != nil || res.Pair == nil || res.User == nil || res.User.ID != u.ID {
		t.Fatalf("finish = %+v, %v", res, err)
	}
	if len(signedIn) != 1 || signedIn[0].UserID != u.ID || signedIn[0].TwoFA {
		t.Errorf("AfterLogin = %+v", signedIn)
	}
	if _, err = svc.FinishMagicLink(ctx, second, auth.DeviceInfo{}); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("replay: err = %v, want ErrTokenUsed", err)
	}
	if _, err = svc.FinishMagicLink(ctx, "not-a-token", auth.DeviceInfo{}); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("garbage: err = %v, want ErrTokenInvalid", err)
	}
}

func TestEmailSignIn_RequestsAreNeutralForEveryAddress(t *testing.T) {
	t.Parallel()
	svc := newEmailRig(t, nil)
	ctx := context.Background()
	svc.CreateUser(t, meEmail)
	suspended := svc.CreateUser(t, "suspended@example.com")
	if err := svc.SuspendAccount(ctx, suspended.ID); err != nil {
		t.Fatal(err)
	}
	gone := svc.CreateUser(t, "gone@example.com")
	if err := svc.AdminDeleteUser(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}

	svc.Mailer.Reset()
	for _, addr := range []string{"nobody@example.com", "suspended@example.com", "gone@example.com"} {
		if err := svc.RequestMagicLink(ctx, addr); err != nil {
			t.Errorf("magic link for %s: %v, want the same success a real address gets", addr, err)
		}
		if err := svc.RequestEmailCode(ctx, addr); err != nil {
			t.Errorf("email code for %s: %v", addr, err)
		}
	}
	if svc.Mailer.Len() != 0 {
		t.Fatalf("mail was sent to addresses that cannot sign in: %d", svc.Mailer.Len())
	}
	if err := svc.RequestMagicLink(ctx, meEmail); err != nil || svc.Mailer.Len() != 1 {
		t.Errorf("a real address: err %v, mails %d, want one", err, svc.Mailer.Len())
	}
}

func TestMagicLink_ClaimsAPendingUserInsteadOfInheritingIt(t *testing.T) {
	t.Parallel()
	svc := newEmailRig(t, nil)
	ctx := context.Background()
	if err := svc.Register(ctx, meEmail, "stolen-known-password", "Attacker"); err != nil {
		t.Fatal(err)
	}

	token := requestLink(t, svc, meEmail)
	if _, err := svc.FinishMagicLink(ctx, token, auth.DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
	claimed, err := svc.Users.FindByEmail(ctx, meEmail)
	if err != nil || claimed.Status != user.StatusActive || claimed.PasswordHash != "" {
		t.Fatalf("claimed = %+v, %v; want an active account with the password cleared", claimed, err)
	}
	if _, err = svc.Login(ctx, meEmail, "stolen-known-password", auth.DeviceInfo{}); err == nil {
		t.Error("the pre-registered password still signs in")
	}
}

func TestEmailSignIn_NeverSkipsTwoFactor(t *testing.T) {
	t.Parallel()
	var signedIn []identity.LoginEvent
	svc := newEmailRig(t, nil, identity.WithAfterLogin(func(_ context.Context, ev identity.LoginEvent) {
		signedIn = append(signedIn, ev)
	}))
	ctx := context.Background()
	u := svc.CreateUser(t, meEmail)
	setup, err := svc.GenerateTOTP(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(setup.Secret, time.Now())
	if err = svc.EnableTOTP(ctx, u.ID, code); err != nil {
		t.Fatal(err)
	}

	res, err := svc.FinishMagicLink(ctx, requestLink(t, svc, meEmail), auth.DeviceInfo{})
	if err != nil || !res.NeedsTwoFA || res.Pair != nil || res.PreAuthToken == "" {
		t.Fatalf("magic link with TOTP = %+v, %v; want the second-factor step", res, err)
	}
	res, err = svc.FinishEmailCode(ctx, meEmail, requestCode(t, svc, meEmail), auth.DeviceInfo{})
	if err != nil || !res.NeedsTwoFA || res.Pair != nil {
		t.Fatalf("email code with TOTP = %+v, %v; want the second-factor step", res, err)
	}
	if len(signedIn) != 0 {
		t.Fatalf("AfterLogin fired before the second factor: %+v", signedIn)
	}

	// Finishing the second factor completes the sign-in and fires the hook.
	next, _ := totp.GenerateCode(setup.Secret, time.Now().Add(30*time.Second))
	done, err := svc.CompleteTwoFA(ctx, res.PreAuthToken, next, auth.DeviceInfo{})
	if err != nil || done.Pair == nil {
		t.Fatalf("CompleteTwoFA = %+v, %v", done, err)
	}
	if len(signedIn) != 1 || !signedIn[0].TwoFA || signedIn[0].UserID != u.ID {
		t.Errorf("AfterLogin after the second factor = %+v", signedIn)
	}
}

func TestEmailSignIn_ExpiredLinkIsRejected(t *testing.T) {
	t.Parallel()
	// The bubble's clock is virtual: the link ages past its TTL without the
	// test waiting on the wall clock.
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		short := newEmailRig(t, func(c *identity.EmailSignInConfig) { c.MagicLinkTTL = 30 * time.Millisecond })
		short.CreateUser(t, meEmail)
		token := requestLink(t, short, meEmail)
		time.Sleep(80 * time.Millisecond)
		if _, err := short.FinishMagicLink(ctx, token, auth.DeviceInfo{}); !errors.Is(err, auth.ErrTokenExpired) {
			t.Errorf("link past its TTL: err = %v, want ErrTokenExpired", err)
		}
	})
}

func TestEmailSignIn_ExpiredCodeIsRejected(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		codes := newEmailRig(t, func(c *identity.EmailSignInConfig) {
			c.EmailCodeTTL, c.EmailCodeLength = 30*time.Millisecond, 8
		})
		codes.CreateUser(t, meEmail)
		code := requestCode(t, codes, meEmail)
		time.Sleep(80 * time.Millisecond)
		if _, err := codes.FinishEmailCode(
			ctx,
			meEmail,
			code,
			auth.DeviceInfo{},
		); !errors.Is(
			err,
			auth.ErrTokenExpired,
		) {
			t.Errorf("code past its TTL: err = %v, want ErrTokenExpired", err)
		}
	})
}

func TestEmailSignIn_CodeLengthIsConfigurable(t *testing.T) {
	t.Parallel()
	// A configured length is honored; the defaults apply when nothing is set.
	codes := newEmailRig(t, func(c *identity.EmailSignInConfig) { c.EmailCodeLength = 8 })
	codes.CreateUser(t, meEmail)
	if code := requestCode(t, codes, meEmail); len(code) != 8 {
		t.Errorf("code %q has %d digits, want the configured 8", code, len(code))
	}
	def := newEmailRig(t, nil)
	def.CreateUser(t, meEmail)
	if got := requestCode(t, def, meEmail); len(got) != identity.DefaultEmailCodeLength {
		t.Errorf("default code %q, want %d digits", got, identity.DefaultEmailCodeLength)
	}
}

func TestEmailCode_SignsInAndBoundsGuessing(t *testing.T) {
	t.Parallel()
	svc := newEmailRig(t, func(c *identity.EmailSignInConfig) { c.EmailCodeMaxAttempts = 2 })
	ctx := context.Background()
	u := svc.CreateUser(t, meEmail)

	code := requestCode(t, svc, meEmail)
	res, err := svc.FinishEmailCode(ctx, meEmail, " "+code+" ", auth.DeviceInfo{})
	if err != nil || res.Pair == nil || res.User.ID != u.ID {
		t.Fatalf("finish = %+v, %v", res, err)
	}
	if _, err = svc.FinishEmailCode(ctx, meEmail, code, auth.DeviceInfo{}); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("replay: err = %v, want ErrTokenUsed", err)
	}

	// Every attempt counts, the replay above included, so guessing is measured on
	// an address of its own: two wrong tries are allowed, the third is locked.
	const target = "target@example.com"
	svc.CreateUser(t, target)
	good := requestCode(t, svc, target)
	wrong := "00000000"[:len(good)]
	if good == wrong {
		wrong = "11111111"[:len(good)]
	}
	for i := range 2 {
		if _, err = svc.FinishEmailCode(ctx, target, wrong, auth.DeviceInfo{}); !errors.Is(err, auth.ErrTokenInvalid) {
			t.Fatalf("wrong try %d: err = %v, want ErrTokenInvalid", i+1, err)
		}
	}
	if _, err = svc.FinishEmailCode(ctx, target, good, auth.DeviceInfo{}); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("third try: err = %v, want ErrLockedOut even with the right code", err)
	}

	// An unknown address fails the same way and locks after the same number.
	unknown := make([]error, 0, 3)
	for range 3 {
		_, e := svc.FinishEmailCode(ctx, "ghost@example.com", wrong, auth.DeviceInfo{})
		unknown = append(unknown, e)
	}
	if !errors.Is(unknown[0], auth.ErrTokenInvalid) || !errors.Is(unknown[1], auth.ErrTokenInvalid) ||
		!errors.Is(unknown[2], auth.ErrLockedOut) {
		t.Errorf("unknown address answers = %v; want invalid, invalid, locked as for a real one", unknown)
	}
}

func TestEmailSignIn_RequestLimitsAreSeparateAndPerAddress(t *testing.T) {
	t.Parallel()
	perHour := func() *memory.Limiter {
		l, err := memory.New(ratelimit.PerWindow(2, time.Hour))
		if err != nil {
			t.Fatal(err)
		}

		return l
	}
	svc := newEmailRig(t, nil,
		identity.WithFlowLimit(identity.FlowMagicLink, perHour()),
		identity.WithFlowLimit(identity.FlowEmailCode, perHour()))
	ctx := context.Background()
	svc.CreateUser(t, meEmail)

	for i := range 2 {
		if err := svc.RequestMagicLink(ctx, meEmail); err != nil {
			t.Fatalf("link %d: %v", i+1, err)
		}
	}
	if err := svc.RequestMagicLink(ctx, meEmail); !errors.Is(err, identity.ErrRateLimited) {
		t.Errorf("third link = %v, want ErrRateLimited", err)
	}
	if err := svc.RequestMagicLink(ctx, "nobody@example.com"); err != nil {
		t.Errorf("another address shares the budget: %v", err)
	}
	// The code flow has its own budget.
	if err := svc.RequestEmailCode(ctx, meEmail); err != nil {
		t.Errorf("the link limit spent the code budget: %v", err)
	}
	// An unknown address is limited the same way, so the limit reveals nothing.
	for range 2 {
		_ = svc.RequestMagicLink(ctx, "ghost@example.com")
	}
	if err := svc.RequestMagicLink(ctx, "ghost@example.com"); !errors.Is(err, identity.ErrRateLimited) {
		t.Errorf("an unknown address escaped the limit: %v", err)
	}
}

func TestEmailSignIn_AFlowThatIsNotEnabledIsUnsupported(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	linkOnly := newEmailRig(t, func(c *identity.EmailSignInConfig) { c.EmailCode = false })
	if err := linkOnly.RequestEmailCode(ctx, meEmail); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("code flow off: %v, want ErrUnsupported", err)
	}
	if _, err := linkOnly.FinishEmailCode(
		ctx,
		meEmail,
		"123456",
		auth.DeviceInfo{},
	); !errors.Is(
		err,
		auth.ErrUnsupported,
	) {
		t.Errorf("code finish off: %v", err)
	}
	codeOnly := newEmailRig(t, func(c *identity.EmailSignInConfig) { c.MagicLink = false })
	if err := codeOnly.RequestMagicLink(ctx, meEmail); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("link flow off: %v, want ErrUnsupported", err)
	}
	if _, err := codeOnly.FinishMagicLink(ctx, "t", auth.DeviceInfo{}); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("link finish off: %v", err)
	}
	off := identitytest.NewTestService(t)
	if err := off.RequestMagicLink(ctx, meEmail); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("email sign-in not configured: %v, want ErrUnsupported", err)
	}
}

func TestEmailSignIn_WorksWithAsyncMail(t *testing.T) {
	t.Parallel()
	svc := newEmailRig(t, nil, identity.With(func(c *identity.Config) { c.AsyncMail = true }))
	ctx := context.Background()
	svc.CreateUser(t, meEmail)

	if err := svc.RequestMagicLink(ctx, meEmail); err != nil {
		t.Fatal(err)
	}
	if err := svc.WaitMail(ctx); err != nil {
		t.Fatal(err)
	}
	if svc.Mailer.Len() != 1 {
		t.Errorf("mails after WaitMail = %d, want 1", svc.Mailer.Len())
	}
}
