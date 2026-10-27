package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/email"

	"github.com/ralvarezdev/identity/v2/auth"
)

// legacyComposer is an EmailComposer written before the sign-in messages
// existed: it implements the three original methods and nothing more.
type legacyComposer struct{}

// scopedSignInComposerOnly implements the three original methods and only the
// context-aware sign-in ones.
type scopedSignInComposerOnly struct{ legacyComposer }

func (legacyComposer) VerifyEmail(to email.Address, token string) email.Message {
	return DefaultEmailComposer{}.VerifyEmail(to, token)
}

func (legacyComposer) PasswordReset(to email.Address, token string) email.Message {
	return DefaultEmailComposer{}.PasswordReset(to, token)
}

func (legacyComposer) EmailChange(to email.Address, token string) email.Message {
	return DefaultEmailComposer{}.EmailChange(to, token)
}

func TestNew_ValidatesTheEmailSignInConfig(t *testing.T) {
	t.Parallel()
	deps := func(composer EmailComposer) Deps {
		d := newFlowDeps(newFlowKit(Config{}))
		d.Config.EmailComposer = composer

		return d
	}

	// Defaults fill every zero field, and set values are kept.
	svc, err := New(deps(DefaultEmailComposer{}), WithEmailSignIn(EmailSignInConfig{MagicLink: true, EmailCode: true}))
	if err != nil || svc.emailSignIn == nil {
		t.Fatalf("a valid config was refused: %v", err)
	}
	got := *svc.emailSignIn
	if got.MagicLinkTTL != DefaultMagicLinkTTL || got.EmailCodeTTL != DefaultEmailCodeTTL ||
		got.EmailCodeLength != DefaultEmailCodeLength || got.EmailCodeMaxAttempts != DefaultEmailCodeMaxAttempts {
		t.Errorf("defaults = %+v", got)
	}
	custom := EmailSignInConfig{
		MagicLink: true, EmailCode: true, MagicLinkTTL: time.Hour, EmailCodeTTL: 2 * time.Minute,
		EmailCodeLength: 8, EmailCodeMaxAttempts: 3,
	}
	if svc, err = New(deps(DefaultEmailComposer{}), WithEmailSignIn(custom)); err != nil || *svc.emailSignIn != custom {
		t.Fatalf("custom values were not kept: %+v, %v", svc, err)
	}
	if svc, err = New(deps(DefaultEmailComposer{})); err != nil || svc.emailSignIn != nil {
		t.Fatalf("email sign-in must stay off without the option: %v", err)
	}

	bad := map[string]EmailSignInConfig{
		"no flow enabled":      {},
		"negative link TTL":    {MagicLink: true, MagicLinkTTL: -time.Second},
		"negative code TTL":    {EmailCode: true, EmailCodeTTL: -time.Second},
		"negative attempts":    {EmailCode: true, EmailCodeMaxAttempts: -1},
		"code length too low":  {EmailCode: true, EmailCodeLength: auth.MinEmailCodeLength - 1},
		"code length too high": {EmailCode: true, EmailCodeLength: auth.MaxEmailCodeLength + 1},
		"negative length":      {EmailCode: true, EmailCodeLength: -6},
	}
	for name, cfg := range bad {
		if svc, err = New(
			deps(DefaultEmailComposer{}),
			WithEmailSignIn(cfg),
		); svc != nil ||
			!errors.Is(err, ErrEmailSignInConfig) {
			t.Errorf("%s: svc = %v, err = %v, want ErrEmailSignInConfig", name, svc, err)
		}
	}
	// Bounds are inclusive.
	for _, n := range []int{auth.MinEmailCodeLength, auth.MaxEmailCodeLength} {
		if _, err = New(
			deps(DefaultEmailComposer{}),
			WithEmailSignIn(EmailSignInConfig{EmailCode: true, EmailCodeLength: n}),
		); err != nil {
			t.Errorf("length %d refused: %v", n, err)
		}
	}
	// A composer that cannot build the messages fails at startup.
	if svc, err = New(
		deps(legacyComposer{}),
		WithEmailSignIn(EmailSignInConfig{MagicLink: true}),
	); svc != nil ||
		!errors.Is(err, ErrEmailSignInConfig) {
		t.Errorf("a composer without the sign-in messages: svc = %v, err = %v", svc, err)
	}
	// A scoped composer that only has the context-aware methods is enough.
	if _, err = New(deps(scopedSignInComposerOnly{}), WithEmailSignIn(EmailSignInConfig{MagicLink: true})); err != nil {
		t.Errorf("a context-aware composer was refused: %v", err)
	}
}

func (scopedSignInComposerOnly) MagicLinkFor(_ context.Context, to email.Address, token string) email.Message {
	return DefaultEmailComposer{}.MagicLink(to, token)
}

func (scopedSignInComposerOnly) EmailCodeFor(_ context.Context, to email.Address, code string) email.Message {
	return DefaultEmailComposer{}.EmailCode(to, code)
}
