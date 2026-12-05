package identity_test

import (
	"errors"
	"testing"
	"time"

	"go.ralva.dev/lib/ratelimit"
	"go.ralva.dev/lib/ratelimit/memory"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
)

func TestOAuth_CallbackLimitIsPerClient(t *testing.T) {
	t.Parallel()
	limiter, err := memory.New(ratelimit.PerWindow(1, time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r := newOAuthRig(t, func(c *identity.OAuthConfig) { c.AllowSignUp = true },
		identity.WithFlowLimit(identity.FlowOAuthCallback, limiter))
	finish := func(ip string) error {
		begin, beginErr := r.BeginOAuth(t.Context(), r.idp.ID(), "")
		if beginErr != nil {
			t.Fatalf("begin: %v", beginErr)
		}
		_, finishErr := r.FinishOAuth(t.Context(), r.idp.ID(), identitytest.FakeOAuthCode,
			begin.State, begin.Binding, auth.DeviceInfo{IP: ip})

		return finishErr //nolint:wrapcheck // the test matches the sentinel
	}

	if err = finish("203.0.113.1"); err != nil {
		t.Fatalf("first client: %v", err)
	}
	if err = finish("203.0.113.1"); !errors.Is(err, identity.ErrRateLimited) {
		t.Fatalf("first client again = %v, want ErrRateLimited", err)
	}
	if err = finish("198.51.100.7"); err != nil {
		t.Errorf("second client = %v, want its own budget", err)
	}
}
