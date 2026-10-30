package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
)

// stubProvider is an auth.OAuthProvider that is never driven.
type stubProvider struct{ id string }

// stubAccounts and stubCeremonies satisfy the ports for wiring checks only.
type stubAccounts struct{ auth.AccountStore }

type stubCeremonies struct{ auth.CeremonyStore }

// stubBox is a SecretBox that is never used.
type stubBox struct{ auth.SecretBox }

func (s stubProvider) ID() string {
	return s.id
}

func (stubProvider) AuthCodeURL(string, string, string, string) string {
	return ""
}

func (stubProvider) Exchange(context.Context, string, string, string, string) (auth.OAuthIdentity, error) {
	return auth.OAuthIdentity{}, nil
}

func TestNew_ValidatesTheOAuthConfig(t *testing.T) {
	t.Parallel()
	good := func() OAuthConfig {
		return OAuthConfig{
			RedirectURL: "https://app.example.com/cb/{provider}",
			Providers:   []auth.OAuthProvider{stubProvider{"p"}},
		}
	}
	deps := func(mutate func(*Deps, *OAuthConfig)) (Deps, OAuthConfig) {
		d := newFlowDeps(newFlowKit(Config{}))
		d.Accounts = stubAccounts{}
		d.Config.AuthExtensions.CeremonyStore = stubCeremonies{}
		oc := good()
		if mutate != nil {
			mutate(&d, &oc)
		}

		return d, oc
	}

	d, oc := deps(nil)
	if svc, err := New(d, WithOAuth(oc)); err != nil || svc == nil || svc.oauth == nil {
		t.Fatalf("a valid config was refused: %v", err)
	}
	if svc, err := New(d); err != nil || svc.oauth != nil {
		t.Fatalf("OAuth must stay off without WithOAuth: %v", err)
	}

	for name, mutate := range map[string]func(*Deps, *OAuthConfig){
		"no providers":        func(_ *Deps, c *OAuthConfig) { c.Providers = nil },
		"nil provider":        func(_ *Deps, c *OAuthConfig) { c.Providers = []auth.OAuthProvider{nil} },
		"provider without id": func(_ *Deps, c *OAuthConfig) { c.Providers = []auth.OAuthProvider{stubProvider{""}} },
		"duplicate provider": func(_ *Deps, c *OAuthConfig) {
			c.Providers = []auth.OAuthProvider{stubProvider{"p"}, stubProvider{"p"}}
		},
		"no accounts":        func(d *Deps, _ *OAuthConfig) { d.Accounts = nil },
		"no ceremony store":  func(d *Deps, _ *OAuthConfig) { d.Config.AuthExtensions.CeremonyStore = nil },
		"relative redirect":  func(_ *Deps, c *OAuthConfig) { c.RedirectURL = "/cb" },
		"non-http redirect":  func(_ *Deps, c *OAuthConfig) { c.RedirectURL = "ftp://app.example.com/cb" },
		"empty redirect":     func(_ *Deps, c *OAuthConfig) { c.RedirectURL = "" },
		"bad trusted origin": func(_ *Deps, c *OAuthConfig) { c.TrustedOrigins = []string{"app.example.com"} },
		"tokens without box": func(_ *Deps, c *OAuthConfig) { c.StoreTokens = true },
	} {
		d, oc := deps(mutate)
		if svc, err := New(d, WithOAuth(oc)); svc != nil || !errors.Is(err, ErrOAuthConfig) {
			t.Errorf("%s: svc = %v, err = %v, want ErrOAuthConfig", name, svc, err)
		}
	}

	d, oc = deps(func(d *Deps, c *OAuthConfig) {
		c.StoreTokens = true
		d.Config.AuthExtensions.SecretBox = stubBox{}
	})
	if _, err := New(d, WithOAuth(oc)); err != nil {
		t.Errorf("StoreTokens with a SecretBox was refused: %v", err)
	}
}
