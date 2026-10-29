package webauthn_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth/webauthn"
	"github.com/ralvarezdev/identity/v2/scope"
)

func newAdapter(t *testing.T, rpid string) *webauthn.Adapter {
	t.Helper()

	a, err := webauthn.New(webauthn.Config{
		RPID:          rpid,
		RPDisplayName: rpid,
		RPOrigins:     []string{"https://" + rpid + ".example"},
	})
	if err != nil {
		t.Fatalf("webauthn.New(%s): %v", rpid, err)
	}

	return a
}

// TestRouterPicksTheRelyingPartyFromTheApplication is L0-11: one relying party
// per application, chosen from the scope, and a refusal for an application with
// none.
func TestRouterPicksTheRelyingPartyFromTheApplication(t *testing.T) {
	t.Parallel()

	x := newAdapter(t, "app-x.example")
	y := newAdapter(t, "app-y.example")
	def := newAdapter(t, "identity.example")

	router, err := webauthn.NewRouter(webauthn.RouterConfig{
		Default: def,
		ByID:    map[string]*webauthn.Adapter{"app-x-id": x},
		ByCode:  map[string]*webauthn.Adapter{"app-y": y},
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	tests := []struct {
		name  string
		appID string
		code  string
		want  string
	}{
		{"by id", "app-x-id", "x", `"id":"app-x.example"`},
		{"by code", "unknown-id", "app-y", `"id":"app-y.example"`},
		{"default with no application", "", "", `"id":"identity.example"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			if tt.appID != "" {
				ctx = scope.WithApplication(ctx, tt.appID, tt.code)
			}
			options, _, beginErr := router.BeginRegistrationCtx(
				ctx, "user-1", "user@example.test", "User", nil,
			)
			if beginErr != nil {
				t.Fatalf("BeginRegistrationCtx: %v", beginErr)
			}
			if !strings.Contains(string(options), tt.want) {
				t.Errorf("options %s do not carry %s", options, tt.want)
			}
		})
	}

	unknown := scope.WithApplication(context.Background(), "other-id", "other")
	if _, _, err := router.BeginLoginCtx(unknown, "user-1", nil); !errors.Is(
		err, webauthn.ErrRelyingPartyUnknown,
	) {
		t.Errorf("unknown application = %v, want webauthn.ErrRelyingPartyUnknown", err)
	}
}

func TestNewRouterNeedsARelyingParty(t *testing.T) {
	t.Parallel()

	if _, err := webauthn.NewRouter(webauthn.RouterConfig{}); !errors.Is(err, webauthn.ErrConfig) {
		t.Errorf("empty router = %v, want webauthn.ErrConfig", err)
	}
	rp := newAdapter(t, "app.example")
	router, err := webauthn.NewRouter(webauthn.RouterConfig{ByID: map[string]*webauthn.Adapter{"id": rp}})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	if _, _, err = router.BeginRegistrationCtx(
		context.Background(), "u", "u", "U", nil,
	); !errors.Is(err, webauthn.ErrRelyingPartyUnknown) {
		t.Errorf("no application and no default = %v, want ErrRelyingPartyUnknown", err)
	}
}
