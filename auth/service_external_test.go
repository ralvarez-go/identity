package auth

import (
	"errors"
	"testing"
)

func TestAuthenticateExternal(t *testing.T) {
	t.Parallel()
	disabled, unverified := activeUser("dis"), activeUser("unv")
	disabled.Disabled, unverified.Verified = true, false
	r := newRig(Config{}, activeUser("ok"), totpUser("tfa"), disabled, unverified)
	var _ ExternalAuthenticator = r.svc

	res, err := r.svc.AuthenticateExternal(ctx, "ok", DeviceInfo{UserAgent: "ua"})
	if err != nil || res.Pair == nil || res.NeedsTwoFA || res.User == nil || res.User.ID != "ok" {
		t.Fatalf("plain user: %+v, %v", res, err)
	}

	// A provider login is a first factor: TOTP still applies.
	res, err = r.svc.AuthenticateExternal(ctx, "tfa", DeviceInfo{})
	if err != nil || !res.NeedsTwoFA || res.Pair != nil || res.PreAuthToken == "" {
		t.Fatalf("TOTP user: %+v, %v", res, err)
	}
	if _, err = r.svc.CompleteTwoFA(ctx, res.PreAuthToken, validTOTP, DeviceInfo{}); err != nil {
		t.Errorf("the pre-auth token must finish through CompleteTwoFA: %v", err)
	}

	for _, id := range []string{"dis", "unv"} {
		if _, err = r.svc.AuthenticateExternal(ctx, id, DeviceInfo{}); !errors.Is(err, ErrUserInactive) {
			t.Errorf("%s: err = %v, want ErrUserInactive", id, err)
		}
	}
	if _, err = r.svc.AuthenticateExternal(ctx, "nobody", DeviceInfo{}); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown user: err = %v, want ErrInvalidCredentials", err)
	}
}
