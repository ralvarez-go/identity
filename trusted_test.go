package identity_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

func TestTrustedDevice_IssueAndRevoke(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "device@example.com")

	raw, err := svc.TrustDevice(ctx, u.ID, auth.DeviceInfo{UserAgent: "test", IP: "203.0.113.9"})
	if err != nil || raw == "" {
		t.Fatalf("TrustDevice = %q, %v", raw, err)
	}
	// Without a pre-auth token the cookie cannot finish a 2FA.
	if _, err = svc.TrustedDeviceLogin(ctx, "not-a-token", raw, auth.DeviceInfo{}); !errors.Is(
		err, auth.ErrTokenInvalid,
	) {
		t.Errorf("TrustedDeviceLogin = %v, want ErrTokenInvalid", err)
	}
	if err = svc.RevokeTrustedDevices(ctx, u.ID); err != nil {
		t.Fatalf("RevokeTrustedDevices: %v", err)
	}
}

func TestTrustedDeviceLogin_SkipsTOTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "totp-trusted@example.com")
	now := time.Now()
	if err := svc.Users.SetTOTPSecret(ctx, u.ID, "JBSWY3DPEHPK3PXP", now); err != nil {
		t.Fatal(err)
	}
	if err := svc.Users.EnableTOTP(ctx, u.ID, now); err != nil {
		t.Fatal(err)
	}
	dev := auth.DeviceInfo{IP: "203.0.113.9"}
	res, err := svc.Login(ctx, "totp-trusted@example.com", svc.Password, dev)
	if err != nil || !res.NeedsTwoFA || res.PreAuthToken == "" {
		t.Fatalf("login = %+v, %v; want a pending 2FA", res, err)
	}
	raw, err := svc.TrustDevice(ctx, u.ID, dev)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := svc.TrustedDeviceLogin(ctx, res.PreAuthToken, raw, dev)
	if err != nil {
		t.Fatalf("TrustedDeviceLogin: %v", err)
	}
	if signed.Pair == nil || signed.NeedsTwoFA || signed.User == nil || signed.User.ID != u.ID {
		t.Fatalf("result = %+v, want a signed-in user", signed)
	}
}
