package identity_test

import (
	"errors"
	"testing"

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
