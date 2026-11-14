package gin_test

import (
	"errors"
	"testing"

	"github.com/gin-gonic/gin"

	identitygin "go.ralva.dev/identity/gin"
)

func TestCheckTrustedProxies(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	// gin's default trusts every proxy: the probe must catch it.
	if err := identitygin.CheckTrustedProxies(gin.New()); !errors.Is(err, identitygin.ErrTrustedProxies) {
		t.Errorf("default engine: %v, want ErrTrustedProxies", err)
	}

	for name, proxies := range map[string][]string{
		"none":      nil,
		"address":   {"10.0.0.1"},
		"cidr":      {"10.0.0.0/8", "fd00::/8"},
		"v6 + addr": {"::1", "192.168.1.5"},
	} {
		e := gin.New()
		if err := identitygin.TrustProxies(e, proxies...); err != nil {
			t.Errorf("%s: TrustProxies: %v", name, err)
		}
		if err := identitygin.CheckTrustedProxies(e); err != nil {
			t.Errorf("%s: CheckTrustedProxies: %v", name, err)
		}
	}
}

func TestTrustProxies_Rejects(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	for _, bad := range []string{"0.0.0.0/0", "::/0", "not-an-ip", "10.0.0.0/33", ""} {
		e := gin.New()
		if err := identitygin.TrustProxies(e, "10.0.0.1", bad); !errors.Is(err, identitygin.ErrTrustedProxies) {
			t.Errorf("%q: %v, want ErrTrustedProxies", bad, err)
		}
	}
}

func TestTrustProxies_ATrustedProxyIsBelieved(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	e := gin.New()
	if err := identitygin.TrustProxies(e, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	// The probe's "remote" is inside the trusted range, so its claim is
	// believed and the check reports it: the check only sees ranges that
	// include the documentation addresses, which no real proxy list does.
	if err := identitygin.CheckTrustedProxies(e); err == nil {
		t.Error("a range covering the probe address should be reported")
	}
}
