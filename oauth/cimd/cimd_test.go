package cimd

import (
	"net/netip"
	"testing"
)

func TestIsPublicAddr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		addr string
		want bool
	}{
		// Public unicast.
		{addr: "93.184.216.34", want: true},
		{addr: "2606:2800:220:1:248:1893:25c8:1946", want: true},

		// Standard non-public IPv4.
		{addr: "127.0.0.1", want: false},
		{addr: "10.0.0.1", want: false},
		{addr: "172.16.0.1", want: false},
		{addr: "192.168.1.1", want: false},
		{addr: "169.254.169.254", want: false},
		{addr: "224.0.0.1", want: false},

		// Special-purpose IPv4 (RFC 6598, 1122, 6890, 2544, 5737, 1918+).
		{addr: "0.0.0.0", want: false},
		{addr: "0.1.2.3", want: false},
		{addr: "100.64.0.1", want: false},
		{addr: "100.127.255.254", want: false},
		{addr: "192.0.0.1", want: false},
		{addr: "192.0.2.1", want: false},
		{addr: "192.88.99.1", want: false},
		{addr: "198.18.0.1", want: false},
		{addr: "198.19.255.254", want: false},
		{addr: "198.51.100.1", want: false},
		{addr: "203.0.113.1", want: false},
		{addr: "240.0.0.1", want: false},
		{addr: "255.255.255.255", want: false},

		// Special-purpose IPv6 and embedded IPv4 prefixes.
		{addr: "::", want: false},
		{addr: "::1", want: false},
		{addr: "fc00::1", want: false},
		{addr: "fe80::1", want: false},
		{addr: "::ffff:127.0.0.1", want: false},
		{addr: "::ffff:100.64.0.1", want: false},
		{addr: "::10.0.0.1", want: false},
		{addr: "64:ff9b::127.0.0.1", want: false},
		{addr: "64:ff9b::10.0.0.1", want: false},
		{addr: "64:ff9b::93.184.216.34", want: true},
		{addr: "64:ff9b:1::1", want: false},
		{addr: "2002:7f00:0001::1", want: false},
		{addr: "2002:0a00:0001::1", want: false},
		{addr: "2001:0000:0a00:0001::", want: false},
		{addr: "100::1", want: false},
		{addr: "2001:db8::1", want: false},
		{addr: "3fff::1", want: false},
		{addr: "fec0::1", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.addr, func(t *testing.T) {
			t.Parallel()
			addr := netip.MustParseAddr(tc.addr)
			if got := isPublicAddr(addr); got != tc.want {
				t.Errorf("isPublicAddr(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		if isPublicAddr(netip.Addr{}) {
			t.Error("isPublicAddr(invalid) = true, want false")
		}
	})
}
