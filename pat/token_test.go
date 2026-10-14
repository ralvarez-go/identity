package pat

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

func TestGenerateToken(t *testing.T) {
	t.Parallel()

	raw, hash, err := GenerateToken("fpat_")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if !strings.HasPrefix(raw, "fpat_") {
		t.Errorf("raw %q lacks prefix fpat_", raw)
	}
	if got, want := len(raw), len("fpat_")+2*tokenRandBytes; got != want {
		t.Errorf("len(raw) = %d, want %d", got, want)
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(raw, "fpat_")); err != nil {
		t.Errorf("token body is not hex: %v", err)
	}
	if hash != tokenhash.Sum(raw) {
		t.Errorf("returned hash does not match tokenhash.Sum(raw)")
	}
	if strings.Contains(hash, raw) || hash == raw {
		t.Error("hash must not contain the raw token")
	}
}

func TestGenerateToken_DefaultPrefix(t *testing.T) {
	t.Parallel()

	raw, _, err := GenerateToken("")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if !strings.HasPrefix(raw, DefaultTokenPrefix) {
		t.Errorf("raw %q lacks default prefix %q", raw, DefaultTokenPrefix)
	}
}

func TestGenerateToken_Unique(t *testing.T) {
	t.Parallel()

	seen := make(map[string]struct{})
	for range 100 {
		raw, _, err := GenerateToken("")
		if err != nil {
			t.Fatalf("GenerateToken: %v", err)
		}
		if _, dup := seen[raw]; dup {
			t.Fatalf("duplicate token %q", raw)
		}
		seen[raw] = struct{}{}
	}
}

func TestDisplayPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, raw, want string
	}{
		{"long token is truncated", "fpat_0123456789abcdef", "fpat_0123456"},
		{"exactly the prefix length", "123456789012", "123456789012"},
		{"short token is unchanged", "short", "short"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := DisplayPrefix(tt.raw); got != tt.want {
				t.Errorf("DisplayPrefix(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestPersonalAccessToken_Check(t *testing.T) {
	t.Parallel()

	now := time.Now()
	past, future := now.Add(-time.Hour), now.Add(time.Hour)

	tests := []struct {
		want error
		tok  PersonalAccessToken
		name string
	}{
		{name: "no expiry", tok: PersonalAccessToken{}},
		{name: "future expiry", tok: PersonalAccessToken{ExpiresAt: &future}},
		{name: "past expiry", tok: PersonalAccessToken{ExpiresAt: &past}, want: ErrExpired},
		{name: "expires exactly now", tok: PersonalAccessToken{ExpiresAt: &now}, want: ErrExpired},
		{name: "revoked", tok: PersonalAccessToken{RevokedAt: &past}, want: ErrRevoked},
		{
			name: "revoked and expired reports revoked",
			tok:  PersonalAccessToken{RevokedAt: &past, ExpiresAt: &past},
			want: ErrRevoked,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.tok.Check(now); got != tt.want { //nolint:errorlint // comparing sentinels returned unwrapped
				t.Errorf("Check() = %v, want %v", got, tt.want)
			}
		})
	}
}
