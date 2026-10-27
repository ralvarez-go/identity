package auth

import (
	"errors"
	"testing"
	"time"
)

func TestRequireFresh(t *testing.T) {
	t.Parallel()

	now := time.Now()
	cases := []struct {
		claims Claims
		want   error
		name   string
		maxAge time.Duration
	}{
		{name: "disabled", claims: Claims{}, maxAge: -time.Minute},
		{name: "missing auth time", claims: Claims{}, maxAge: time.Minute, want: ErrStaleSession},
		{name: "fresh", claims: Claims{AuthTime: now.Add(-time.Minute)}, maxAge: 5 * time.Minute},
		{
			name: "stale", claims: Claims{AuthTime: now.Add(-10 * time.Minute)},
			maxAge: 5 * time.Minute, want: ErrStaleSession,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			if err := RequireFresh(c.claims, c.maxAge); !errors.Is(err, c.want) {
				t.Errorf("RequireFresh = %v, want %v", err, c.want)
			}
		})
	}
}
