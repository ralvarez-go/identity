package auth_test

import (
	"strings"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/tokenhash"
)

func TestOTTBoundTo(t *testing.T) {
	t.Parallel()
	raw := "random." + tokenhash.Sum("a@example.com")

	tests := []struct {
		name  string
		raw   string
		bound string
		want  bool
	}{
		{name: "its value", raw: raw, bound: "a@example.com", want: true},
		{name: "another value", raw: raw, bound: "b@example.com"},
		{name: "an unbound token", raw: strings.Split(raw, ".")[0], bound: "a@example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := auth.OTTBoundTo(tt.raw, tt.bound); got != tt.want {
				t.Errorf("OTTBoundTo = %v, want %v", got, tt.want)
			}
		})
	}
}
