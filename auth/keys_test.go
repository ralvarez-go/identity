package auth

import (
	"context"
	"testing"

	"github.com/ralvarezdev/identity/v2/scope"
)

func TestLimiterKeysAreScopedByPool(t *testing.T) {
	t.Parallel()
	def := context.Background()
	other := scope.WithPool(def, "00000000-0000-7000-8000-0000000000aa")

	if got := loginKey(def, "A@x.io", "1.2.3.4"); got != "login:a@x.io|1.2.3.4" {
		t.Errorf("default-pool login key = %q, want the unchanged single-pool form", got)
	}
	if loginKey(def, "a@x.io", "1.2.3.4") == loginKey(other, "a@x.io", "1.2.3.4") {
		t.Error("the same address and IP in two pools shares a login counter")
	}
	if stepUpKey(def, "a@x.io") == stepUpKey(other, "a@x.io") {
		t.Error("the same address in two pools shares a step-up counter")
	}
	// A submitted string shaped like a pooled key must not hit that pool's counter.
	forged := "00000000-0000-7000-8000-0000000000aa:a@x.io"
	if loginKey(def, forged, "") == loginKey(other, "a@x.io", "") {
		t.Error("a forged address in the default pool reaches another pool's counter")
	}
}
