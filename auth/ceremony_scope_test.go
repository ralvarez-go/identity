package auth

import (
	"context"
	"errors"
	"testing"

	"go.ralva.dev/identity/v3/scope"
)

// inScope returns a context acting for app in pool.
func inScope(ctx context.Context, pool, app string) context.Context {
	return scope.WithApplication(scope.WithPool(ctx, pool), app, app)
}

func TestCeremony_SignatureIsBoundToItsScope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		want error
		name string
		pool string
		app  string
	}{
		{name: "same scope", pool: "pool-a", app: "app-a"},
		{name: "another pool", pool: "pool-b", app: "app-a", want: ErrCeremonyTampered},
		{name: "another application", pool: "pool-a", app: "app-b", want: ErrCeremonyTampered},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(Config{CeremonySigningKey: testSignKey}, activeUser("u"))
			regUser(r)
			_, ceremony, err := r.svc.BeginWebAuthnLogin(inScope(t.Context(), "pool-a", "app-a"), "u@x.io")
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			// What a transport that does not carry the scope sends back.
			ceremony.PoolID, ceremony.AppID = "", ""

			_, err = r.svc.FinishWebAuthnLoginFor(
				inScope(t.Context(), tt.pool, tt.app),
				"",
				ceremony,
				nil,
				DeviceInfo{},
			)
			if !errors.Is(err, tt.want) {
				t.Errorf("finish = %v, want %v", err, tt.want)
			}
		})
	}
}
