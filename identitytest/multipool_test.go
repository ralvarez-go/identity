package identitytest_test

import (
	"context"
	"sync"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// scopeRecorder records the scope refusals of L0-13.
type scopeRecorder struct {
	events []identity.ScopeRefusalObservation
	mu     sync.Mutex
}

// TestAttackMatrixMemory runs the phase-0 attack matrix over the in-memory
// adapters.
func TestAttackMatrixMemory(t *testing.T) {
	t.Parallel()

	identitytest.RunAttackMatrix(t, identitytest.NewMultiPool(t))
}

func (r *scopeRecorder) Login(context.Context, identity.LoginObservation)     {}
func (r *scopeRecorder) Refresh(context.Context, identity.RefreshObservation) {}
func (r *scopeRecorder) Impersonate(context.Context, identity.ImpersonationObservation) {
}

func (r *scopeRecorder) ScopeRefused(_ context.Context, ev identity.ScopeRefusalObservation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *scopeRecorder) kinds() []identity.ScopeRefusalKind {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]identity.ScopeRefusalKind, len(r.events))
	for i, ev := range r.events {
		out[i] = ev.Kind
	}

	return out
}

// TestScopeRefusalsAreObservedAndCounted is the detection half of L0-13: every
// refusal the hardening adds is counted and reported once.
func TestScopeRefusalsAreObservedAndCounted(t *testing.T) {
	t.Parallel()

	recorder := &scopeRecorder{}
	mp := identitytest.NewMultiPool(t, identitytest.WithOptions(identity.WithObserver(recorder)))

	_, _ = mp.Driver.Login(context.Background(), mp.Alice.Email, mp.Password)
	pair := mp.Login(t, mp.X, mp.Alice)
	_, _ = mp.Driver.ValidateAccess(mp.Context(mp.Y), pair.Access)
	_, _ = mp.Driver.Login(mp.Context(mp.X), mp.Carol.Email, mp.Password)

	want := []identity.ScopeRefusalKind{
		identity.ScopeNoPool,
		identity.ScopeApplicationMismatch,
		identity.ScopeNotMember,
	}
	got := recorder.kinds()
	if len(got) != len(want) {
		t.Fatalf("observed %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d = %q, want %q", i, got[i], want[i])
		}
	}
	if n := mp.ScopeRefusals(); n != uint64(len(want)) {
		t.Errorf("ScopeRefusals = %d, want %d", n, len(want))
	}
}
