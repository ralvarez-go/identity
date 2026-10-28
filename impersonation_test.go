package identity_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/user"
)

// impersonationKit is a service with an administrator, a support agent holding no
// role, and an ordinary user.
type impersonationKit struct {
	*identitytest.Service
	adminClaims auth.Claims
	agentClaims auth.Claims
	userID      string
	adminID     string
	agentID     string
}

func newImpersonationKit(t *testing.T, opts ...identity.Option) *impersonationKit {
	t.Helper()
	ctx := context.Background()
	svc := identitytest.NewTestService(t, identitytest.WithOptions(opts...))
	k := &impersonationKit{Service: svc}
	admin := svc.CreateUser(t, "admin@example.com")
	agent := svc.CreateUser(t, "agent@example.com")
	k.adminID, k.agentID, k.userID = admin.ID, agent.ID, svc.CreateUser(t, "customer@example.com").ID

	role, err := svc.CreateRole(ctx, string(identity.DefaultAdminRole), "Administrator", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.AssignRoleToUser(ctx, admin.ID, role.ID, ""); err != nil {
		t.Fatal(err)
	}
	k.adminClaims = claimsOf(t, svc, "admin@example.com")
	k.agentClaims = claimsOf(t, svc, "agent@example.com")

	return k
}

func claimsOf(t *testing.T, svc *identitytest.Service, addr string) auth.Claims {
	t.Helper()
	res := svc.LoginAs(t, addr)
	claims, err := svc.ValidateAccessToken(context.Background(), res.Pair.Access)
	if err != nil {
		t.Fatal(err)
	}

	return claims
}

func TestImpersonate_IssuesATokenThatActsAsTheUser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newImpersonationKit(t)

	imp, err := k.Impersonate(ctx, k.agentClaims, k.userID, "ticket 123")
	if err != nil {
		t.Fatal(err)
	}
	if imp.Access == "" || imp.TokenID == "" || !imp.ExpiresAt.After(time.Now()) {
		t.Fatalf("impersonation = %+v", imp)
	}
	claims, err := k.ValidateAccessToken(ctx, imp.Access)
	if err != nil {
		t.Fatalf("the token must validate: %v", err)
	}
	if claims.UserID != k.userID || claims.Subject != k.userID || claims.Actor != k.agentID ||
		claims.TokenID != imp.TokenID {
		t.Errorf("claims = %+v, want the customer as subject and the agent as actor", claims)
	}
	if !claims.AuthTime.IsZero() && time.Since(claims.AuthTime) > time.Minute {
		t.Errorf("auth_time = %v", claims.AuthTime)
	}
	// An ordinary session has no actor.
	if k.agentClaims.Actor != "" {
		t.Errorf("an ordinary login carries an actor: %q", k.agentClaims.Actor)
	}
}

func TestImpersonate_IsNotRefreshable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newImpersonationKit(t)
	before := len(mustSessions(t, k, k.userID))
	if _, err := k.Impersonate(ctx, k.agentClaims, k.userID, ""); err != nil {
		t.Fatal(err)
	}
	if after := len(mustSessions(t, k, k.userID)); after != before {
		t.Errorf(
			"sessions of the customer went from %d to %d: an impersonation must leave no refresh token",
			before,
			after,
		)
	}
}

func mustSessions(t *testing.T, k *impersonationKit, userID string) []auth.Session {
	t.Helper()
	sessions, err := k.ListSessions(context.Background(), userID, "")
	if err != nil {
		t.Fatal(err)
	}

	return sessions
}

func TestImpersonate_Refusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newImpersonationKit(t)
	suspended := k.CreateUser(t, "suspended@example.com")
	if err := k.SuspendAccount(ctx, suspended.ID); err != nil {
		t.Fatal(err)
	}
	stale := k.agentClaims
	stale.AuthTime = time.Now().Add(-time.Hour)

	imp, err := k.Impersonate(ctx, k.agentClaims, k.userID, "")
	if err != nil {
		t.Fatal(err)
	}
	impersonated, err := k.ValidateAccessToken(ctx, imp.Access)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		want   error
		actor  auth.Claims
		target string
		reason string
	}{
		"oneself":                   {auth.ErrImpersonationDenied, k.agentClaims, k.agentID, ""},
		"an administrator":          {auth.ErrImpersonationDenied, k.agentClaims, k.adminID, ""},
		"a suspended account":       {auth.ErrUserInactive, k.agentClaims, suspended.ID, ""},
		"an unknown user":           {user.ErrNotFound, k.agentClaims, "no-such-user", ""},
		"a stale actor session":     {auth.ErrStaleSession, stale, k.userID, ""},
		"from an impersonation":     {auth.ErrImpersonated, impersonated, k.agentID, ""},
		"a reason that is too long": {auth.ErrImpersonationDenied, k.agentClaims, k.userID, string(make([]byte, identity.MaxImpersonationReasonLen+1))},
		"no actor":                  {auth.ErrImpersonationDenied, auth.Claims{AuthTime: time.Now()}, k.userID, ""},
	} {
		if _, err := k.Impersonate(ctx, tc.actor, tc.target, tc.reason); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestImpersonate_NeverFreshAndEnds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newImpersonationKit(t)
	imp, err := k.Impersonate(ctx, k.agentClaims, k.userID, "")
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := k.ValidateAccessToken(ctx, imp.Access)

	// Everything gated on a fresh session refuses it, however recent it is.
	if err = auth.RequireFresh(claims, time.Hour); !errors.Is(err, auth.ErrImpersonated) {
		t.Errorf("RequireFresh = %v, want ErrImpersonated", err)
	}
	if err = k.DisableTOTPFresh(ctx, claims); !errors.Is(err, auth.ErrImpersonated) {
		t.Errorf("DisableTOTPFresh = %v, want ErrImpersonated", err)
	}
	if err = k.DeleteAccountFresh(ctx, claims); !errors.Is(err, auth.ErrImpersonated) {
		t.Errorf("DeleteAccountFresh = %v, want ErrImpersonated", err)
	}
	if err = k.RequestEmailChangeFresh(ctx, claims, "new@example.com"); !errors.Is(err, auth.ErrImpersonated) {
		t.Errorf("RequestEmailChangeFresh = %v, want ErrImpersonated", err)
	}

	// Ending it revokes the token; an ordinary session cannot be ended this way.
	if err = k.EndImpersonation(ctx, k.agentClaims); !errors.Is(err, auth.ErrNotImpersonating) {
		t.Errorf("EndImpersonation of an ordinary session = %v, want ErrNotImpersonating", err)
	}
	if err = k.EndImpersonation(ctx, claims); err != nil {
		t.Fatal(err)
	}
	if _, err = k.ValidateAccessToken(ctx, imp.Access); err == nil {
		t.Error("the impersonation token still validates after EndImpersonation")
	}
}

func TestImpersonate_Hooks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var started []identity.ImpersonateEvent
	var ended []identity.EndImpersonationEvent
	var asked []identity.ImpersonateInput
	veto := errors.New("customer opted out")
	k := newImpersonationKit(
		t,
		identity.WithBeforeImpersonate(func(_ context.Context, in identity.ImpersonateInput) error {
			asked = append(asked, in)
			if in.Reason == "veto" {
				return errors.Join(veto, auth.ErrImpersonationDenied)
			}
			return nil
		}),
		identity.WithAfterImpersonate(
			func(_ context.Context, ev identity.ImpersonateEvent) { started = append(started, ev) },
		),
		identity.WithAfterEndImpersonation(
			func(_ context.Context, ev identity.EndImpersonationEvent) { ended = append(ended, ev) },
		),
	)

	if _, err := k.Impersonate(
		ctx,
		k.agentClaims,
		k.userID,
		"veto",
	); !errors.Is(err, veto) ||
		!errors.Is(err, auth.ErrImpersonationDenied) {
		t.Fatalf("vetoed: %v", err)
	}
	if len(started) != 0 || len(mustSessions(t, k, k.userID)) != 0 {
		t.Fatal("a vetoed impersonation must not issue anything or fire the After hook")
	}

	imp, err := k.Impersonate(ctx, k.agentClaims, k.userID, "ticket 9")
	if err != nil {
		t.Fatal(err)
	}
	if len(started) != 1 || started[0].ActorID != k.agentID || started[0].TargetID != k.userID ||
		started[0].Reason != "ticket 9" || started[0].TokenID != imp.TokenID {
		t.Errorf("started = %+v", started)
	}
	if len(asked) != 2 || asked[1].ActorID != k.agentID {
		t.Errorf("Before saw %+v", asked)
	}
	claims, _ := k.ValidateAccessToken(ctx, imp.Access)
	if err = k.EndImpersonation(ctx, claims); err != nil {
		t.Fatal(err)
	}
	if len(ended) != 1 || ended[0].ActorID != k.agentID || ended[0].TargetID != k.userID ||
		ended[0].TokenID != imp.TokenID {
		t.Errorf("ended = %+v", ended)
	}
}

func TestImpersonate_HonorsTheConfiguredTTL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newImpersonationKit(t, identity.WithImpersonationTTL(time.Minute))

	before := time.Now()
	imp, err := k.Impersonate(ctx, k.agentClaims, k.userID, "")
	if err != nil {
		t.Fatal(err)
	}
	if d := imp.ExpiresAt.Sub(before); d > time.Minute+time.Second || d < 50*time.Second {
		t.Errorf("the impersonation expires in %v, want about a minute", d)
	}
	if _, err = k.ValidateAccessToken(ctx, imp.Access); err != nil {
		t.Fatalf("the token must validate while it is current: %v", err)
	}

	// A value above the access lifetime is capped to it, never extended.
	capped := newImpersonationKit(t, identity.WithImpersonationTTL(24*time.Hour))
	imp, err = capped.Impersonate(ctx, capped.agentClaims, capped.userID, "")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(imp.ExpiresAt); d > 16*time.Minute {
		t.Errorf("the impersonation expires in %v, want at most the access lifetime", d)
	}
}

func TestImpersonate_PolicyCanRefuseATarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var refused string
	var infra bool
	var events []identity.ImpersonateEvent
	k := newImpersonationKit(t,
		identity.WithImpersonationPolicy(func(_ context.Context, in identity.ImpersonationTarget) error {
			switch {
			case infra:
				return errors.New("policy backend down")
			case in.Target.ID == refused:
				return fmt.Errorf("%w: opted out", auth.ErrImpersonationDenied)
			default:
				return nil
			}
		}),
		identity.WithAfterImpersonate(func(_ context.Context, ev identity.ImpersonateEvent) {
			events = append(events, ev)
		}),
	)
	refused = k.userID

	// A veto is a denial: no token and no audit event.
	if _, err := k.Impersonate(ctx, k.agentClaims, k.userID, ""); !errors.Is(err, auth.ErrImpersonationDenied) {
		t.Fatalf("vetoed target = %v, want ErrImpersonationDenied", err)
	}
	if len(events) != 0 {
		t.Fatalf("audit event for a vetoed target: %+v", events)
	}

	// Another target that the policy allows goes through.
	other := k.CreateUser(t, "other@example.com")
	if _, err := k.Impersonate(ctx, k.agentClaims, other.ID, ""); err != nil {
		t.Fatalf("allowed target: %v", err)
	}
	if len(events) != 1 || events[0].TargetID != other.ID {
		t.Fatalf("events = %+v, want one for the allowed target", events)
	}

	// A failure of the policy's own backend is not a denial: it must not become
	// a 403 or a token.
	infra = true
	if _, err := k.Impersonate(ctx, k.agentClaims, other.ID, ""); err == nil ||
		errors.Is(err, auth.ErrImpersonationDenied) {
		t.Errorf("infrastructure error = %v, want a non-denial error", err)
	}
	if len(events) != 1 {
		t.Errorf("an audit event fired for a failed policy: %+v", events)
	}
}
