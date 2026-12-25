package identity_test

import (
	"encoding/json"
	"testing"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
)

func TestNewLifecycleEvents(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	svc, writer := newEventService(t)
	_ = svc.CreateUser(t, "user@example.test")

	// 1. Login emits security.new_login with coarse device_class (no raw UA).
	ua := "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148"
	res, err := svc.Login(ctx, "user@example.test", identitytest.DefaultPassword, auth.DeviceInfo{UserAgent: ua, IP: "203.0.113.10"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	userID := res.User.ID
	loginEv := writer.last(t)
	if loginEv.Type != identity.EventSecurityNewLogin {
		t.Fatalf("login event type = %q, want %q", loginEv.Type, identity.EventSecurityNewLogin)
	}
	var loginPayload map[string]any
	if err := json.Unmarshal(loginEv.Payload, &loginPayload); err != nil {
		t.Fatalf("unmarshal login payload: %v", err)
	}
	if loginPayload["device_class"] != "mobile" {
		t.Fatalf("device_class = %v, want mobile", loginPayload["device_class"])
	}
	if _, hasUA := loginPayload["user_agent"]; hasUA {
		t.Fatal("raw user_agent must not be emitted")
	}
	if _, hasIP := loginPayload["ip"]; hasIP {
		t.Fatal("raw ip must not be emitted")
	}

	// 2. Role assign and remove emit role.updated.
	role, err := svc.CreateRole(ctx, "editor", "Editor", nil)
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := svc.AssignRoleToUser(ctx, userID, role.ID, "admin-1"); err != nil {
		t.Fatalf("assign role: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventRoleUpdated {
		t.Fatalf("assign event type = %q, want %q", got, identity.EventRoleUpdated)
	}
	if err := svc.RemoveRoleFromUser(ctx, userID, role.ID); err != nil {
		t.Fatalf("remove role: %v", err)
	}
	if got := writer.last(t).Type; got != identity.EventRoleUpdated {
		t.Fatalf("remove event type = %q, want %q", got, identity.EventRoleUpdated)
	}

	// 3. Logout emits token.revoked.
	claims, err := svc.ValidateAccessToken(ctx, res.Pair.Access)
	if err != nil {
		t.Fatalf("validate access: %v", err)
	}
	if err := svc.Logout(ctx, claims.TokenID, res.Pair.Refresh); err != nil {
		t.Fatalf("logout: %v", err)
	}
	revEv := writer.last(t)
	if revEv.Type != identity.EventTokenRevoked {
		t.Fatalf("logout event type = %q, want %q", revEv.Type, identity.EventTokenRevoked)
	}
	var revPayload struct {
		JTI    string `json:"jti"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(revEv.Payload, &revPayload); err != nil {
		t.Fatalf("unmarshal revoked payload: %v", err)
	}
	if revPayload.JTI != claims.TokenID || revPayload.Reason != "logout" {
		t.Fatalf("revoked payload = %+v", revPayload)
	}
}
