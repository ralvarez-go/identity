package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/identitytest"
	"go.ralva.dev/identity/v3/invitation"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/user"
)

type recordingGranter struct {
	userID    string
	grantedBy string
	calls     int
}

func (g *recordingGranter) Grant(_ context.Context, userID, grantedBy string) error {
	g.userID = userID
	g.grantedBy = grantedBy
	g.calls++
	return nil
}

func extractTokenFromMail(t *testing.T, svc *identitytest.Service) string {
	t.Helper()
	msgs := svc.Mailer.Sent()
	if len(msgs) == 0 {
		t.Fatal("expected invitation email to be sent")
	}
	last := msgs[len(msgs)-1]
	_, tok, ok := strings.Cut(last.Text, identity.InvitationBody)
	if !ok {
		t.Fatalf("unexpected invitation email body: %q", last.Text)
	}
	return strings.TrimSpace(tok)
}

func TestInvitationLifecycle(t *testing.T) {
	t.Parallel()

	granter := &recordingGranter{}
	svc := identitytest.NewTestService(t, identitytest.WithConfig(identity.Config{
		MembershipGranter: granter,
	}))
	ctx := scope.WithPool(context.Background(), scope.DefaultPoolID)
	ctx = scope.WithApplication(ctx, scope.DefaultApplicationID, "default")

	admin := svc.CreateUser(t, "admin@example.com")
	role, err := svc.EnsureRole(ctx, "clerk", "Clerk", nil)
	if err != nil {
		t.Fatalf("EnsureRole: %v", err)
	}

	inv, err := svc.InviteUser(ctx, identity.InviteUserParams{
		Email:     "  Alice@Example.COM ",
		Name:      "Alice Perez",
		InvitedBy: admin.ID,
		RoleIDs:   []string{role.ID},
	})
	if err != nil {
		t.Fatalf("InviteUser: %v", err)
	}
	if inv.Email != "alice@example.com" {
		t.Fatalf("email = %q, want alice@example.com", inv.Email)
	}
	// User must NOT exist yet before acceptance.
	if _, err := svc.FindUserByEmail(ctx, "alice@example.com"); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("expected user not to exist before accept, got %v", err)
	}

	// Duplicate live invite fails.
	if _, err := svc.InviteUser(ctx, identity.InviteUserParams{
		Email: "alice@example.com",
		Name:  "Alice",
	}); !errors.Is(err, invitation.ErrAlreadyPending) {
		t.Fatalf("duplicate InviteUser err = %v, want ErrAlreadyPending", err)
	}

	// Inviting an existing user fails.
	if _, err := svc.InviteUser(ctx, identity.InviteUserParams{
		Email: "admin@example.com",
		Name:  "Admin",
	}); !errors.Is(err, user.ErrEmailTaken) {
		t.Fatalf("existing user InviteUser err = %v, want ErrEmailTaken", err)
	}

	oldToken := extractTokenFromMail(t, svc)

	// Resend rotates token so the old token stops working.
	if _, err := svc.ResendInvitation(ctx, inv.ID); err != nil {
		t.Fatalf("ResendInvitation: %v", err)
	}
	newToken := extractTokenFromMail(t, svc)
	if newToken == oldToken {
		t.Fatal("expected resend to rotate token")
	}
	if _, err := svc.AcceptInvitation(ctx, oldToken, "S3cure!Passw0rd"); !errors.Is(err, invitation.ErrNotFound) {
		t.Fatalf("old token should fail after resend, got %v", err)
	}

	// Password containing email/name MUST fail WITHOUT burning the invite token.
	if _, err := svc.AcceptInvitation(ctx, newToken, "AlicePerez!2026"); err == nil {
		t.Fatal("expected password identity violation")
	}

	// Valid accept succeeds, creates active verified user, grants membership and roles.
	created, err := svc.AcceptInvitation(ctx, newToken, "S3cure!Passw0rd")
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	if created.Status != user.StatusActive {
		t.Fatalf("status = %s, want active", created.Status)
	}
	if granter.calls != 1 || granter.userID != created.ID || granter.grantedBy != admin.ID {
		t.Fatalf("unexpected membership grant: %+v", granter)
	}
	roles, err := svc.ListUserRoles(ctx, created.ID)
	if err != nil || len(roles) != 1 || roles[0].ID != role.ID {
		t.Fatalf("ListUserRoles = %v, %v", roles, err)
	}

	// Reusing the token fails.
	if _, err := svc.AcceptInvitation(ctx, newToken, "S3cure!Passw0rd"); !errors.Is(err, invitation.ErrAlreadyAccepted) {
		t.Fatalf("reused token err = %v, want ErrAlreadyAccepted", err)
	}

	// User can log in right away with their new password.
	if _, err := svc.Login(ctx, "alice@example.com", "S3cure!Passw0rd", auth.DeviceInfo{}); err != nil {
		t.Fatalf("Login after accept: %v", err)
	}
}

func TestInvitationRevokeAndExpiredReplace(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t)
	ctx := scope.WithPool(context.Background(), scope.DefaultPoolID)
	ctx = scope.WithApplication(ctx, scope.DefaultApplicationID, "default")

	inv, err := svc.InviteUser(ctx, identity.InviteUserParams{
		Email: "bob@example.com",
		Name:  "Bob",
	})
	if err != nil {
		t.Fatalf("InviteUser: %v", err)
	}
	tok := extractTokenFromMail(t, svc)

	if err := svc.RevokeInvitation(ctx, inv.ID); err != nil {
		t.Fatalf("RevokeInvitation: %v", err)
	}
	if _, err := svc.AcceptInvitation(ctx, tok, "S3cure!Passw0rd"); !errors.Is(err, invitation.ErrRevoked) {
		t.Fatalf("accept revoked err = %v, want ErrRevoked", err)
	}

	// Expired invite gets automatically replaced on re-invite.
	expInv, err := svc.InviteUser(ctx, identity.InviteUserParams{
		Email: "carol@example.com",
		Name:  "Carol",
		TTL:   time.Millisecond,
	})
	if err != nil {
		t.Fatalf("InviteUser expired: %v", err)
	}
	time.Sleep(10 * time.Millisecond)

	newInv, err := svc.InviteUser(ctx, identity.InviteUserParams{
		Email: "carol@example.com",
		Name:  "Carol Renewed",
	})
	if err != nil {
		t.Fatalf("re-invite after expiry: %v", err)
	}
	if newInv.ID == expInv.ID {
		t.Fatal("expected new invitation id after replacing expired invite")
	}

	items, err := svc.ListInvitations(ctx, invitation.ListFilter{Status: invitation.StatusPending}, 10)
	if err != nil || len(items) != 1 || items[0].ID != newInv.ID {
		t.Fatalf("ListInvitations pending = %v, %v", items, err)
	}
}
