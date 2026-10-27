package identitytest_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/user"
)

func TestNewTestService_CreateUserAndLoginAs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "alice@example.com")

	if u.Status != user.StatusActive {
		t.Errorf("created user status = %q, want active", u.Status)
	}
	if !strings.HasPrefix(u.PasswordHash, "$2") {
		t.Errorf("PasswordHash = %q, want a bcrypt hash", u.PasswordHash)
	}

	res := svc.LoginAs(t, "alice@example.com")
	if res.Pair == nil || res.Pair.Access == "" || res.Pair.Refresh == "" {
		t.Fatalf("LoginAs Pair = %+v", res.Pair)
	}
	if res.User == nil || res.User.ID != u.ID {
		t.Fatalf("LoginAs User = %+v, want %s", res.User, u.ID)
	}
	claims, err := svc.ValidateAccessToken(ctx, res.Pair.Access)
	if err != nil || claims.UserID != u.ID {
		t.Fatalf("ValidateAccessToken = %+v, %v", claims, err)
	}
}

func TestNewTestService_ServicesAreIsolated(t *testing.T) {
	t.Parallel()

	first := identitytest.NewTestService(t)
	second := identitytest.NewTestService(t)
	first.CreateUser(t, "alice@example.com")

	_, err := second.Login(context.Background(), "alice@example.com", identitytest.DefaultPassword, auth.DeviceInfo{})
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("login on another service = %v, want auth.ErrInvalidCredentials", err)
	}
}

func TestLoginAs_WrongPasswordIsRejected(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t)
	svc.CreateUser(t, "alice@example.com")

	_, err := svc.Login(context.Background(), "alice@example.com", "not-the-password", auth.DeviceInfo{})
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("wrong password = %v, want auth.ErrInvalidCredentials", err)
	}
}

func TestMailer_RecordsTheVerificationMail(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t)
	if err := svc.Register(context.Background(), "bob@example.com", "a-long-enough-password", "Bob"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if svc.Mailer.Len() != 1 {
		t.Fatalf("mailer has %d messages, want 1", svc.Mailer.Len())
	}
	msg, ok := svc.Mailer.Last()
	if !ok || len(msg.To) != 1 || !strings.Contains(msg.To[0].String(), "bob@example.com") {
		t.Fatalf("last message = %+v", msg)
	}

	svc.Mailer.Reset()
	if svc.Mailer.Len() != 0 {
		t.Errorf("mailer has %d messages after Reset", svc.Mailer.Len())
	}
}

func TestWithPassword_ChangesCreateUserAndLoginAs(t *testing.T) {
	t.Parallel()

	svc := identitytest.NewTestService(t, identitytest.WithPassword("custom-test-password"))
	svc.CreateUser(t, "alice@example.com")

	if svc.Password != "custom-test-password" {
		t.Errorf("Password = %q", svc.Password)
	}
	if res := svc.LoginAs(t, "alice@example.com"); res.Pair == nil {
		t.Fatal("LoginAs with the configured password failed")
	}
}

func TestSignInMethods_ShowsPasswordAndLinkedProvider(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "alice@example.com")

	methods, err := svc.SignInMethods(ctx, u.ID)
	if err != nil {
		t.Fatalf("SignInMethods: %v", err)
	}
	if !methods.Password || methods.Passkeys != 0 || len(methods.Providers) != 0 {
		t.Fatalf("initial methods = %+v; want password only", methods)
	}

	if _, err = svc.Store.SaveAccount(ctx, auth.Account{
		ID: uuid.New().String(), UserID: u.ID, Provider: "github", Subject: "subject-1",
	}); err != nil {
		t.Fatalf("SaveAccount: %v", err)
	}
	methods, err = svc.SignInMethods(ctx, u.ID)
	if err != nil || !slices.Equal(methods.Providers, []string{"github"}) {
		t.Fatalf("methods after linking = %+v, %v; want [github]", methods, err)
	}
}
