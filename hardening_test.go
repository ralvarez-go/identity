//nolint:contextcheck // seedUser is a test helper that owns its own context
package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.ralva.dev/lib/email"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

type funcMailer func(ctx context.Context, msg email.Message) error

func (f funcMailer) Send(ctx context.Context, msg email.Message) error {
	return f(ctx, msg)
}

// --- EnsureAdmin ownership proof -------------------------------------------

func TestEnsureAdmin_RefusesPreRegisteredAccount(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	// The attacker registers the admin address (pending, own password) first.
	attacker := k.seedUser(t, "root@example.com", user.StatusPending)
	row := k.store.rows[attacker.ID]
	row.PasswordHash = "h:attacker-pw"
	k.store.rows[attacker.ID] = row

	err := k.app.EnsureAdmin(ctx, "root@example.com", "operator-pw1")
	if !errors.Is(err, ErrAdminPasswordMismatch) {
		t.Fatalf("EnsureAdmin = %v, want ErrAdminPasswordMismatch", err)
	}
	if got := k.store.rows[attacker.ID]; got.Status != user.StatusPending {
		t.Errorf("status = %s, want the account left pending", got.Status)
	}
	if roles, _ := k.roles.ListRolesForUser(ctx, attacker.ID); len(roles) != 0 {
		t.Errorf("roles = %+v, want none granted", roles)
	}
	if len(k.roles.roles) != 0 {
		t.Error("admin role created on behalf of a caller who does not own the account")
	}
}

func TestEnsureAdmin_RepairsHalfBootWithOperatorPassword(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "root@example.com", user.StatusPending) // password1 is the operator's

	if err := k.app.EnsureAdmin(ctx, "root@example.com", "password1"); err != nil {
		t.Fatalf("EnsureAdmin: %v", err)
	}
	if got := k.store.rows[u.ID]; got.Status != user.StatusActive {
		t.Errorf("status = %s, want active", got.Status)
	}
	if roles, _ := k.roles.ListRolesForUser(ctx, u.ID); len(roles) != 1 {
		t.Errorf("roles = %+v, want the admin role", roles)
	}
}

func TestEnsureAdmin_RefusesSuspendedAccount(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "root@example.com", user.StatusSuspended)

	if err := k.app.EnsureAdmin(ctx, "root@example.com", "password1"); !errors.Is(err, ErrAdminAccountInactive) {
		t.Fatalf("EnsureAdmin = %v, want ErrAdminAccountInactive", err)
	}
	if got := k.store.rows[u.ID]; got.Status != user.StatusSuspended {
		t.Errorf("status = %s, want still suspended", got.Status)
	}
}

func TestEnsureAdmin_CompleteAdminIgnoresRotatedPassword(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	for _, status := range []user.Status{user.StatusActive, user.StatusSuspended} {
		addr := string(status) + "@example.com"
		u := k.seedUser(t, addr, status)
		role, err := k.app.ensureRole(ctx, string(k.app.cfg.AdminRole), defaultAdminRoleName, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.roles.AssignRoleToUser(ctx, u.ID, role.ID, u.ID); err != nil {
			t.Fatal(err)
		}
		before := k.store.rows[u.ID]
		invalidated := len(k.authn.invalidated)

		if err := k.app.EnsureAdmin(ctx, addr, "rotated-since-boot"); err != nil {
			t.Errorf("%s admin, stale env password: %v, want nil", status, err)
		}
		if got := k.store.rows[u.ID]; got.Status != before.Status || got.PasswordHash != before.PasswordHash {
			t.Errorf("%s admin modified: %+v", status, got)
		}
		if len(k.authn.invalidated) != invalidated {
			t.Errorf("%s admin: permission cache touched", status)
		}
	}
}

func TestEnsureAdmin_ActiveWithoutRoleStillNeedsPassword(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "root@example.com", user.StatusActive)
	if err := k.app.EnsureAdmin(ctx, "root@example.com", "wrong-pw-123"); !errors.Is(err, ErrAdminPasswordMismatch) {
		t.Fatalf("err = %v, want ErrAdminPasswordMismatch", err)
	}
	if roles, _ := k.roles.ListRolesForUser(ctx, u.ID); len(roles) != 0 {
		t.Error("role granted without proof")
	}
}

// --- async mail: panics and saturation --------------------------------------

func TestAsyncMail_PanicsAreContained(t *testing.T) {
	t.Parallel()
	t.Run("panicking mailer is reported to the hook", func(t *testing.T) {
		t.Parallel()
		var (
			mu   sync.Mutex
			errs []error
		)
		k := newFlowKit(Config{AsyncMail: true, MailErrorHook: func(_ context.Context, _ string, err error) {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
		}})
		k.app.mailer = funcMailer(func(context.Context, email.Message) error { panic("smtp exploded") })
		k.seedUser(t, "r@example.com", user.StatusActive)

		if err := k.app.RequestPasswordReset(context.Background(), "r@example.com"); err != nil {
			t.Fatal(err)
		}
		if err := k.app.WaitMail(context.Background()); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "panic: smtp exploded") {
			t.Errorf("hook errors = %v, want one panic report", errs)
		}
	})
	t.Run("panicking hook does not crash the process or leak slots", func(t *testing.T) {
		t.Parallel()
		k := newFlowKit(Config{
			AsyncMail: true, AsyncMailWorkers: 1, AsyncMailQueue: 1,
			MailErrorHook: func(context.Context, string, error) { panic("hook exploded") },
		})
		k.mailer.err = errors.New("smtp down")
		k.seedUser(t, "r@example.com", user.StatusActive)
		for range 5 { // more than workers+queue: slots must be released by each job
			if err := k.app.RequestPasswordReset(context.Background(), "r@example.com"); err != nil {
				t.Fatal(err)
			}
			if err := k.app.WaitMail(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		if k.mailer.count() != 5 {
			t.Errorf("mail attempts = %d, want 5", k.mailer.count())
		}
	})
}

func TestAsyncMail_SaturationIsIndistinguishable(t *testing.T) {
	t.Parallel()
	var (
		mu      sync.Mutex
		dropped int
	)
	k := newFlowKit(Config{
		AsyncMail: true, AsyncMailWorkers: 1, AsyncMailQueue: 1,
		MailErrorHook: func(_ context.Context, _ string, err error) {
			if errors.Is(err, ErrMailQueueFull) {
				mu.Lock()
				dropped++
				mu.Unlock()
			}
		},
	})
	release := make(chan struct{})
	k.app.mailer = funcMailer(func(ctx context.Context, _ email.Message) error {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	})
	k.seedUser(t, "known@example.com", user.StatusActive)
	ctx := context.Background()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 6 { // 1 running + 1 queued, the rest must drop, never block
			if err := k.app.RequestPasswordReset(ctx, "known@example.com"); err != nil {
				t.Errorf("known address under saturation = %v, want nil", err)
			}
		}
		if err := k.app.RequestPasswordReset(ctx, "unknown@example.com"); err != nil {
			t.Errorf("unknown address = %v, want nil", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a saturated queue blocked the caller (timing oracle)")
	}
	mu.Lock()
	if dropped != 4 {
		t.Errorf("dropped = %d, want 4 reported via the hook", dropped)
	}
	mu.Unlock()
	close(release)
	if err := k.app.WaitMail(ctx); err != nil {
		t.Fatal(err)
	}
}

// --- revoke before write, idempotent suspend -------------------------------

func TestSuspendAccount_RetryAfterFailedRevocation(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "s@example.com", user.StatusActive)

	k.authn.logoutErr = errors.New("redis down")
	if err := k.app.SuspendAccount(ctx, u.ID); err == nil {
		t.Fatal("want the revocation error")
	}
	if got := k.store.rows[u.ID].Status; got != user.StatusActive {
		t.Fatalf("status = %s after failed revocation, want active so the call can be retried", got)
	}
	k.authn.logoutErr = nil
	if err := k.app.SuspendAccount(ctx, u.ID); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := k.store.rows[u.ID].Status; got != user.StatusSuspended {
		t.Errorf("status = %s, want suspended", got)
	}
	// Idempotent: suspended again still revokes and succeeds.
	before := len(k.authn.loggedOut)
	if err := k.app.SuspendAccount(ctx, u.ID); err != nil {
		t.Errorf("suspend of a suspended account = %v, want nil", err)
	}
	if len(k.authn.loggedOut) != before+1 {
		t.Error("idempotent suspend must still revoke credentials")
	}
}

func TestSuspendAccount_PendingIsInvalidTransition(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	u := k.seedUser(t, "p@example.com", user.StatusPending)
	if err := k.app.SuspendAccount(context.Background(), u.ID); !errors.Is(err, user.ErrInvalidTransition) {
		t.Errorf("err = %v, want ErrInvalidTransition", err)
	}
	if len(k.authn.loggedOut) != 0 {
		t.Error("credentials revoked for a rejected suspension")
	}
}

func TestDeleteAccounts_RetryAfterFailedRevocation(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	a := k.seedUser(t, "a@example.com", user.StatusActive)
	b := k.seedUser(t, "b@example.com", user.StatusActive)

	k.authn.logoutErr = errors.New("redis down")
	if err := k.app.AdminDeleteUser(ctx, a.ID); err == nil {
		t.Fatal("AdminDeleteUser: want the revocation error")
	}
	if err := k.app.DeleteAccountFresh(ctx, freshClaims(b.ID)); err == nil {
		t.Fatal("DeleteAccount: want the revocation error")
	}
	for _, id := range []string{a.ID, b.ID} {
		if k.store.rows[id].DeletedAt != nil {
			t.Fatalf("user %s deleted despite failed revocation", id)
		}
	}
	k.authn.logoutErr = nil
	if err := k.app.AdminDeleteUser(ctx, a.ID); err != nil {
		t.Errorf("AdminDeleteUser retry: %v", err)
	}
	if err := k.app.DeleteAccountFresh(ctx, freshClaims(b.ID)); err != nil {
		t.Errorf("DeleteAccount retry: %v", err)
	}
}

func TestDeleteAccount_PendingAccount(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	u := k.seedUser(t, "p@example.com", user.StatusPending)
	if err := k.app.DeleteAccountFresh(context.Background(), freshClaims(u.ID)); err != nil {
		t.Fatalf("delete pending: %v", err)
	}
	if k.store.rows[u.ID].Status != user.StatusDeleted {
		t.Error("pending account not deleted")
	}
}

// --- ProtectLastAdmin on suspend/delete --------------------------------------

func TestProtectLastAdmin_SuspendAndDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ops := map[string]func(*flowKit, string) error{
		"SuspendAccount": func(k *flowKit, id string) error { return k.app.SuspendAccount(ctx, id) },
		"DeleteAccount":  func(k *flowKit, id string) error { return k.app.DeleteAccountFresh(ctx, freshClaims(id)) },
		"AdminDeleteUser": func(k *flowKit, id string) error {
			return k.app.AdminDeleteUser(ctx, id)
		},
	}
	for name, op := range ops {
		for _, counter := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				k := newFlowKit(Config{ProtectLastAdmin: true})
				if counter {
					k.app.users = &countingUsers{Service: k.users, members: k.roles.members}
				}
				a1 := k.seedUser(t, "a1@example.com", user.StatusActive)
				a2 := k.seedUser(t, "a2@example.com", user.StatusActive)
				role, _ := k.app.CreateRole(ctx, string(auth.RoleCodeAdmin), "Admin", nil)
				for _, u := range []user.User{a1, a2} {
					if err := k.app.AssignRoleToUser(ctx, u.ID, role.ID, u.ID); err != nil {
						t.Fatal(err)
					}
				}
				if err := op(k, a1.ID); err != nil {
					t.Fatalf("first admin: %v", err)
				}
				if err := op(k, a2.ID); !errors.Is(err, ErrLastAdmin) {
					t.Fatalf("last admin = %v, want ErrLastAdmin", err)
				}
				if got := k.store.rows[a2.ID]; got.Status != user.StatusActive || len(k.authn.loggedOut) != 1 {
					t.Errorf("last admin touched: status=%s revocations=%v", got.Status, k.authn.loggedOut)
				}
			})
		}
	}
}

func TestProtectLastAdmin_SuspendedPeerDoesNotCount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newFlowKit(Config{ProtectLastAdmin: true})
	k.app.users = &countingUsers{Service: k.users, members: k.roles.members}
	a1 := k.seedUser(t, "a1@example.com", user.StatusActive)
	a2 := k.seedUser(t, "a2@example.com", user.StatusSuspended)
	role, _ := k.app.CreateRole(ctx, string(auth.RoleCodeAdmin), "Admin", nil)
	for _, u := range []user.User{a1, a2} {
		_ = k.app.AssignRoleToUser(ctx, u.ID, role.ID, u.ID)
	}
	if err := k.app.SuspendAccount(ctx, a1.ID); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("err = %v, want ErrLastAdmin (the other admin is suspended)", err)
	}
	// A suspended admin is not protected: removing it cannot lock anyone out.
	if err := k.app.AdminDeleteUser(ctx, a2.ID); err != nil {
		t.Errorf("delete suspended admin: %v", err)
	}
}

func TestProtectLastAdmin_OffByDefaultForSuspend(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newFlowKit(Config{})
	a := k.seedUser(t, "a@example.com", user.StatusActive)
	role, _ := k.app.CreateRole(ctx, string(auth.RoleCodeAdmin), "Admin", nil)
	_ = k.app.AssignRoleToUser(ctx, a.ID, role.ID, a.ID)
	if err := k.app.SuspendAccount(ctx, a.ID); err != nil {
		t.Errorf("unprotected suspend: %v", err)
	}
}

// --- stale one-time tokens ---------------------------------------------------

func TestStaleOTTs_AreInvalidated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("password reset request supersedes earlier tokens", func(t *testing.T) {
		t.Parallel()
		k := newFlowKit(Config{})
		k.seedUser(t, "r@example.com", user.StatusActive)
		_ = k.app.RequestPasswordReset(ctx, "r@example.com")
		first := lastToken(t, k.mailer)
		_ = k.app.RequestPasswordReset(ctx, "r@example.com")
		if err := k.app.ResetPassword(ctx, first, "brandnew1"); !errors.Is(err, auth.ErrTokenUsed) {
			t.Errorf("stale reset token = %v, want rejected", err)
		}
		if err := k.app.ResetPassword(ctx, lastToken(t, k.mailer), "brandnew1"); err != nil {
			t.Errorf("fresh reset token: %v", err)
		}
	})
	t.Run("change password kills outstanding reset tokens", func(t *testing.T) {
		t.Parallel()
		k := newFlowKit(Config{})
		u := k.seedUser(t, "r@example.com", user.StatusActive)
		_ = k.app.RequestPasswordReset(ctx, "r@example.com")
		tok := lastToken(t, k.mailer)
		if err := k.app.ChangePassword(ctx, u.ID, "password1", "brandnew1", ""); err != nil {
			t.Fatal(err)
		}
		if err := k.app.ResetPassword(ctx, tok, "attacker-pw1"); !errors.Is(err, auth.ErrTokenUsed) {
			t.Errorf("reset token after ChangePassword = %v, want rejected", err)
		}
	})
	t.Run("reset kills sibling reset tokens", func(t *testing.T) {
		t.Parallel()
		k := newFlowKit(Config{})
		u := k.seedUser(t, "r@example.com", user.StatusActive)
		a, _ := k.authn.IssueOTT(ctx, u.ID, auth.OTTPasswordReset, time.Hour)
		b, _ := k.authn.IssueOTT(ctx, u.ID, auth.OTTPasswordReset, time.Hour)
		if err := k.app.ResetPassword(ctx, a, "brandnew1"); err != nil {
			t.Fatal(err)
		}
		if err := k.app.ResetPassword(ctx, b, "brandnew2"); !errors.Is(err, auth.ErrTokenUsed) {
			t.Errorf("sibling token = %v, want rejected", err)
		}
	})
	t.Run("email change request supersedes and confirm clears", func(t *testing.T) {
		t.Parallel()
		k := newFlowKit(Config{})
		u := k.seedUser(t, "old@example.com", user.StatusActive)
		_ = k.app.RequestEmailChangeFresh(ctx, freshClaims(u.ID), "abandoned@example.com")
		first := lastToken(t, k.mailer)
		_ = k.app.RequestEmailChangeFresh(ctx, freshClaims(u.ID), "new@example.com")
		if err := k.app.ConfirmEmailChange(ctx, first); !errors.Is(err, auth.ErrTokenUsed) {
			t.Errorf("stale email-change token = %v, want rejected", err)
		}
		if err := k.app.ConfirmEmailChange(ctx, lastToken(t, k.mailer)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("resend supersedes earlier verification tokens", func(t *testing.T) {
		t.Parallel()
		k := newFlowKit(Config{})
		k.seedUser(t, "v@example.com", user.StatusPending)
		_ = k.app.ResendVerification(ctx, "v@example.com")
		first := lastToken(t, k.mailer)
		_ = k.app.ResendVerification(ctx, "v@example.com")
		if err := k.app.VerifyEmail(ctx, first); !errors.Is(err, auth.ErrTokenUsed) {
			t.Errorf("stale verification token = %v, want rejected", err)
		}
	})
}

func TestStaleOTTRevocation_IsBestEffort(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, revokeErr := range map[string]error{"unsupported": auth.ErrUnsupported, "failing": errors.New("db down")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := newFlowKit(Config{})
			k.authn.revokeErr = revokeErr
			u := k.seedUser(t, "r@example.com", user.StatusActive)
			if err := k.app.ChangePassword(ctx, u.ID, "password1", "brandnew1", ""); err != nil {
				t.Errorf("ChangePassword = %v, want success", err)
			}
			if err := k.app.RequestEmailChangeFresh(ctx, freshClaims(u.ID), "new@example.com"); err != nil {
				t.Errorf("RequestEmailChange = %v, want success", err)
			}
		})
	}
	// An authenticator without the capability at all is fine too.
	k := newFlowKit(Config{})
	k.app.authn = struct {
		auth.Authenticator
		passwordThrottle
	}{k.authn, k.authn}
	u := k.seedUser(t, "r2@example.com", user.StatusActive)
	if err := k.app.ChangePassword(ctx, u.ID, "password1", "brandnew1", ""); err != nil {
		t.Errorf("ChangePassword without revoker = %v", err)
	}
}

// --- LinkEmailComposer --------------------------------------------------------

func TestLinkEmailComposer_TokenInFragment(t *testing.T) {
	t.Parallel()
	to, _ := email.NewAddress("u@example.com", "")
	c := LinkEmailComposer{BaseURL: "https://app.example.com", TokenInFragment: true}
	got := c.PasswordReset(to, "a b&c").Text
	if !strings.Contains(got, "https://app.example.com"+DefaultResetPath+"#token=") || strings.Contains(got, "?token") {
		t.Errorf("fragment link = %q", got)
	}
	if !strings.Contains(got, "a%20b&c") && !strings.Contains(got, "a%20b%26c") {
		t.Errorf("token not escaped in %q", got)
	}
	query := LinkEmailComposer{BaseURL: "https://app.example.com"}.PasswordReset(to, "t").Text
	if !strings.Contains(query, DefaultResetPath+"?token=t") {
		t.Errorf("default must stay a query token: %q", query)
	}
}

func TestLinkEmailComposer_Validate(t *testing.T) {
	t.Parallel()
	for base, ok := range map[string]bool{
		"https://app.example.com": true, "http://localhost:3000": true,
		"": false, "app.example.com": false, "javascript:alert(1)": false, "ftp://x.test": false, "https://": false,
	} {
		err := LinkEmailComposer{BaseURL: base}.Validate()
		if (err == nil) != ok || (!ok && !errors.Is(err, ErrInvalidBaseURL)) {
			t.Errorf("Validate(%q) = %v, want ok=%v", base, err, ok)
		}
	}
	k := newFlowKit(Config{})
	_, err := New(Deps{
		Users: k.users, Store: fullAuthStore{}, PermCache: nilPermCache{}, PreAuth: nilPreAuth{},
		Issuer: nilIssuer{}, Hasher: nilHasher{}, Limiter: nilLimiter{}, TOTP: nilTOTP{},
		WebAuthn: nilWebAuthn{}, Mailer: k.mailer,
		Config: Config{EmailComposer: LinkEmailComposer{BaseURL: "app.example.com"}},
	})
	if !errors.Is(err, ErrInvalidBaseURL) {
		t.Errorf("New = %v, want ErrInvalidBaseURL", err)
	}
}
