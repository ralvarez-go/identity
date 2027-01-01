package identity

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.ralva.dev/lib/email"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/tokenhash"
	"go.ralva.dev/identity/v3/user"
)

var errFlowWeak = errors.New("weak password")

// flowStore is an in-memory user.UserStore.
type flowStore struct {
	rows map[string]user.User
}

// flowMailer records sent messages.
type flowMailer struct {
	err  error
	sent []email.Message
	mu   sync.Mutex
}

// flowRoles is an in-memory auth.RoleStore + auth.UserRoleStore.
type flowRoles struct {
	roles   map[string]auth.Role
	members map[string]map[string]bool // userID -> roleID
	seq     int
}

// flowAuthn is an in-memory auth.Authenticator covering the credential,
// one-time-token, TOTP and cache operations the use cases call.
// flowAuthn is a test double, not a hot struct: field order here is grouped by
// what each field is for, and the extra pointer field VerifyTOTPCode needed
// pushes the pointer-data boundary past govet's optimum. Reordering to satisfy
// the heuristic would scatter related fields and buy nothing measurable.
//
//nolint:govet // fieldalignment on a test double; see above
type flowAuthn struct {
	auth.Authenticator
	otts map[string]flowOTT
	// claimedTOTP records TOTP codes VerifyTOTPCode has spent, so a test can
	// assert one cannot be replayed.
	claimedTOTP map[string]bool
	// sealedSecret is the stored form GenerateTOTPSetup reports; empty means the secret itself.
	sealedSecret  string
	loggedOut     []string
	invalidated   []string
	issued        []auth.OTTKind
	logoutErr     error
	revokeErr     error
	seq           int
	mu            sync.Mutex
	totpOK        bool
	backupStored  bool
	backupDeleted bool
}

type flowOTT struct {
	kind   auth.OTTKind
	userID string
	used   bool
}

// flowKit is a fully faked App.
type flowKit struct {
	app    *Service
	store  *flowStore
	users  *user.Service
	authn  *flowAuthn
	roles  *flowRoles
	mailer *flowMailer
	pats   *fakePATs
}

// countingUsers adds the optional user.RoleMemberCounter, counting the
// assignments the flow role store holds.
type countingUsers struct {
	*user.Service
	members map[string]map[string]bool
	calls   int
}

// swapUsers wraps a user.Service and records how the hash was written.
type swapUsers struct {
	*user.Service
	swaps []string
	plain []string
}

type rehashAuthn struct{ *flowAuthn }

// viewingAuthn adds the optional sign-in-methods view to the flow authenticator.
type viewingAuthn struct {
	auth.Authenticator
	err     error
	methods auth.SignInMethods
}

func (v viewingAuthn) SignInMethods(context.Context, string) (auth.SignInMethods, error) {
	return v.methods, v.err
}

func newFlowStore() *flowStore { return &flowStore{rows: map[string]user.User{}} }

func (s *flowStore) Save(_ context.Context, u user.User) error {
	for _, r := range s.rows {
		if r.DeletedAt == nil && r.Email.String() == u.Email.String() {
			return user.ErrEmailTaken
		}
	}
	s.rows[u.ID] = u
	return nil
}

func (s *flowStore) Update(_ context.Context, u user.User) error {
	s.rows[u.ID] = u
	return nil
}

func (s *flowStore) FindByID(_ context.Context, id string) (user.User, error) {
	u, ok := s.rows[id]
	if !ok || u.DeletedAt != nil {
		return user.User{}, user.ErrNotFound
	}
	return u, nil
}

func (s *flowStore) FindByEmail(_ context.Context, e string) (user.User, error) {
	for _, u := range s.rows {
		if u.DeletedAt == nil && strings.EqualFold(u.Email.String(), e) {
			return u, nil
		}
	}
	return user.User{}, user.ErrNotFound
}

func (s *flowStore) FindByIDs(context.Context, []string) ([]user.User, error) {
	return nil, nil
}

func (s *flowStore) ListUsers(_ context.Context, limit int, after user.Cursor) ([]user.User, error) {
	all := make([]user.User, 0, len(s.rows))
	for _, u := range s.rows {
		if u.DeletedAt == nil {
			all = append(all, u)
		}
	}
	slices.SortFunc(all, func(a, b user.User) int {
		return cmp.Compare(a.ID, b.ID)
	})
	var out []user.User
	for _, u := range all {
		if after.ID != "" && u.ID <= after.ID {
			continue
		}
		out = append(out, u)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

func (s *flowStore) CountUsers(context.Context) (int, error) {
	return len(s.rows), nil
}

func (s *flowStore) SearchByEmail(context.Context, string, int) ([]user.User, error) {
	return nil, nil
}

func (m *flowMailer) Send(_ context.Context, msg email.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return m.err
}

func (m *flowMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

func newFlowRoles() *flowRoles {
	return &flowRoles{roles: map[string]auth.Role{}, members: map[string]map[string]bool{}}
}

func (r *flowRoles) CreateRole(_ context.Context, role auth.Role) (auth.Role, error) {
	for _, x := range r.roles {
		if x.Code == role.Code {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
	}
	r.seq++
	role.ID = fmt.Sprintf("role-%d", r.seq)
	r.roles[role.ID] = role
	return role, nil
}

func (r *flowRoles) UpdateRole(_ context.Context, role auth.Role) (auth.Role, error) {
	r.roles[role.ID] = role
	return role, nil
}

func (r *flowRoles) DeleteRole(_ context.Context, id, _ string) error {
	delete(r.roles, id)
	return nil
}

func (r *flowRoles) GetRoleByID(_ context.Context, id string) (auth.Role, error) {
	if x, ok := r.roles[id]; ok {
		return x, nil
	}
	return auth.Role{}, auth.ErrRoleNotFound
}

func (r *flowRoles) GetRoleByCode(_ context.Context, code string) (auth.Role, error) {
	for _, x := range r.roles {
		if x.Code == code {
			return x, nil
		}
	}
	return auth.Role{}, auth.ErrRoleNotFound
}

func (r *flowRoles) ListRoles(context.Context) ([]auth.Role, error) {
	return nil, nil
}

func (r *flowRoles) AssignRoleToUser(_ context.Context, userID, roleID, _ string) error {
	if r.members[userID] == nil {
		r.members[userID] = map[string]bool{}
	}
	r.members[userID][roleID] = true
	return nil
}

func (r *flowRoles) RemoveRoleFromUser(_ context.Context, userID, roleID string) error {
	delete(r.members[userID], roleID)
	return nil
}

func (r *flowRoles) ListRolesForUser(_ context.Context, userID string) ([]auth.Role, error) {
	out := make([]auth.Role, 0, len(r.members[userID]))
	for id := range r.members[userID] {
		out = append(out, r.roles[id])
	}
	return out, nil
}

func newFlowAuthn() *flowAuthn { return &flowAuthn{otts: map[string]flowOTT{}} }

func (f *flowAuthn) ValidatePasswordPolicy(p string) error {
	if len(p) < 8 {
		return errFlowWeak
	}
	return nil
}

func (f *flowAuthn) HashPassword(p string) (string, error) {
	return "h:" + p, nil
}

func (f *flowAuthn) VerifyPasswordThrottled(_ context.Context, _, plain, hash string) error {
	return f.VerifyPassword(plain, hash)
}

func (f *flowAuthn) VerifyPassword(plain, hash string) error {
	if "h:"+plain != hash {
		return auth.ErrInvalidCredentials
	}
	return nil
}

func (f *flowAuthn) NeedsRehash(string) bool {
	return false
}

func (f *flowAuthn) IssueOTT(_ context.Context, userID string, kind auth.OTTKind, _ time.Duration) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	raw := fmt.Sprintf("tok-%d", f.seq)
	f.otts[raw] = flowOTT{userID: userID, kind: kind}
	f.issued = append(f.issued, kind)
	return raw, nil
}

func (f *flowAuthn) IssueBoundOTT(
	ctx context.Context, userID string, kind auth.OTTKind, ttl time.Duration, bound string,
) (string, error) {
	raw, err := f.IssueOTT(ctx, userID, kind, ttl)
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	full := raw + "." + tokenhash.Sum(bound)
	f.otts[full] = f.otts[raw]
	delete(f.otts, raw)

	return full, nil
}

func (f *flowAuthn) ConsumeOTT(_ context.Context, raw string, kind auth.OTTKind) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.otts[raw]
	if !ok || t.kind != kind {
		return "", auth.ErrTokenInvalid
	}
	if t.used {
		return "", auth.ErrTokenUsed
	}
	t.used = true
	f.otts[raw] = t
	return t.userID, nil
}

func (f *flowAuthn) LogoutAll(_ context.Context, userID string) error {
	if f.logoutErr != nil {
		return f.logoutErr
	}
	f.loggedOut = append(f.loggedOut, userID)
	return nil
}

// RevokeOTTs marks userID's unused tokens of kind as used, like the real store.
func (f *flowAuthn) RevokeOTTs(_ context.Context, userID string, kind auth.OTTKind) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revokeErr != nil {
		return f.revokeErr
	}
	for raw, t := range f.otts {
		if t.userID == userID && t.kind == kind {
			t.used = true
			f.otts[raw] = t
		}
	}
	return nil
}

func (f *flowAuthn) InvalidatePermCache(_ context.Context, userID string) error {
	f.invalidated = append(f.invalidated, userID)
	return nil
}

func (f *flowAuthn) GenerateTOTPSetup(context.Context, string) (auth.TOTPSetup, error) {
	sealed := f.sealedSecret
	if sealed == "" {
		sealed = "SECRET" // no SecretBox: the stored form is the secret itself
	}
	return auth.TOTPSetup{Secret: "SECRET", SealedSecret: sealed, BackupCodes: []string{"b1"}}, nil
}

func (f *flowAuthn) StoreBackupCodes(context.Context, string, []string) error {
	f.backupStored = true
	return nil
}

func (f *flowAuthn) DeleteBackupCodes(context.Context, string) error {
	f.backupDeleted = true
	return nil
}

func (f *flowAuthn) ValidateTOTPCode(_, code string) bool {
	return f.totpOK && code == "123456"
}

// VerifyTOTPCode mirrors ValidateTOTPCode but claims the code, so a test can
// assert a spent code is not accepted twice.
func (f *flowAuthn) VerifyTOTPCode(_ context.Context, userID, _, code string) (bool, error) {
	if !f.ValidateTOTPCode("", code) {
		return false, nil
	}
	key := userID + ":" + code
	if f.claimedTOTP == nil {
		f.claimedTOTP = map[string]bool{}
	}
	if f.claimedTOTP[key] {
		return false, nil
	}
	f.claimedTOTP[key] = true

	return true, nil
}

func newFlowKit(cfg Config) *flowKit {
	k := &flowKit{
		store: newFlowStore(), authn: newFlowAuthn(), roles: newFlowRoles(),
		mailer: &flowMailer{}, pats: newFakePATs(),
	}
	k.users = user.NewService(k.store)
	if cfg.PATs == nil {
		cfg.PATs = k.pats
	}
	cfg.setDefaults()
	k.app = &Service{
		users: k.users, authn: k.authn, roles: k.roles, uroles: k.roles,
		mailer: k.mailer, compose: cfg.EmailComposer, cfg: cfg,
	}
	if cfg.AsyncMail {
		k.app.initMailQueue()
	}
	return k
}

// seedUser stores a user with the given status and password "password1".
func (k *flowKit) seedUser(t *testing.T, addr string, status user.Status) user.User {
	t.Helper()
	em, err := user.NewEmail(addr)
	if err != nil {
		t.Fatal(err)
	}
	u, err := k.users.Create(t.Context(), em, "h:password1", "N")
	if err != nil {
		t.Fatal(err)
	}
	row := k.store.rows[u.ID]
	row.Status = status
	k.store.rows[u.ID] = row
	return row
}

func lastToken(t *testing.T, m *flowMailer) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) == 0 {
		t.Fatal("no mail sent")
	}
	// DefaultEmailComposer bodies end with the raw token.
	text := m.sent[len(m.sent)-1].Text
	return text[strings.LastIndex(text, " ")+1:]
}

func TestRegisterVerifyEmail(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()

	if err := k.app.Register(ctx, "new@example.com", "password1", "New"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	u, _ := k.store.FindByEmail(ctx, "new@example.com")
	if u.Status != user.StatusPending {
		t.Fatalf("status after register = %s, want pending", u.Status)
	}
	if err := k.app.Register(ctx, "new@example.com", "password1", "New"); err != nil {
		t.Errorf("duplicate Register = %v, want nil (no enumeration)", err)
	}
	if err := k.app.Register(ctx, "bad", "password1", "N"); !errors.Is(err, user.ErrInvalidEmail) {
		t.Errorf("bad email = %v, want ErrInvalidEmail", err)
	}
	if err := k.app.Register(ctx, "short@example.com", "x", "N"); !errors.Is(err, errFlowWeak) {
		t.Errorf("short password = %v, want the policy error", err)
	}

	tok := lastToken(t, k.mailer)
	if err := k.app.VerifyEmail(ctx, tok); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	if u, _ = k.store.FindByEmail(ctx, "new@example.com"); u.Status != user.StatusActive {
		t.Errorf("status after verify = %s, want active", u.Status)
	}
	if err := k.app.VerifyEmail(ctx, tok); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("reused token = %v, want ErrTokenUsed", err)
	}
}

func TestVerifyEmail_DoesNotLiftSuspension(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "s@example.com", user.StatusPending)
	tok, _ := k.authn.IssueOTT(ctx, u.ID, auth.OTTEmailVerification, time.Hour)
	// The account is suspended after the verification mail went out.
	row := k.store.rows[u.ID]
	row.Status = user.StatusSuspended
	k.store.rows[u.ID] = row

	if err := k.app.VerifyEmail(ctx, tok); !errors.Is(err, user.ErrInvalidTransition) {
		t.Errorf("VerifyEmail on suspended = %v, want ErrInvalidTransition", err)
	}
	if got := k.store.rows[u.ID].Status; got != user.StatusSuspended {
		t.Errorf("status = %s, want suspended", got)
	}
}

func TestResendVerification(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	k.seedUser(t, "p@example.com", user.StatusPending)
	k.seedUser(t, "a@example.com", user.StatusActive)

	for _, addr := range []string{"nobody@example.com", "a@example.com"} {
		if err := k.app.ResendVerification(ctx, addr); err != nil {
			t.Errorf("ResendVerification(%s) = %v, want nil", addr, err)
		}
	}
	if k.mailer.count() != 0 {
		t.Fatalf("mail sent for unknown/active account: %d", k.mailer.count())
	}
	if err := k.app.ResendVerification(ctx, "p@example.com"); err != nil {
		t.Fatal(err)
	}
	if k.mailer.count() != 1 {
		t.Errorf("mail count = %d, want 1", k.mailer.count())
	}
}

func TestPasswordReset_RevokesEverything(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "r@example.com", user.StatusActive)

	if err := k.app.RequestPasswordReset(ctx, "nobody@example.com"); err != nil {
		t.Fatalf("unknown address = %v, want nil", err)
	}
	if k.mailer.count() != 0 {
		t.Fatal("mail sent to unknown address")
	}
	if err := k.app.RequestPasswordReset(ctx, "r@example.com"); err != nil {
		t.Fatal(err)
	}
	tok := lastToken(t, k.mailer)

	if err := k.app.ResetPassword(ctx, tok, "short"); !errors.Is(err, errFlowWeak) {
		t.Errorf("weak new password = %v, want the policy error", err)
	}
	if err := k.app.ResetPassword(ctx, tok, "brandnew1"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if got := k.store.rows[u.ID].PasswordHash; got != "h:brandnew1" {
		t.Errorf("hash = %q, want h:brandnew1", got)
	}
	if len(k.authn.loggedOut) != 1 || k.authn.loggedOut[0] != u.ID {
		t.Errorf("LogoutAll = %v, want [%s]", k.authn.loggedOut, u.ID)
	}
	if len(k.pats.revokeAllCalls) != 1 || k.pats.revokeAllCalls[0] != u.ID {
		t.Errorf("PAT revoke-all = %v, want [%s]", k.pats.revokeAllCalls, u.ID)
	}
	if err := k.app.ResetPassword(ctx, tok, "another12"); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("replayed token = %v, want ErrTokenUsed", err)
	}
}

func TestRequestPasswordReset_AsyncMail(t *testing.T) {
	t.Parallel()
	var (
		mu   sync.Mutex
		hook []string
	)
	k := newFlowKit(Config{AsyncMail: true, MailErrorHook: func(_ context.Context, op string, err error) {
		mu.Lock()
		hook = append(hook, op+": "+err.Error())
		mu.Unlock()
	}})
	ctx := context.Background()
	k.seedUser(t, "r@example.com", user.StatusActive)

	k.mailer.err = errors.New("smtp down")
	if err := k.app.RequestPasswordReset(ctx, "r@example.com"); err != nil {
		t.Fatalf("async request must not surface delivery errors: %v", err)
	}
	if err := k.app.WaitMail(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hook) != 1 || !strings.Contains(hook[0], "request password reset") ||
		!strings.Contains(hook[0], "smtp down") {
		t.Errorf("error hook = %v", hook)
	}
	if k.mailer.count() != 1 {
		t.Errorf("mail attempts = %d, want 1", k.mailer.count())
	}
}

func TestRequestPasswordReset_SyncMailSurfacesErrors(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	k.seedUser(t, "r@example.com", user.StatusActive)
	k.mailer.err = errors.New("smtp down")
	if err := k.app.RequestPasswordReset(context.Background(), "r@example.com"); err == nil {
		t.Error("inline mail failure should be returned")
	}
}

func TestEmailChangeFlow(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "old@example.com", user.StatusActive)

	if err := k.app.RequestEmailChangeFresh(
		ctx,
		freshClaims(u.ID),
		"not-an-email",
	); !errors.Is(
		err,
		user.ErrInvalidEmail,
	) {
		t.Fatalf("invalid new address = %v, want ErrInvalidEmail", err)
	}
	if k.store.rows[u.ID].PendingEmail != nil || len(k.authn.issued) != 0 || k.mailer.count() != 0 {
		t.Fatal("invalid address must not record a pending change, issue a token or send mail")
	}

	if err := k.app.RequestEmailChangeFresh(ctx, freshClaims(u.ID), "new@example.com"); err != nil {
		t.Fatal(err)
	}
	if got := k.mailer.sent[0].To[0].String(); !strings.Contains(got, "old@example.com") {
		t.Errorf("first mail to %q, want the notice to the old address", got)
	}
	if got := k.mailer.sent[1].To[0].String(); !strings.Contains(got, "new@example.com") {
		t.Errorf("second mail to %q, want the token mail to the new address", got)
	}
	if err := k.app.ConfirmEmailChange(ctx, lastToken(t, k.mailer)); err != nil {
		t.Fatalf("ConfirmEmailChange: %v", err)
	}
	row := k.store.rows[u.ID]
	if row.Email.String() != "new@example.com" || row.PendingEmail != nil {
		t.Errorf("email=%s pending=%v", row.Email, row.PendingEmail)
	}
	if len(k.authn.loggedOut) != 1 || len(k.pats.revokeAllCalls) != 1 {
		t.Errorf("credentials not revoked: sessions=%v pats=%v", k.authn.loggedOut, k.pats.revokeAllCalls)
	}
}

// TestTOTPEnable_CodeIsSingleUse pins the replay fix: the enable step must
// claim its code, so the same code cannot enable TOTP a second time inside one
// time step. It used ValidateTOTPCode, which takes no userID and cannot claim,
// leaving the enable step replayable.
func TestTOTPEnable_CodeIsSingleUse(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "replay@example.com", user.StatusActive)

	if _, err := k.app.GenerateTOTP(ctx, u.ID); err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	k.authn.totpOK = true

	if err := k.app.EnableTOTP(ctx, u.ID, "123456"); err != nil {
		t.Fatalf("first EnableTOTP: %v", err)
	}

	// Put the user back into the not-yet-enabled state so a replayed code would
	// otherwise be rejected only by the ErrTOTPAlreadyEnabled check, and the
	// claim is what has to reject it.
	row := k.store.rows[u.ID]
	row.TOTPEnabled = false
	k.store.rows[u.ID] = row

	err := k.app.EnableTOTP(ctx, u.ID, "123456")
	if !errors.Is(err, auth.ErrTOTPInvalid) {
		t.Errorf("replayed code = %v, want ErrTOTPInvalid (the code was not claimed)", err)
	}
}

func TestAdminDeleteUser_RevokesPATs(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	u := k.seedUser(t, "d@example.com", user.StatusActive)
	if err := k.app.AdminDeleteUser(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
	if len(k.authn.loggedOut) != 1 || len(k.pats.revokeAllCalls) != 1 {
		t.Errorf("sessions=%v pats=%v, want both revoked", k.authn.loggedOut, k.pats.revokeAllCalls)
	}
}

func TestTOTPEnableDisable(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "t@example.com", user.StatusActive)

	if err := k.app.EnableTOTP(ctx, u.ID, "123456"); !errors.Is(err, auth.ErrTOTPNotEnabled) {
		t.Errorf("enable before generate = %v, want ErrTOTPNotEnabled", err)
	}
	setup, err := k.app.GenerateTOTP(ctx, u.ID)
	if err != nil || setup.Secret != "SECRET" || !k.authn.backupStored {
		t.Fatalf("GenerateTOTP = %+v, %v", setup, err)
	}
	if err := k.app.EnableTOTP(ctx, u.ID, "000000"); !errors.Is(err, auth.ErrTOTPInvalid) {
		t.Errorf("wrong code = %v, want ErrTOTPInvalid", err)
	}
	k.authn.totpOK = true
	if err := k.app.EnableTOTP(ctx, u.ID, "123456"); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}
	if on, _ := k.app.GetTwoFAStatus(ctx, u.ID); !on {
		t.Error("2FA not reported enabled")
	}
	if _, err := k.app.GenerateTOTP(ctx, u.ID); !errors.Is(err, auth.ErrTOTPAlreadyEnabled) {
		t.Errorf("regenerate while enabled = %v, want ErrTOTPAlreadyEnabled", err)
	}
	if err := k.app.DisableTOTPFresh(ctx, freshClaims(u.ID)); err != nil {
		t.Fatalf("DisableTOTPFresh: %v", err)
	}
	row := k.store.rows[u.ID]
	if row.TOTPEnabled || row.TOTPSecret != "" || !k.authn.backupDeleted {
		t.Errorf("after disable: %+v backupDeleted=%v", row, k.authn.backupDeleted)
	}
	if err := k.app.DisableTOTPFresh(ctx, freshClaims(u.ID)); !errors.Is(err, auth.ErrTOTPNotEnabled) {
		t.Errorf("disable twice = %v, want ErrTOTPNotEnabled", err)
	}
}

func TestEnsureAdmin_CreatesThenIsIdempotent(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	for range 2 {
		if err := k.app.EnsureAdmin(ctx, "root@example.com", "password1"); err != nil {
			t.Fatalf("EnsureAdmin: %v", err)
		}
	}
	u, err := k.store.FindByEmail(ctx, "root@example.com")
	if err != nil || u.Status != user.StatusActive {
		t.Fatalf("admin user = %+v, %v", u, err)
	}
	roles, _ := k.roles.ListRolesForUser(ctx, u.ID)
	if len(roles) != 1 || roles[0].Code != string(auth.RoleCodeAdmin) {
		t.Errorf("roles = %+v, want exactly the admin role", roles)
	}
	if len(k.roles.roles) != 1 {
		t.Errorf("roles created = %d, want 1", len(k.roles.roles))
	}
}

func TestEnsureAdmin_ExistingUserGetsRoleAssigned(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "root@example.com", user.StatusPending) // crashed half-way through a previous boot

	if err := k.app.EnsureAdmin(ctx, "root@example.com", "password1"); err != nil {
		t.Fatalf("EnsureAdmin: %v", err)
	}
	if got := k.store.rows[u.ID]; got.Status != user.StatusActive || got.PasswordHash != "h:password1" {
		t.Errorf("user = %+v, want verified with the original password left alone", got)
	}
	roles, _ := k.roles.ListRolesForUser(ctx, u.ID)
	if len(roles) != 1 {
		t.Fatalf("roles = %+v, want the admin role assigned", roles)
	}
	if len(k.authn.invalidated) != 1 {
		t.Errorf("perm cache invalidations = %v, want 1", k.authn.invalidated)
	}
	// Third call changes nothing.
	if err := k.app.EnsureAdmin(ctx, "root@example.com", "password1"); err != nil || len(k.authn.invalidated) != 1 {
		t.Errorf("idempotent re-run: err=%v invalidated=%v", err, k.authn.invalidated)
	}
}

func TestRBAC_AssignRemoveInvalidateCache(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	ctx := context.Background()
	u := k.seedUser(t, "u@example.com", user.StatusActive)
	role, err := k.app.CreateRole(ctx, "editor", "Editor", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.app.CreateRole(ctx, "editor", "Again", nil); !errors.Is(err, auth.ErrRoleCodeTaken) {
		t.Errorf("duplicate code = %v, want ErrRoleCodeTaken", err)
	}
	if err := k.app.AssignRoleToUser(ctx, u.ID, role.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if roles, _ := k.app.ListUserRoles(ctx, u.ID); len(roles) != 1 {
		t.Errorf("roles = %v", roles)
	}
	if err := k.app.RemoveRoleFromUser(ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	if len(k.authn.invalidated) != 2 {
		t.Errorf("cache invalidations = %v, want 2", k.authn.invalidated)
	}
}

func TestProtectLastAdmin(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, protect bool) (*flowKit, user.User, user.User, auth.Role) {
		t.Helper()
		k := newFlowKit(Config{ProtectLastAdmin: protect})
		ctx := context.Background()
		a1 := k.seedUser(t, "a1@example.com", user.StatusActive)
		a2 := k.seedUser(t, "a2@example.com", user.StatusActive)
		role, err := k.app.CreateRole(ctx, string(auth.RoleCodeAdmin), "Admin", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range []user.User{a1, a2} {
			if err := k.app.AssignRoleToUser(ctx, u.ID, role.ID, u.ID); err != nil {
				t.Fatal(err)
			}
		}
		return k, a1, a2, role
	}
	ctx := context.Background()

	t.Run("removal allowed while another admin remains, refused for the last", func(t *testing.T) {
		t.Parallel()
		k, a1, a2, role := setup(t, true)
		if err := k.app.RemoveRoleFromUser(ctx, a1.ID, role.ID); err != nil {
			t.Fatalf("first removal: %v", err)
		}
		if err := k.app.RemoveRoleFromUser(ctx, a2.ID, role.ID); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("last removal = %v, want ErrLastAdmin", err)
		}
		if ok, _ := k.app.userHoldsRole(ctx, a2.ID, role.ID); !ok {
			t.Error("last admin lost the role")
		}
	})
	t.Run("suspended admins do not count", func(t *testing.T) {
		t.Parallel()
		k, a1, a2, role := setup(t, true)
		row := k.store.rows[a1.ID]
		row.Status = user.StatusSuspended
		k.store.rows[a1.ID] = row
		if err := k.app.RemoveRoleFromUser(ctx, a2.ID, role.ID); !errors.Is(err, ErrLastAdmin) {
			t.Errorf("removal = %v, want ErrLastAdmin", err)
		}
	})
	t.Run("deleting the admin role with members is refused", func(t *testing.T) {
		t.Parallel()
		k, _, _, role := setup(t, true)
		if err := k.app.DeleteRole(ctx, role.ID, "x"); !errors.Is(err, ErrLastAdmin) {
			t.Errorf("DeleteRole = %v, want ErrLastAdmin", err)
		}
	})
	t.Run("other roles are unaffected", func(t *testing.T) {
		t.Parallel()
		k, a1, _, _ := setup(t, true)
		editor, _ := k.app.CreateRole(ctx, "editor", "Editor", nil)
		_ = k.app.AssignRoleToUser(ctx, a1.ID, editor.ID, "x")
		if err := k.app.RemoveRoleFromUser(ctx, a1.ID, editor.ID); err != nil {
			t.Errorf("remove editor: %v", err)
		}
		if err := k.app.DeleteRole(ctx, editor.ID, "x"); err != nil {
			t.Errorf("delete editor: %v", err)
		}
	})
	t.Run("off by default", func(t *testing.T) {
		t.Parallel()
		k, a1, a2, role := setup(t, false)
		for _, u := range []user.User{a1, a2} {
			if err := k.app.RemoveRoleFromUser(ctx, u.ID, role.ID); err != nil {
				t.Errorf("unprotected removal: %v", err)
			}
		}
		if err := k.app.DeleteRole(ctx, role.ID, "x"); err != nil {
			t.Errorf("unprotected delete: %v", err)
		}
	})
}

func TestProtectLastAdmin_UsesRoleMemberCounter(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{ProtectLastAdmin: true})
	cu := &countingUsers{Service: k.users, members: k.roles.members}
	k.app.users = cu
	ctx := context.Background()
	a := k.seedUser(t, "a@example.com", user.StatusActive)
	role, _ := k.app.CreateRole(ctx, string(auth.RoleCodeAdmin), "Admin", nil)
	_ = k.app.AssignRoleToUser(ctx, a.ID, role.ID, a.ID)
	if err := k.app.RemoveRoleFromUser(ctx, a.ID, role.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("err = %v, want ErrLastAdmin", err)
	}
	if cu.calls != 1 {
		t.Errorf("counter calls = %d, want 1", cu.calls)
	}
}

func (s *swapUsers) SwapPasswordHash(ctx context.Context, id, expected, hash string) error {
	s.swaps = append(s.swaps, expected+"->"+hash)
	return s.Service.SwapPasswordHash(ctx, id, expected, hash) //nolint:wrapcheck // test double
}

func (s *swapUsers) SetPasswordHash(ctx context.Context, id, hash string) error {
	s.plain = append(s.plain, hash)
	return s.Service.SetPasswordHash(ctx, id, hash) //nolint:wrapcheck // test double
}

func (rehashAuthn) NeedsRehash(string) bool {
	return true
}

func (rehashAuthn) Authenticate(context.Context, string, string, auth.DeviceInfo) (auth.Result, error) {
	return auth.Result{}, nil
}

func TestLogin_RehashIsCompareAndSwap(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	u := k.seedUser(t, "l@example.com", user.StatusActive)
	su := &swapUsers{Service: k.users}
	k.app.users = su
	k.app.authn = rehashAuthn{k.authn}

	if _, err := k.app.Login(context.Background(), "l@example.com", "password1", auth.DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
	if len(su.swaps) != 1 || su.swaps[0] != "h:password1->h:password1" || len(su.plain) != 0 {
		t.Errorf("swaps=%v plain=%v, want one compare-and-swap and no blind write", su.swaps, su.plain)
	}

	// A password changed between verification and rehash must win.
	row := k.store.rows[u.ID]
	row.PasswordHash = "h:changed"
	k.store.rows[u.ID] = row
	loaded, err := k.app.users.GetByEmail(context.Background(), "l@example.com")
	if err != nil {
		t.Fatal(err)
	}
	k.app.rehashPassword(context.Background(), loaded, "password1")
	if got := k.store.rows[u.ID].PasswordHash; got != "h:changed" {
		t.Errorf("hash = %q, want the concurrent change kept", got)
	}
}

func TestCreatePAT_MaxTTL(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{PATMaxTTL: 24 * time.Hour})
	u := k.seedUser(t, "p@example.com", user.StatusActive)
	ctx := context.Background()
	within := time.Now().Add(time.Hour)
	beyond := time.Now().Add(48 * time.Hour)

	if _, err := k.app.CreatePAT(ctx, u.ID, "ok", &within); err != nil {
		t.Errorf("within cap: %v", err)
	}
	for name, exp := range map[string]*time.Time{"beyond": &beyond, "never": nil} {
		_, err := k.app.CreatePAT(ctx, u.ID, name, exp)
		if !errors.Is(err, ErrPATTTLExceeded) || !errors.Is(err, pat.ErrInvalidExpiry) {
			t.Errorf("%s: err = %v, want ErrPATTTLExceeded wrapping pat.ErrInvalidExpiry", name, err)
		}
	}

	unlimited := newFlowKit(Config{})
	u2 := unlimited.seedUser(t, "q@example.com", user.StatusActive)
	if _, err := unlimited.app.CreatePAT(ctx, u2.ID, "forever", nil); err != nil {
		t.Errorf("zero cap must stay unlimited: %v", err)
	}
}

func TestLinkEmailComposer_EscapesAndDefaults(t *testing.T) {
	t.Parallel()
	to, _ := email.NewAddress("u@example.com", "")
	c := LinkEmailComposer{BaseURL: "https://app.example.com/"}

	msg := c.VerifyEmail(to, `a b&c="d"<x>`)
	start := strings.Index(msg.Text, "https://")
	if start < 0 {
		t.Fatalf("no link in %q", msg.Text)
	}
	link := msg.Text[start:]
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "app.example.com" || u.Path != DefaultVerifyPath {
		t.Errorf("link %q: want default verify path on the base host", link)
	}
	if got := u.Query().Get("token"); got != `a b&c="d"<x>` {
		t.Errorf("token round-trip = %q", got)
	}
	if strings.Contains(msg.HTML, `"d"`) || strings.Contains(msg.HTML, "<x>") ||
		!strings.Contains(msg.HTML, `href="https://`) {
		t.Errorf("HTML not escaped: %s", msg.HTML)
	}

	if got := c.PasswordReset(to, "t").Text; !strings.Contains(got, DefaultResetPath+"?token=t") {
		t.Errorf("reset default path missing: %q", got)
	}
	if got := c.EmailChange(to, "t").Text; !strings.Contains(got, DefaultEmailChangePath+"?token=t") {
		t.Errorf("email-change default path missing: %q", got)
	}
	custom := LinkEmailComposer{BaseURL: "https://x.test", VerifyPath: "verify?lang=es", TokenParam: "t"}
	if got := custom.VerifyEmail(to, "z").Text; !strings.Contains(got, "https://x.test/verify?lang=es&t=z") {
		t.Errorf("custom path/param = %q", got)
	}
}

// newFlowDeps returns a complete Deps over the flow kit's fakes.
func newFlowDeps(k *flowKit) Deps {
	return Deps{
		Users: k.users, Store: fullAuthStore{}, PermCache: nilPermCache{}, PreAuth: nilPreAuth{},
		Issuer: nilIssuer{}, Hasher: nilHasher{}, Limiter: nilLimiter{}, TOTP: nilTOTP{},
		WebAuthn: nilWebAuthn{}, Mailer: k.mailer,
	}
}

func TestNew_RequiresEveryDependency(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	full := newFlowDeps(k)

	a, err := New(full)
	if err != nil || a == nil {
		t.Fatalf("New(full) = %v, %v", a, err)
	}
	if a.cfg.AdminRole != DefaultAdminRole {
		t.Error("defaults not applied")
	}

	for name, mutate := range map[string]func(*Deps){
		"Users": func(d *Deps) { d.Users = nil }, "Store": func(d *Deps) { d.Store = nil },
		"PermCache": func(d *Deps) { d.PermCache = nil }, "PreAuth": func(d *Deps) { d.PreAuth = nil },
		"Issuer": func(d *Deps) { d.Issuer = nil }, "Hasher": func(d *Deps) { d.Hasher = nil },
		"Limiter": func(d *Deps) { d.Limiter = nil }, "TOTP": func(d *Deps) { d.TOTP = nil },
		"WebAuthn": func(d *Deps) { d.WebAuthn = nil }, "Mailer": func(d *Deps) { d.Mailer = nil },
	} {
		d := full
		mutate(&d)
		got, err := New(d)
		if got != nil || !errors.Is(err, ErrMissingDependency) || !strings.Contains(err.Error(), "Deps."+name) {
			t.Errorf("%s nil: app=%v err=%v", name, got, err)
		}
	}
}

func TestNew_AppliesOptionsAndIgnoresNil(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	d := newFlowDeps(k)

	app, err := New(d, nil, With(func(c *Config) {
		c.EmailVerifyTTL = 11 * time.Minute
		c.AdminRole = "owner"
	}))
	if err != nil || app == nil {
		t.Fatalf("New with options = %v, %v", app, err)
	}
	if app.cfg.EmailVerifyTTL != 11*time.Minute || app.cfg.AdminRole != "owner" {
		t.Errorf("options not applied: TTL=%v role=%q", app.cfg.EmailVerifyTTL, app.cfg.AdminRole)
	}
	if d.Config.EmailVerifyTTL != 0 {
		t.Error("an option mutated the caller's Deps")
	}
}

func TestSignInMethods_DelegatesToTheViewAndReportsUnsupported(t *testing.T) {
	t.Parallel()

	want := auth.SignInMethods{Password: true, Passkeys: 2, Providers: []string{"github"}}
	app := &Service{authn: viewingAuthn{methods: want}}
	got, err := app.SignInMethods(context.Background(), "u")
	if err != nil || got.Password != want.Password || got.Passkeys != want.Passkeys ||
		!slices.Equal(got.Providers, want.Providers) {
		t.Fatalf("SignInMethods = %+v, %v; want %+v", got, err, want)
	}

	boom := errors.New("view failed")
	app = &Service{authn: viewingAuthn{err: boom}}
	if _, err = app.SignInMethods(context.Background(), "u"); !errors.Is(err, boom) {
		t.Errorf("view error = %v, want it propagated", err)
	}

	k := newFlowKit(Config{})
	if _, err = k.app.SignInMethods(context.Background(), "u"); !errors.Is(err, auth.ErrUnsupported) {
		t.Errorf("authenticator without the view = %v, want auth.ErrUnsupported", err)
	}
}

func TestGenerateTOTPStoresTheSealedFormNotThePlainSecret(t *testing.T) {
	t.Parallel()
	k := newFlowKit(Config{})
	k.authn.sealedSecret = "enc:v1:ciphertext"
	ctx := context.Background()
	u := k.seedUser(t, "sealed@example.com", user.StatusActive)

	setup, err := k.app.GenerateTOTP(ctx, u.ID)
	if err != nil || setup.Secret != "SECRET" {
		t.Fatalf("GenerateTOTP = %+v, %v; the caller still gets the plain secret for the QR code", setup, err)
	}
	stored, err := k.app.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if stored.TOTPSecret != "enc:v1:ciphertext" {
		t.Errorf("stored secret = %q, want the sealed form", stored.TOTPSecret)
	}
}

func (u *countingUsers) CountUsersWithRole(_ context.Context, roleID string) (int, error) {
	u.calls++
	n := 0
	for _, m := range u.members {
		if m[roleID] {
			n++
		}
	}

	return n, nil
}
