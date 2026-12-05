package identity

import (
	"context"
	"errors"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

// acctUsers is an in-memory user.UserService for the account/login paths.
type acctUsers struct {
	user.Accounts
	getErr    error
	setHashes []string
	u         user.User
}

// acctAuthn records the session-revocation and rehash calls App makes.
type acctAuthn struct {
	auth.Authenticator
	hashErr      error
	logoutAll    []string
	logoutOthers [][2]string
	needsRehash  bool
}

func (f *acctUsers) GetByID(context.Context, string) (user.User, error) {
	return f.u, f.getErr
}

func (f *acctUsers) GetByEmail(context.Context, string) (user.User, error) {
	return f.u, f.getErr
}

func (f *acctUsers) SetPasswordHash(_ context.Context, _, hash string) error {
	f.setHashes = append(f.setHashes, hash)
	return nil
}

func (f *acctAuthn) VerifyPasswordThrottled(_ context.Context, _, plain, hash string) error {
	return f.VerifyPassword(plain, hash)
}

func (f *acctAuthn) VerifyPassword(string, string) error {
	return nil
}

func (f *acctAuthn) ValidatePasswordPolicy(string) error {
	return nil
}

func (f *acctAuthn) HashPassword(plain string) (string, error) {
	return "hashed:" + plain, f.hashErr
}

func (f *acctAuthn) NeedsRehash(string) bool {
	return f.needsRehash
}

func (f *acctAuthn) LogoutAll(_ context.Context, userID string) error {
	f.logoutAll = append(f.logoutAll, userID)
	return nil
}

func (f *acctAuthn) LogoutOthers(_ context.Context, userID, raw string) error {
	f.logoutOthers = append(f.logoutOthers, [2]string{userID, raw})
	return nil
}

func (f *acctAuthn) Authenticate(context.Context, string, string, auth.DeviceInfo) (auth.Result, error) {
	return auth.Result{}, nil
}

func TestChangePassword_KeepsCurrentSessionAndRevokesPATs(t *testing.T) {
	t.Parallel()
	users := &acctUsers{u: user.User{ID: ownerID, PasswordHash: "old"}}
	authn := &acctAuthn{}
	pats := newFakePATs()
	a := &Service{users: users, authn: authn, cfg: Config{PATs: pats}}

	if err := a.ChangePassword(context.Background(), ownerID, "cur", "new", "raw-refresh"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if len(authn.logoutOthers) != 1 || authn.logoutOthers[0] != [2]string{ownerID, "raw-refresh"} {
		t.Errorf("LogoutOthers calls = %v, want one for the caller's raw refresh token", authn.logoutOthers)
	}
	if len(authn.logoutAll) != 0 {
		t.Errorf("LogoutAll called %v, want the current session kept", authn.logoutAll)
	}
	if len(pats.revokeAllCalls) != 1 || pats.revokeAllCalls[0] != ownerID {
		t.Errorf("PAT revoke-all calls = %v, want one for %s", pats.revokeAllCalls, ownerID)
	}
	if len(users.setHashes) != 1 || users.setHashes[0] != "hashed:new" {
		t.Errorf("stored hashes = %v, want [hashed:new]", users.setHashes)
	}
}

func TestLogin_RehashesStaleHash(t *testing.T) {
	t.Parallel()
	users := &acctUsers{u: user.User{ID: ownerID, PasswordHash: "stale"}}
	a := &Service{users: users, authn: &acctAuthn{needsRehash: true}}

	if _, err := a.Login(context.Background(), "a@example.com", "pw", auth.DeviceInfo{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if len(users.setHashes) != 1 || users.setHashes[0] != "hashed:pw" {
		t.Errorf("stored hashes = %v, want [hashed:pw]", users.setHashes)
	}
}

func TestLogin_SkipsRehashWhenCurrent(t *testing.T) {
	t.Parallel()
	users := &acctUsers{u: user.User{ID: ownerID, PasswordHash: "fresh"}}
	a := &Service{users: users, authn: &acctAuthn{}}

	if _, err := a.Login(context.Background(), "a@example.com", "pw", auth.DeviceInfo{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if len(users.setHashes) != 0 {
		t.Errorf("stored hashes = %v, want none", users.setHashes)
	}
}

func TestLogin_RehashFailureDoesNotFailLogin(t *testing.T) {
	t.Parallel()
	users := &acctUsers{u: user.User{ID: ownerID, PasswordHash: "stale"}}
	a := &Service{users: users, authn: &acctAuthn{needsRehash: true, hashErr: errors.New("boom")}}

	if _, err := a.Login(context.Background(), "a@example.com", "pw", auth.DeviceInfo{}); err != nil {
		t.Errorf("Login = %v, want success despite rehash failure", err)
	}
}
