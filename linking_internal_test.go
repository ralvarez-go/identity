package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

// failingAccounts is an AccountStore whose list and delete can fail.
type failingAccounts struct {
	auth.AccountStore
	listErr   error
	deleteErr error
	list      []auth.Account
	deleted   []string
}

func (f *failingAccounts) ListAccountsByUser(context.Context, string) ([]auth.Account, error) {
	return f.list, f.listErr
}

func (f *failingAccounts) DeleteAccount(_ context.Context, _, id string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, id)

	return nil
}

func TestEraseAccount_StopsBeforeTheUserWhenTheLinksCannotBeRemoved(t *testing.T) {
	t.Parallel()
	boom := errors.New("store down")
	for name, accounts := range map[string]*failingAccounts{
		"list fails":   {listErr: boom},
		"delete fails": {list: []auth.Account{{ID: "a1"}}, deleteErr: boom},
	} {
		// acctUsers has no Delete: reaching it would panic, so the test also
		// proves the user is not deleted.
		svc := &Service{
			users:    &acctUsers{u: user.User{ID: "u1"}},
			authn:    &acctAuthn{},
			accounts: accounts,
		}
		err := svc.eraseAccount(context.Background(), user.User{ID: "u1"}, "app: test", false)
		if !errors.Is(err, boom) {
			t.Errorf("%s: err = %v, want the store's error", name, err)
		}
	}
}

func TestRemoveLinkedAccounts_ToleratesAnAccountAlreadyGone(t *testing.T) {
	t.Parallel()
	accounts := &failingAccounts{list: []auth.Account{{ID: "a1"}, {ID: "a2"}}, deleteErr: auth.ErrAccountNotFound}
	svc := &Service{accounts: accounts}

	if err := svc.removeLinkedAccounts(context.Background(), "u1"); err != nil {
		t.Errorf("err = %v, want nil: an account that is already gone is not a failure", err)
	}

	accounts.deleteErr = nil
	if err := svc.removeLinkedAccounts(context.Background(), "u1"); err != nil || len(accounts.deleted) != 2 {
		t.Errorf("deleted %v, err %v; want both accounts deleted", accounts.deleted, err)
	}
	if err := (&Service{}).removeLinkedAccounts(context.Background(), "u1"); err != nil {
		t.Errorf("no store: %v", err)
	}
}
