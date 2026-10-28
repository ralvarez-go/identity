package user_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/user"
)

// memStore is a map-backed user.UserStore. Unused read/query methods are
// satisfied by the embedded nil interface and never called.
type memStore struct {
	user.Store
	rows    map[string]user.User
	updates int
}

// fieldStore adds user.FieldUpdater on top of memStore and records the calls.
type fieldStore struct {
	*memStore
	calls []string
}

// deleteStore adds user.DeleteFieldUpdater on top of memStore.
type deleteStore struct {
	*memStore
	setDeleted int
}

// racingStore flips the stored status between the service's read and write.
type racingStore struct{ *fieldStore }

func newMemStore(us ...user.User) *memStore {
	m := &memStore{rows: map[string]user.User{}}
	for _, u := range us {
		m.rows[u.ID] = u
	}
	return m
}

func (m *memStore) FindByID(_ context.Context, id string) (user.User, error) {
	u, ok := m.rows[id]
	if !ok || u.DeletedAt != nil {
		return user.User{}, user.ErrNotFound
	}
	return u, nil
}

func (m *memStore) Update(_ context.Context, u user.User) error {
	m.updates++
	m.rows[u.ID] = u
	return nil
}

func (f *fieldStore) SetPasswordHash(_ context.Context, id, hash string, _ time.Time) error {
	f.calls = append(f.calls, "SetPasswordHash")
	u := f.rows[id]
	u.PasswordHash = hash
	f.rows[id] = u
	return nil
}

func (f *fieldStore) SwapPasswordHash(_ context.Context, id, expected, hash string, _ time.Time) error {
	f.calls = append(f.calls, "SwapPasswordHash")
	u := f.rows[id]
	if u.PasswordHash != expected {
		return user.ErrStateConflict
	}
	u.PasswordHash = hash
	f.rows[id] = u
	return nil
}

func (f *fieldStore) SetName(_ context.Context, id, name string, _ time.Time) error {
	f.calls = append(f.calls, "SetName")
	u := f.rows[id]
	u.Name = name
	f.rows[id] = u
	return nil
}

func (f *fieldStore) SetStatus(_ context.Context, id string, from, to user.Status, _ time.Time) error {
	f.calls = append(f.calls, "SetStatus")
	u := f.rows[id]
	if u.Status != from {
		return user.ErrStateConflict
	}
	u.Status = to
	f.rows[id] = u
	return nil
}

func (f *fieldStore) SetTOTPSecret(_ context.Context, id, secret string, _ time.Time) error {
	f.calls = append(f.calls, "SetTOTPSecret")
	u := f.rows[id]
	u.TOTPSecret = secret
	f.rows[id] = u
	return nil
}

func (f *fieldStore) EnableTOTP(_ context.Context, id string, _ time.Time) error {
	f.calls = append(f.calls, "EnableTOTP")
	u := f.rows[id]
	u.TOTPEnabled = true
	f.rows[id] = u
	return nil
}

func (f *fieldStore) ClearTOTP(_ context.Context, id string, _ time.Time) error {
	f.calls = append(f.calls, "ClearTOTP")
	u := f.rows[id]
	u.TOTPSecret, u.TOTPEnabled = "", false
	f.rows[id] = u
	return nil
}

func (f *fieldStore) SetPendingEmail(_ context.Context, id, pending string, _ time.Time) error {
	f.calls = append(f.calls, "SetPendingEmail")
	u := f.rows[id]
	u.PendingEmail = &pending
	f.rows[id] = u
	return nil
}

func (f *fieldStore) ConfirmPendingEmail(_ context.Context, id string, _ time.Time) error {
	f.calls = append(f.calls, "ConfirmPendingEmail")
	u := f.rows[id]
	em, _ := user.NewEmail(*u.PendingEmail)
	u.Email, u.PendingEmail = em, nil
	f.rows[id] = u
	return nil
}

func mustEmail(t *testing.T, s string) user.Email {
	t.Helper()
	em, err := user.NewEmail(s)
	if err != nil {
		t.Fatal(err)
	}
	return em
}

func TestService_MarkVerified_StateMachine(t *testing.T) {
	t.Parallel()
	cases := []struct {
		from    user.Status
		wantErr error
		want    user.Status
	}{
		{user.StatusPending, nil, user.StatusActive},
		{user.StatusActive, user.ErrInvalidTransition, user.StatusActive},
		{user.StatusSuspended, user.ErrInvalidTransition, user.StatusSuspended},
	}
	for _, tc := range cases {
		t.Run(string(tc.from), func(t *testing.T) {
			t.Parallel()
			st := newMemStore(user.User{ID: "u1", Status: tc.from})
			err := user.NewService(st).MarkVerified(context.Background(), "u1")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if got := st.rows["u1"].Status; got != tc.want {
				t.Errorf("status = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestService_Lifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc := user.NewService(newMemStore(user.User{ID: "u1", Status: user.StatusPending}))
	if err := svc.Suspend(ctx, "u1"); !errors.Is(err, user.ErrInvalidTransition) {
		t.Errorf("suspend pending = %v, want ErrInvalidTransition", err)
	}
	if err := svc.MarkVerified(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Suspend(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Reactivate(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Suspend(ctx, "u1"); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("suspend deleted = %v, want ErrNotFound", err)
	}
}

func TestService_ConfirmEmailChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("nil pending", func(t *testing.T) {
		t.Parallel()
		st := newMemStore(user.User{ID: "u1", Status: user.StatusActive, Email: mustEmail(t, "a@example.com")})
		err := user.NewService(st).ConfirmEmailChange(ctx, "u1")
		if !errors.Is(err, user.ErrNoPendingEmail) {
			t.Errorf("err = %v, want ErrNoPendingEmail", err)
		}
		if st.updates != 0 {
			t.Errorf("store updated %d times, want 0", st.updates)
		}
	})
	t.Run("swap", func(t *testing.T) {
		t.Parallel()
		svc := user.NewService(
			newMemStore(user.User{ID: "u1", Status: user.StatusActive, Email: mustEmail(t, "a@example.com")}),
		)
		if err := svc.RequestEmailChange(ctx, "u1", "b@example.com"); err != nil {
			t.Fatal(err)
		}
		if err := svc.ConfirmEmailChange(ctx, "u1"); err != nil {
			t.Fatal(err)
		}
		u, _ := svc.GetByID(ctx, "u1")
		if u.Email.String() != "b@example.com" || u.PendingEmail != nil {
			t.Errorf("email=%s pending=%v", u.Email, u.PendingEmail)
		}
	})
	t.Run("malformed pending", func(t *testing.T) {
		t.Parallel()
		bad := "not-an-email"
		st := newMemStore(user.User{ID: "u1", Status: user.StatusActive, PendingEmail: &bad})
		if err := user.NewService(st).ConfirmEmailChange(ctx, "u1"); !errors.Is(err, user.ErrInvalidEmail) {
			t.Errorf("err = %v, want ErrInvalidEmail", err)
		}
	})
}

func TestService_TOTP_FallbackAndFieldUpdater(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	run := func(t *testing.T, svc *user.Service, st *memStore) {
		t.Helper()
		if err := svc.SetTOTPSecret(ctx, "u1", "S"); err != nil {
			t.Fatal(err)
		}
		if err := svc.EnableTOTP(ctx, "u1"); err != nil {
			t.Fatal(err)
		}
		if u := st.rows["u1"]; u.TOTPSecret != "S" || !u.TOTPEnabled {
			t.Fatalf("after enable: %+v", u)
		}
		if err := svc.ClearTOTP(ctx, "u1"); err != nil {
			t.Fatal(err)
		}
		if u := st.rows["u1"]; u.TOTPSecret != "" || u.TOTPEnabled {
			t.Fatalf("after clear: %+v", u)
		}
	}
	t.Run("fallback uses Update", func(t *testing.T) {
		t.Parallel()
		st := newMemStore(user.User{ID: "u1", Status: user.StatusActive})
		run(t, user.NewService(st), st)
		if st.updates != 3 {
			t.Errorf("updates = %d, want 3", st.updates)
		}
	})
	t.Run("FieldUpdater avoids Update", func(t *testing.T) {
		t.Parallel()
		fs := &fieldStore{memStore: newMemStore(user.User{ID: "u1", Status: user.StatusActive})}
		run(t, user.NewService(fs), fs.memStore)
		if fs.updates != 0 {
			t.Errorf("full Update called %d times, want 0", fs.updates)
		}
		if len(fs.calls) != 3 {
			t.Errorf("targeted calls = %v", fs.calls)
		}
	})
}

// A password write through FieldUpdater must not clobber a status change that
// landed after the caller read the user: the targeted write touches the hash only.
func TestService_SetPasswordHash_DoesNotOverwriteStatus(t *testing.T) {
	t.Parallel()
	fs := &fieldStore{memStore: newMemStore(user.User{ID: "u1", Status: user.StatusActive})}
	svc := user.NewService(fs)
	ctx := context.Background()
	if err := svc.Suspend(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetPasswordHash(ctx, "u1", "h"); err != nil {
		t.Fatal(err)
	}
	if u := fs.rows["u1"]; u.Status != user.StatusSuspended || u.PasswordHash != "h" {
		t.Errorf("row = %+v, want suspended with new hash", u)
	}
}

func TestService_SuspendConflictSurfaces(t *testing.T) {
	t.Parallel()
	fs := &fieldStore{memStore: newMemStore(user.User{ID: "u1", Status: user.StatusActive})}
	racy := &racingStore{fieldStore: fs}
	err := user.NewService(racy).Suspend(context.Background(), "u1")
	if !errors.Is(err, user.ErrStateConflict) {
		t.Errorf("err = %v, want ErrStateConflict", err)
	}
}

func (r *racingStore) FindByID(ctx context.Context, id string) (user.User, error) {
	u, err := r.fieldStore.FindByID(ctx, id)
	stale := r.rows[id]
	stale.Status = user.StatusSuspended
	r.rows[id] = stale
	return u, err
}

func TestService_Reactivate_RejectsPending(t *testing.T) {
	t.Parallel()
	svc := user.NewService(newMemStore(user.User{ID: "u1", Status: user.StatusPending}))
	if err := svc.Reactivate(context.Background(), "u1"); !errors.Is(err, user.ErrInvalidTransition) {
		t.Errorf("reactivate pending = %v, want ErrInvalidTransition", err)
	}
}

func TestService_SwapPasswordHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, mk := range map[string]func() (user.Store, *memStore){
		"fallback": func() (user.Store, *memStore) {
			m := newMemStore(user.User{ID: "u1", Status: user.StatusActive, PasswordHash: "old"})
			return m, m
		},
		"field updater": func() (user.Store, *memStore) {
			f := &fieldStore{memStore: newMemStore(user.User{ID: "u1", Status: user.StatusActive, PasswordHash: "old"})}
			return f, f.memStore
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, m := mk()
			svc := user.NewService(st)
			if err := svc.SwapPasswordHash(ctx, "u1", "stale", "x"); !errors.Is(err, user.ErrStateConflict) {
				t.Errorf("stale swap = %v, want ErrStateConflict", err)
			}
			if err := svc.SwapPasswordHash(ctx, "u1", "old", "new"); err != nil {
				t.Fatalf("swap: %v", err)
			}
			if got := m.rows["u1"].PasswordHash; got != "new" {
				t.Errorf("hash = %q, want new", got)
			}
		})
	}
}

func (d *deleteStore) SetDeleted(_ context.Context, id string, now time.Time) error {
	d.setDeleted++
	u, ok := d.rows[id]
	if !ok || u.DeletedAt != nil {
		return user.ErrNotFound
	}
	u.Status, u.DeletedAt = user.StatusDeleted, &now
	d.rows[id] = u
	return nil
}

func TestService_Delete_FromPending(t *testing.T) {
	t.Parallel()
	st := newMemStore(user.User{ID: "u1", Status: user.StatusPending, Email: mustEmail(t, "a@example.com")})
	if err := user.NewService(st).Delete(context.Background(), "u1"); err != nil {
		t.Fatalf("Delete pending: %v", err)
	}
	got := st.rows["u1"]
	if got.Status != user.StatusDeleted || got.DeletedAt == nil || !got.Email.IsZero() {
		t.Errorf("row = %+v, want deleted and scrubbed", got)
	}
}

func TestService_Delete_UsesTargetedWrite(t *testing.T) {
	t.Parallel()
	st := &deleteStore{memStore: newMemStore(user.User{ID: "u1", Status: user.StatusActive})}
	ctx := context.Background()
	if err := user.NewService(st).Delete(ctx, "u1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if st.setDeleted != 1 || st.updates != 0 {
		t.Errorf("SetDeleted=%d Update=%d, want 1 and 0 (no whole-row write)", st.setDeleted, st.updates)
	}
	if err := user.NewService(st).Delete(ctx, "u1"); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("second Delete = %v, want ErrNotFound", err)
	}
}

func TestSuspension_Validate(t *testing.T) {
	t.Parallel()
	now := time.Now()
	soon, past := now.Add(time.Hour), now.Add(-time.Hour)
	for name, tc := range map[string]struct { //nolint:govet // literal order (input, want) reads better than the packed order
		s    user.Suspension
		want error
	}{
		"open-ended":      {user.Suspension{Reason: "x"}, nil},
		"future end":      {user.Suspension{Until: &soon}, nil},
		"past end":        {user.Suspension{Until: &past}, user.ErrInvalidSuspension},
		"end is now":      {user.Suspension{Until: &now}, user.ErrInvalidSuspension},
		"long reason":     {user.Suspension{Reason: string(make([]byte, user.MaxSuspensionReasonLen+1))}, user.ErrInvalidSuspension},
		"reason at limit": {user.Suspension{Reason: string(make([]byte, user.MaxSuspensionReasonLen))}, nil},
	} {
		if err := tc.s.Validate(now); !errors.Is(err, tc.want) && (tc.want != nil || err != nil) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestSuspension_ExpiredAndUser(t *testing.T) {
	t.Parallel()
	now := time.Now()
	past, future := now.Add(-time.Second), now.Add(time.Second)
	if !(user.Suspension{Until: &past}).Expired(now) || (user.Suspension{Until: &future}).Expired(now) ||
		(user.Suspension{}).Expired(now) {
		t.Error("Expired: past end true, future end false, open-ended false")
	}
	u := user.User{Status: user.StatusSuspended, Suspension: &user.Suspension{Until: &past}}
	if !u.SuspensionExpired(now) {
		t.Error("a suspended user whose end passed should report SuspensionExpired")
	}
	u.Status = user.StatusActive
	if u.SuspensionExpired(now) {
		t.Error("an active user has no suspension to expire")
	}

	active := user.User{Status: user.StatusActive}
	if err := active.SuspendWith(
		now,
		user.Suspension{Reason: "r"},
	); err != nil || active.Status != user.StatusSuspended ||
		active.Suspension == nil ||
		!active.Suspension.At.Equal(now) {
		t.Fatalf("SuspendWith: %v %+v", err, active)
	}
	if err := active.SuspendWith(
		now,
		user.Suspension{Reason: "again"},
	); err != nil ||
		active.Suspension.Reason != "again" {
		t.Errorf("re-suspending replaces the details: %v %+v", err, active.Suspension)
	}
	if err := active.Reactivate(now); err != nil || active.Suspension != nil {
		t.Errorf("Reactivate: %v, details %+v", err, active.Suspension)
	}
	pending := user.User{Status: user.StatusPending}
	if err := pending.SuspendWith(now, user.Suspension{}); !errors.Is(err, user.ErrInvalidTransition) {
		t.Errorf("pending: %v, want ErrInvalidTransition", err)
	}
}

func TestNewEmail_NormalizesTheStoredForm(t *testing.T) {
	t.Parallel()
	cases := []struct{ raw, want string }{
		{"  Ana.Perez@Example.COM ", "ana.perez@example.com"},
		{"ana@example.com\t", "ana@example.com"},
		{"ANA@EXAMPLE.ORG", "ana@example.org"},
		{"ana+tag@Example.com", "ana+tag@example.com"},
		{"ana@BÜCHER.de", "ana@xn--bcher-kva.de"},
	}
	for _, c := range cases {
		raw, want := c.raw, c.want
		em, err := user.NewEmail(raw)
		if err != nil {
			t.Fatalf("NewEmail(%q): %v", raw, err)
		}
		if got := em.String(); got != want {
			t.Errorf("NewEmail(%q) = %q, want %q", raw, got, want)
		}
	}
	for _, raw := range []string{
		"", "  ", "no-at", "a@b", "ana@example.com extra",
		"Foo Bar <ana@example.com>", "ana@example.com (work)", `"ana"@example.com`,
	} {
		if _, err := user.NewEmail(raw); !errors.Is(err, user.ErrInvalidEmail) {
			t.Errorf("NewEmail(%q) = %v, want ErrInvalidEmail", raw, err)
		}
	}
}
