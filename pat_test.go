package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/pat"
	"go.ralvarez.dev/identity/v3/tokenhash"
	"go.ralvarez.dev/identity/v3/user"
)

const ownerID = "0192f0aa-0000-7000-8000-000000000001"

// fakePATs is an in-memory pat.Repository. Its GetByHash deliberately returns
// records unchecked, so tests can prove App re-applies the reject rules.
type fakePATs struct {
	touchErr       error
	insertErr      error
	byHash         map[string]pat.PersonalAccessToken
	touched        []string
	revokeAllErr   error
	revokeAllCalls []string
}

// fakeUsers embeds the interface so only GetByID needs implementing.
type fakeUsers struct {
	user.Accounts
	users map[string]user.User
	err   error
}

// suspendableUsers adds Suspend to fakeUsers for the SuspendAccount path.
type suspendableUsers struct {
	fakeUsers
}

// fakeAuthn embeds the interface so only LogoutAll needs implementing.
type fakeAuthn struct {
	auth.Authenticator
	err    error
	called []string
}

func newFakePATs() *fakePATs { return &fakePATs{byHash: map[string]pat.PersonalAccessToken{}} }

func (f *fakePATs) Insert(_ context.Context, p pat.InsertParams) (pat.PersonalAccessToken, error) {
	if f.insertErr != nil {
		return pat.PersonalAccessToken{}, f.insertErr
	}
	rec := pat.PersonalAccessToken{
		ID: p.ID, UserID: p.UserID, Name: p.Name, TokenHash: p.TokenHash,
		TokenPrefix: p.TokenPrefix, ExpiresAt: p.ExpiresAt, CreatedAt: time.Now(),
	}
	f.byHash[p.TokenHash] = rec
	return rec, nil
}

func (f *fakePATs) GetByHash(_ context.Context, h string) (pat.PersonalAccessToken, error) {
	rec, ok := f.byHash[h]
	if !ok {
		return pat.PersonalAccessToken{}, pat.ErrNotFound
	}
	return rec, nil
}

func (f *fakePATs) ListByUser(_ context.Context, userID string) ([]pat.PersonalAccessToken, error) {
	var out []pat.PersonalAccessToken
	for _, rec := range f.byHash {
		if rec.UserID == userID && rec.RevokedAt == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (f *fakePATs) Revoke(_ context.Context, id, userID string) error {
	for h, rec := range f.byHash {
		if rec.ID == id && rec.UserID == userID && rec.RevokedAt == nil {
			now := time.Now()
			rec.RevokedAt = &now
			f.byHash[h] = rec
			return nil
		}
	}
	return pat.ErrNotFound
}

func (f *fakePATs) RevokeAllForUser(_ context.Context, userID string) error {
	f.revokeAllCalls = append(f.revokeAllCalls, userID)
	if f.revokeAllErr != nil {
		return f.revokeAllErr
	}
	now := time.Now()
	for h, rec := range f.byHash {
		if rec.UserID == userID && rec.RevokedAt == nil {
			rec.RevokedAt = &now
			f.byHash[h] = rec
		}
	}
	return nil
}

func (f *fakePATs) TouchLastUsed(_ context.Context, id string) error {
	f.touched = append(f.touched, id)
	return f.touchErr
}

func (f fakeUsers) GetByID(_ context.Context, id string) (user.User, error) {
	if f.err != nil {
		return user.User{}, f.err
	}
	u, ok := f.users[id]
	if !ok {
		return user.User{}, user.ErrNotFound
	}
	return u, nil
}

// matches reports whether err is want, or is nil when want is nil.
func matches(err, want error) bool {
	if want == nil {
		return err == nil
	}
	return errors.Is(err, want)
}

func newPATApp(repo *fakePATs, status user.Status) *Service {
	return &Service{
		users: fakeUsers{users: map[string]user.User{ownerID: {ID: ownerID, Status: status}}},
		cfg:   Config{PATs: repo, PATPrefix: "tpat_"},
	}
}

// issue creates a token through the public use case and returns its raw value.
func issue(t *testing.T, a *Service, expiresAt *time.Time) CreatedPAT {
	t.Helper()
	created, err := a.CreatePAT(context.Background(), ownerID, "ci", expiresAt)
	if err != nil {
		t.Fatalf("CreatePAT: %v", err)
	}
	return created
}

func TestCreatePAT_ReturnsRawOnceAndStoresOnlyHash(t *testing.T) {
	t.Parallel()
	repo := newFakePATs()
	a := newPATApp(repo, user.StatusActive)

	created := issue(t, a, nil)

	if !strings.HasPrefix(created.Raw, "tpat_") {
		t.Errorf("Raw = %q, want tpat_ prefix from Config.PATPrefix", created.Raw)
	}
	stored, ok := repo.byHash[tokenhash.Sum(created.Raw)]
	if !ok {
		t.Fatal("token not stored under HashToken(raw)")
	}
	if stored.TokenHash == created.Raw || strings.Contains(stored.TokenPrefix, created.Raw) {
		t.Error("raw token leaked into the stored record")
	}
	if stored.TokenPrefix != pat.DisplayPrefix(created.Raw) || stored.Name != "ci" || stored.UserID != ownerID {
		t.Errorf("stored = %+v", stored)
	}
	if uuidLen := 36; len(stored.ID) != uuidLen {
		t.Errorf("ID = %q, want a UUID", stored.ID)
	}
}

func TestCreatePAT_Validation(t *testing.T) {
	t.Parallel()
	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)

	tests := []struct {
		want    error
		exp     *time.Time
		name    string
		tokName string
	}{
		{name: "blank name", tokName: "   ", want: pat.ErrInvalidName},
		{name: "empty name", tokName: "", want: pat.ErrInvalidName},
		{name: "past expiry", tokName: "ci", exp: &past, want: pat.ErrInvalidExpiry},
		{name: "future expiry", tokName: "ci", exp: &future},
		{name: "no expiry", tokName: "ci"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := newPATApp(newFakePATs(), user.StatusActive)
			_, err := a.CreatePAT(context.Background(), ownerID, tt.tokName, tt.exp)
			if !matches(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestCreatePAT_DefaultPrefix(t *testing.T) {
	t.Parallel()
	cfg := Config{PATs: newFakePATs()}
	cfg.setDefaults()
	a := &Service{cfg: cfg}

	created, err := a.CreatePAT(context.Background(), ownerID, "ci", nil)
	if err != nil {
		t.Fatalf("CreatePAT: %v", err)
	}
	if !strings.HasPrefix(created.Raw, pat.DefaultTokenPrefix) {
		t.Errorf("Raw = %q, want default prefix %q", created.Raw, pat.DefaultTokenPrefix)
	}
}

func TestPATUseCases_NotConfigured(t *testing.T) {
	t.Parallel()
	a := &Service{}
	ctx := context.Background()

	if _, err := a.CreatePAT(ctx, ownerID, "x", nil); !errors.Is(err, ErrPATsNotConfigured) {
		t.Errorf("CreatePAT err = %v", err)
	}
	if _, err := a.ListPATs(ctx, ownerID); !errors.Is(err, ErrPATsNotConfigured) {
		t.Errorf("ListPATs err = %v", err)
	}
	if err := a.RevokePAT(ctx, ownerID, ownerID); !errors.Is(err, ErrPATsNotConfigured) {
		t.Errorf("RevokePAT err = %v", err)
	}
	if _, err := a.AuthenticatePAT(ctx, "x"); !errors.Is(err, ErrPATsNotConfigured) {
		t.Errorf("AuthenticatePAT err = %v", err)
	}
}

func TestAuthenticatePAT_Valid_ResolvesClaimsAndTouches(t *testing.T) {
	t.Parallel()
	repo := newFakePATs()
	a := newPATApp(repo, user.StatusActive)
	created := issue(t, a, nil)

	claims, err := a.AuthenticatePAT(context.Background(), created.Raw)
	if err != nil {
		t.Fatalf("AuthenticatePAT: %v", err)
	}
	if claims.UserID != ownerID || claims.Subject != ownerID {
		t.Errorf("claims = %+v, want UserID and Subject = %s", claims, ownerID)
	}
	if len(repo.touched) != 1 || repo.touched[0] != created.Token.ID {
		t.Errorf("touched = %v, want [%s]", repo.touched, created.Token.ID)
	}
}

func TestAuthenticatePAT_TouchFailure_DoesNotFailAuth(t *testing.T) {
	t.Parallel()
	repo := newFakePATs()
	repo.touchErr = errors.New("db down")
	a := newPATApp(repo, user.StatusActive)
	created := issue(t, a, nil)

	claims, err := a.AuthenticatePAT(context.Background(), created.Raw)
	if err != nil {
		t.Fatalf("AuthenticatePAT failed over a touch error: %v", err)
	}
	if claims.UserID != ownerID {
		t.Errorf("claims = %+v", claims)
	}
	if len(repo.touched) != 1 {
		t.Errorf("TouchLastUsed calls = %d, want 1 (attempted)", len(repo.touched))
	}
}

func TestAuthenticatePAT_Rejects(t *testing.T) {
	t.Parallel()
	past := time.Now().Add(-time.Hour)

	tests := []struct {
		want  error
		setup func(*fakePATs, *Service, CreatedPAT)
		raw   func(CreatedPAT) string
		name  string
	}{
		{name: "unknown token", raw: func(CreatedPAT) string { return "tpat_nope" }, want: pat.ErrNotFound},
		{name: "empty token", raw: func(CreatedPAT) string { return "" }, want: pat.ErrNotFound},
		{
			name: "revoked", want: pat.ErrRevoked,
			setup: func(r *fakePATs, a *Service, c CreatedPAT) {
				if err := a.RevokePAT(context.Background(), c.Token.ID, ownerID); err != nil {
					panic(err)
				}
			},
		},
		{
			// The fake returns records unchecked: proves App re-applies the rules
			// even when a repository forgets them.
			name: "revoked even if repository forgets to check", want: pat.ErrRevoked,
			setup: func(r *fakePATs, _ *Service, c CreatedPAT) {
				rec := r.byHash[c.Token.TokenHash]
				rec.RevokedAt = &past
				r.byHash[c.Token.TokenHash] = rec
			},
		},
		{
			name: "expired even if repository forgets to check", want: pat.ErrExpired,
			setup: func(r *fakePATs, _ *Service, c CreatedPAT) {
				rec := r.byHash[c.Token.TokenHash]
				rec.ExpiresAt = &past
				r.byHash[c.Token.TokenHash] = rec
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			repo := newFakePATs()
			a := newPATApp(repo, user.StatusActive)
			created := issue(t, a, nil)
			if tt.setup != nil {
				tt.setup(repo, a, created)
			}
			raw := created.Raw
			if tt.raw != nil {
				raw = tt.raw(created)
			}

			claims, err := a.AuthenticatePAT(context.Background(), raw)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if claims.UserID != "" || claims.TokenID != "" || claims.Scopes != nil {
				t.Errorf("claims = %+v, want zero on reject", claims)
			}
			if len(repo.touched) != 0 {
				t.Errorf("rejected token was touched: %v", repo.touched)
			}
		})
	}
}

func TestAuthenticatePAT_OwnerStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		want   error
		name   string
		status user.Status
	}{
		{name: "active", status: user.StatusActive},
		{name: "suspended", status: user.StatusSuspended, want: auth.ErrUserInactive},
		{name: "pending", status: user.StatusPending, want: auth.ErrUserInactive},
		{name: "deleted", status: user.StatusDeleted, want: auth.ErrUserInactive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			repo := newFakePATs()
			a := newPATApp(repo, tt.status)
			created := issue(t, a, nil)

			_, err := a.AuthenticatePAT(context.Background(), created.Raw)
			if !matches(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.want != nil && len(repo.touched) != 0 {
				t.Errorf("token of an %s account was touched", tt.name)
			}
		})
	}
}

func TestAuthenticatePAT_OwnerRowMissing_IsInactive(t *testing.T) {
	t.Parallel()
	// GetByID reports soft-deleted accounts as user.ErrNotFound.
	repo := newFakePATs()
	a := newPATApp(repo, user.StatusActive)
	created := issue(t, a, nil)
	a.users = fakeUsers{users: map[string]user.User{}}

	if _, err := a.AuthenticatePAT(context.Background(), created.Raw); !errors.Is(err, auth.ErrUserInactive) {
		t.Fatalf("err = %v, want auth.ErrUserInactive", err)
	}
}

func TestAuthenticatePAT_OwnerLookupInfraError_IsNotAReject(t *testing.T) {
	t.Parallel()
	repo := newFakePATs()
	a := newPATApp(repo, user.StatusActive)
	created := issue(t, a, nil)
	boom := errors.New("db down")
	a.users = fakeUsers{err: boom}

	_, err := a.AuthenticatePAT(context.Background(), created.Raw)
	if !errors.Is(err, boom) || errors.Is(err, auth.ErrUserInactive) {
		t.Fatalf("err = %v, want the infrastructure error passed through", err)
	}
}

func TestRevokePAT_WrongOwnerAndMalformedID(t *testing.T) {
	t.Parallel()
	repo := newFakePATs()
	a := newPATApp(repo, user.StatusActive)
	created := issue(t, a, nil)
	ctx := context.Background()

	const otherUser = "0192f0aa-0000-7000-8000-000000000002"
	if err := a.RevokePAT(ctx, created.Token.ID, otherUser); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("wrong-owner revoke: err = %v, want pat.ErrNotFound", err)
	}
	if _, err := a.AuthenticatePAT(ctx, created.Raw); err != nil {
		t.Errorf("token must survive a wrong-owner revoke: %v", err)
	}
	if err := a.RevokePAT(ctx, "not-a-uuid", ownerID); !errors.Is(err, pat.ErrNotFound) {
		t.Errorf("malformed id: err = %v, want pat.ErrNotFound", err)
	}
	if err := a.RevokePAT(ctx, created.Token.ID, ownerID); err != nil {
		t.Errorf("owner revoke: %v", err)
	}
}

func TestListPATs_ScopedToUserAndOmitsRevoked(t *testing.T) {
	t.Parallel()
	repo := newFakePATs()
	a := newPATApp(repo, user.StatusActive)
	keep, gone := issue(t, a, nil), issue(t, a, nil)
	if err := a.RevokePAT(context.Background(), gone.Token.ID, ownerID); err != nil {
		t.Fatalf("RevokePAT: %v", err)
	}

	list, err := a.ListPATs(context.Background(), ownerID)
	if err != nil {
		t.Fatalf("ListPATs: %v", err)
	}
	if len(list) != 1 || list[0].ID != keep.Token.ID {
		t.Errorf("list = %+v, want only the kept token", list)
	}
	other, _ := a.ListPATs(context.Background(), "someone-else")
	if len(other) != 0 {
		t.Errorf("another user's list = %+v, want empty", other)
	}
}

func (f *fakeAuthn) LogoutAll(_ context.Context, userID string) error {
	f.called = append(f.called, userID)
	return f.err
}

func (suspendableUsers) Suspend(context.Context, string) error {
	return nil
}

func newLogoutApp(repo *fakePATs, authn *fakeAuthn) *Service {
	a := newPATApp(repo, user.StatusActive)
	a.authn = authn
	return a
}

func TestLogoutAll_RevokesSessionsAndPATs(t *testing.T) {
	t.Parallel()
	repo, authn := newFakePATs(), &fakeAuthn{}
	a := newLogoutApp(repo, authn)
	created := issue(t, a, nil)

	if err := a.LogoutAll(context.Background(), ownerID); err != nil {
		t.Fatalf("LogoutAll: %v", err)
	}
	if len(authn.called) != 1 || authn.called[0] != ownerID {
		t.Errorf("session LogoutAll calls = %v, want [%s]", authn.called, ownerID)
	}
	if _, err := a.AuthenticatePAT(context.Background(), created.Raw); !errors.Is(err, pat.ErrRevoked) {
		t.Fatalf("PAT after LogoutAll: err = %v, want pat.ErrRevoked", err)
	}
}

func TestSuspendAccount_RevokesPATs(t *testing.T) {
	t.Parallel()
	repo, authn := newFakePATs(), &fakeAuthn{}
	a := newLogoutApp(repo, authn)
	a.users = suspendableUsers{
		fakeUsers{users: map[string]user.User{ownerID: {ID: ownerID, Status: user.StatusActive}}},
	}
	created := issue(t, a, nil)

	if err := a.SuspendAccount(context.Background(), ownerID); err != nil {
		t.Fatalf("SuspendAccount: %v", err)
	}
	if got := repo.byHash[tokenhash.Sum(created.Raw)]; got.RevokedAt == nil {
		t.Error("suspending an account left its PAT active")
	}
}

func TestRevokeAllCredentials_OnlyThatUsersPATs(t *testing.T) {
	t.Parallel()
	repo := newFakePATs()
	a := newLogoutApp(repo, &fakeAuthn{})
	mine := issue(t, a, nil)
	repo.byHash["other"] = pat.PersonalAccessToken{ID: "x", UserID: "someone-else", TokenHash: "other"}

	if err := a.revokeAllCredentials(context.Background(), ownerID); err != nil {
		t.Fatalf("revokeAllCredentials: %v", err)
	}
	if repo.byHash[tokenhash.Sum(mine.Raw)].RevokedAt == nil {
		t.Error("owner's PAT not revoked")
	}
	if repo.byHash["other"].RevokedAt != nil {
		t.Error("another user's PAT was revoked")
	}
}

func TestRevokeAllCredentials_SessionFailure_LeavesPATsAndReports(t *testing.T) {
	t.Parallel()
	repo, boom := newFakePATs(), errors.New("valkey down")
	a := newLogoutApp(repo, &fakeAuthn{err: boom})
	issue(t, a, nil)

	if err := a.revokeAllCredentials(context.Background(), ownerID); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the session error", err)
	}
	if len(repo.revokeAllCalls) != 0 {
		t.Error("PATs must not be touched when session revocation failed first")
	}
}

func TestRevokeAllCredentials_PATFailure_IsReported(t *testing.T) {
	t.Parallel()
	repo, boom := newFakePATs(), errors.New("db down")
	repo.revokeAllErr = boom
	a := newLogoutApp(repo, &fakeAuthn{})

	if err := a.revokeAllCredentials(context.Background(), ownerID); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the PAT store error surfaced (a stolen PAT must not survive silently)", err)
	}
}

func TestRevokeAllCredentials_PATsNotConfigured_OnlySessions(t *testing.T) {
	t.Parallel()
	authn := &fakeAuthn{}
	a := &Service{authn: authn}

	if err := a.revokeAllCredentials(context.Background(), ownerID); err != nil {
		t.Fatalf("err = %v, want nil when PATs are not configured", err)
	}
	if len(authn.called) != 1 {
		t.Errorf("session LogoutAll calls = %d, want 1", len(authn.called))
	}
}

func TestAuthenticatePAT_TouchThrottle(t *testing.T) {
	t.Parallel()
	now := time.Now()
	recent, stale := now.Add(-10*time.Second), now.Add(-2*time.Minute)

	tests := []struct {
		lastUsed *time.Time
		name     string
		interval time.Duration
		want     int
	}{
		{name: "never used is touched", lastUsed: nil, interval: time.Minute, want: 1},
		{name: "used within interval is skipped", lastUsed: &recent, interval: time.Minute, want: 0},
		{name: "used before interval is touched", lastUsed: &stale, interval: time.Minute, want: 1},
		{name: "negative interval always touches", lastUsed: &recent, interval: -1, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			repo := newFakePATs()
			a := newPATApp(repo, user.StatusActive)
			a.cfg.PATTouchInterval = tt.interval
			created := issue(t, a, nil)
			rec := repo.byHash[created.Token.TokenHash]
			rec.LastUsedAt = tt.lastUsed
			repo.byHash[created.Token.TokenHash] = rec

			if _, err := a.AuthenticatePAT(context.Background(), created.Raw); err != nil {
				t.Fatalf("AuthenticatePAT: %v", err)
			}
			if len(repo.touched) != tt.want {
				t.Errorf("TouchLastUsed calls = %d, want %d", len(repo.touched), tt.want)
			}
		})
	}
}

func TestConfigDefaults_PATTouchInterval(t *testing.T) {
	t.Parallel()
	cfg := Config{}
	cfg.setDefaults()
	if cfg.PATTouchInterval != DefaultPATTouchInterval {
		t.Errorf("PATTouchInterval = %v, want %v", cfg.PATTouchInterval, DefaultPATTouchInterval)
	}
}
