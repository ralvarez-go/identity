package auth

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

const (
	userA = "user-a"
	userB = "user-b"
)

// fakeRefresh is an in-memory RefreshTokenStore holding tokens by hash.
type fakeRefresh struct {
	RefreshTokenStore
	tokens  map[string]RefreshToken
	revoked []string
	revAll  []string
}

// fakeAccess records access-token revocations; the rest of the port is unused.
type fakeAccess struct {
	AccessTokenStore
	revAll []string
}

// fakeOTTs and fakeBackup return canned lookups and Mark results.
type fakeOTTs struct {
	OTTStore
	markErr error
	found   OneTimeToken
}

type fakeBackup struct {
	BackupCodeStore
	markErr error
	found   BackupCode
}

func (f *fakeRefresh) FindRefreshTokenByHash(_ context.Context, hash string) (RefreshToken, error) {
	t, ok := f.tokens[hash]
	if !ok {
		return RefreshToken{}, ErrNotFound
	}
	return t, nil
}

func (f *fakeRefresh) ListSessionsByUser(_ context.Context, userID string) ([]Session, error) {
	var out []Session
	for _, t := range f.tokens {
		live := t.RevokedAt == nil && t.ExpiresAt.After(time.Now()) && !slices.Contains(f.revoked, t.ID)
		if t.UserID == userID && live {
			out = append(out, Session{ID: t.ID})
		}
	}
	slices.SortFunc(out, func(a, b Session) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}

func (f *fakeRefresh) RevokeRefreshToken(_ context.Context, id string) error {
	f.revoked = append(f.revoked, id)
	return nil
}

func (f *fakeRefresh) RevokeAllRefreshTokens(_ context.Context, userID string) error {
	f.revAll = append(f.revAll, userID)
	return nil
}

func (f *fakeAccess) RevokeAllAccessTokens(_ context.Context, userID string) error {
	f.revAll = append(f.revAll, userID)
	return nil
}

func (f *fakeOTTs) FindOTTByHash(context.Context, string, OTTKind) (OneTimeToken, error) {
	return f.found, nil
}

func (f *fakeOTTs) MarkOTTUsed(context.Context, string) error { return f.markErr }

func (f *fakeBackup) FindBackupCodeByHash(context.Context, string, string) (BackupCode, error) {
	return f.found, nil
}

func (f *fakeBackup) MarkBackupCodeUsed(context.Context, string) error { return f.markErr }

// sessionFixture seeds three live sessions: two for userA ("s1" with raw token
// "raw-1", "s2" with "raw-2") and one for userB ("s3", "raw-3").
func sessionFixture() (*Service, *fakeRefresh, *fakeAccess) {
	exp := time.Now().Add(time.Hour)
	rf := &fakeRefresh{tokens: map[string]RefreshToken{
		HashToken("raw-1"): {ID: "s1", UserID: userA, ExpiresAt: exp},
		HashToken("raw-2"): {ID: "s2", UserID: userA, ExpiresAt: exp},
		HashToken("raw-3"): {ID: "s3", UserID: userB, ExpiresAt: exp},
	}}
	ac := &fakeAccess{}
	return &Service{refresh: rf, access: ac}, rf, ac
}

func currentIDs(sessions []Session) []string {
	var out []string
	for _, s := range sessions {
		if s.Current {
			out = append(out, s.ID)
		}
	}
	return out
}

func TestHashToken_KnownVector(t *testing.T) {
	t.Parallel()
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" // SHA-256("abc")
	if got := HashToken("abc"); got != want {
		t.Errorf("HashToken(abc) = %s, want %s", got, want)
	}
}

func TestListSessions_MarksCurrentFromRawToken(t *testing.T) {
	t.Parallel()
	svc, _, _ := sessionFixture()

	sessions, err := svc.ListSessions(context.Background(), userA, "raw-2")
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("got %d sessions, want 2", len(sessions))
	}
	if got := currentIDs(sessions); !slices.Equal(got, []string{"s2"}) {
		t.Errorf("current sessions = %v, want [s2]", got)
	}
}

func TestListSessions_NoCurrentWhenTokenUnusable(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"empty":                   "",
		"unknown":                 "nope",
		"other user":              "raw-3",
		"a hash, not a raw token": HashToken("raw-1"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			svc, _, _ := sessionFixture()
			sessions, err := svc.ListSessions(context.Background(), userA, raw)
			if err != nil {
				t.Fatalf("ListSessions: %v", err)
			}
			if got := currentIDs(sessions); len(got) != 0 {
				t.Errorf("current sessions = %v, want none", got)
			}
		})
	}
}

func TestLogoutOthers_KeepsCurrentSession(t *testing.T) {
	t.Parallel()
	svc, rf, ac := sessionFixture()

	if err := svc.LogoutOthers(context.Background(), userA, "raw-1"); err != nil {
		t.Fatalf("LogoutOthers: %v", err)
	}
	if !slices.Equal(rf.revoked, []string{"s2"}) {
		t.Errorf("revoked refresh tokens = %v, want [s2]", rf.revoked)
	}
	if len(rf.revAll) != 0 {
		t.Errorf("RevokeAllRefreshTokens called for %v, want no blanket revoke", rf.revAll)
	}
	if !slices.Equal(ac.revAll, []string{userA}) {
		t.Errorf("access tokens revoked for %v, want [%s]", ac.revAll, userA)
	}
}

func TestLogoutOthers_FallsBackToLogoutAll(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"empty": "", "unknown": "nope", "other user": "raw-3",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			svc, rf, ac := sessionFixture()
			if err := svc.LogoutOthers(context.Background(), userA, raw); err != nil {
				t.Fatalf("LogoutOthers: %v", err)
			}
			if !slices.Equal(rf.revAll, []string{userA}) || !slices.Equal(ac.revAll, []string{userA}) {
				t.Errorf("revAll refresh=%v access=%v, want both [%s]", rf.revAll, ac.revAll, userA)
			}
			if len(rf.revoked) != 0 {
				t.Errorf("per-session revokes = %v, want none", rf.revoked)
			}
		})
	}
}

func TestLogoutOthers_IgnoresRevokedOrExpiredCurrent(t *testing.T) {
	t.Parallel()
	svc, rf, _ := sessionFixture()
	now := time.Now()
	h := HashToken("raw-1")
	tok := rf.tokens[h]
	tok.RevokedAt = &now
	rf.tokens[h] = tok

	if err := svc.LogoutOthers(context.Background(), userA, "raw-1"); err != nil {
		t.Fatalf("LogoutOthers: %v", err)
	}
	if !slices.Equal(rf.revAll, []string{userA}) {
		t.Errorf("a revoked current token must not be kept; revAll = %v", rf.revAll)
	}
}

func TestConsumeOTT_LostRaceIsErrTokenUsed(t *testing.T) {
	t.Parallel()
	svc := &Service{otts: &fakeOTTs{
		found:   OneTimeToken{ID: "t", UserID: userA, ExpiresAt: time.Now().Add(time.Hour)},
		markErr: ErrTokenUsed,
	}}
	if _, err := svc.ConsumeOTT(context.Background(), "raw", OTTEmailVerification); !errors.Is(err, ErrTokenUsed) {
		t.Errorf("ConsumeOTT = %v, want ErrTokenUsed", err)
	}
}

func TestValidateBackupCode_LostRaceIsErrBackupCodeInvalid(t *testing.T) {
	t.Parallel()
	svc := &Service{backup: &fakeBackup{found: BackupCode{ID: "c"}, markErr: ErrBackupCodeInvalid}}
	if err := svc.ValidateBackupCode(context.Background(), userA, "code"); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Errorf("ValidateBackupCode = %v, want ErrBackupCodeInvalid", err)
	}
}
