package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

var ctx = context.Background()

func totpUser(id string) UserIdentity {
	u := activeUser(id)
	u.TOTPEnabled, u.TOTPSecret = true, "SECRET"
	return u
}

func TestNewService_AppliesDefaults(t *testing.T) {
	t.Parallel()
	got := newRig(Config{}).svc.cfg
	if got.PreAuthTTL != DefaultPreAuthTTL || got.PermCacheTTL != DefaultPermCacheTTL ||
		got.PasswordMinLen != DefaultPasswordMinLen || got.MaxTwoFAAttempts != DefaultMaxTwoFAAttempts ||
		got.CeremonyTTL != DefaultCeremonyTTL {
		t.Errorf("defaults not applied: %+v", got)
	}
	custom := newRig(Config{PreAuthTTL: time.Second, PasswordMinLen: -1}).svc.cfg
	if custom.PreAuthTTL != time.Second || custom.PasswordMinLen != -1 {
		t.Errorf("explicit values overridden: %+v", custom)
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	t.Parallel()
	svc := newRig(Config{}).svc
	if err := svc.ValidatePasswordPolicy("short"); err == nil {
		t.Error("short password accepted")
	}
	if err := svc.ValidatePasswordPolicy(strings.Repeat("a", 12)); err != nil {
		t.Errorf("12 chars rejected: %v", err)
	}
	if err := svc.ValidatePasswordPolicy(strings.Repeat("a", 73)); !errors.Is(err, ErrPasswordTooLong) {
		t.Errorf("73 bytes = %v, want ErrPasswordTooLong", err)
	}
	if _, err := svc.HashPassword(strings.Repeat("a", 73)); !errors.Is(err, ErrPasswordTooLong) {
		t.Errorf("HashPassword(73) = %v, want ErrPasswordTooLong", err)
	}
	off := newRig(Config{PasswordMinLen: -1}).svc
	if err := off.ValidatePasswordPolicy("x"); err != nil {
		t.Errorf("negative min should disable: %v", err)
	}
}

func TestAuthenticate(t *testing.T) {
	t.Parallel()
	disabled, unverified := activeUser("dis"), activeUser("unv")
	disabled.Disabled, unverified.Verified = true, false

	t.Run("success resets limiter", func(t *testing.T) {
		t.Parallel()
		r := newRig(Config{}, activeUser("u1"))
		r.limiter.counts["login:u1@x.io"] = 1
		res, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", DeviceInfo{})
		if err != nil || res.Pair == nil || res.NeedsTwoFA || res.User.ID != "u1" {
			t.Fatalf("res = %+v, err %v", res, err)
		}
		if r.limiter.counts["login:u1@x.io"] != 0 {
			t.Error("limiter not reset")
		}
	})
	t.Run("wrong password counts and locks out", func(t *testing.T) {
		t.Parallel()
		r := newRig(Config{}, activeUser("u1"))
		for range 3 {
			if _, err := r.svc.Authenticate(
				ctx,
				"u1@x.io",
				"nope",
				DeviceInfo{},
			); !errors.Is(
				err,
				ErrInvalidCredentials,
			) {
				t.Fatalf("err = %v", err)
			}
		}
		if _, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", DeviceInfo{}); !errors.Is(err, ErrLockedOut) {
			t.Errorf("err = %v, want ErrLockedOut even with right password", err)
		}
	})
	t.Run("unknown email runs a dummy verification", func(t *testing.T) {
		t.Parallel()
		r := newRig(Config{})
		_, err := r.svc.Authenticate(ctx, "ghost@x.io", "pw", DeviceInfo{})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
		if r.hasher.verifies != 1 {
			t.Errorf("verifies = %d, want 1 (dummy)", r.hasher.verifies)
		}
		if r.limiter.counts["login:ghost@x.io"] != 1 {
			t.Error("unknown email failure not recorded")
		}
	})
	t.Run("inactive state hidden behind wrong password", func(t *testing.T) {
		t.Parallel()
		r := newRig(Config{}, disabled, unverified)
		for _, email := range []string{"dis@x.io", "unv@x.io"} {
			if _, err := r.svc.Authenticate(ctx, email, "wrong", DeviceInfo{}); !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("%s wrong pw = %v, want ErrInvalidCredentials", email, err)
			}
			if _, err := r.svc.Authenticate(ctx, email, "pw", DeviceInfo{}); !errors.Is(err, ErrUserInactive) {
				t.Errorf("%s right pw = %v, want ErrUserInactive", email, err)
			}
		}
	})
	t.Run("2fa branch issues pre-auth token", func(t *testing.T) {
		t.Parallel()
		r := newRig(Config{}, totpUser("u2"))
		res, err := r.svc.Authenticate(ctx, "u2@x.io", "pw", DeviceInfo{})
		if err != nil || !res.NeedsTwoFA || res.Pair != nil || res.PreAuthToken == "" ||
			res.User == nil || res.User.ID != "u2" {
			t.Fatalf("res = %+v, err %v", res, err)
		}
		if r.preAuth.m[res.PreAuthToken] != "u2" {
			t.Error("pre-auth token not stored for user")
		}
	})
	t.Run("lookup failure propagates", func(t *testing.T) {
		t.Parallel()
		r := newRig(Config{}, activeUser("u1"))
		r.lookup.err = errBoom
		if _, err := r.svc.Authenticate(ctx, "u1@x.io", "pw", DeviceInfo{}); !errors.Is(err, errBoom) {
			t.Errorf("err = %v, want errBoom", err)
		}
	})
}

func preAuthFor(t *testing.T, r *rig, email string) string {
	t.Helper()
	res, err := r.svc.Authenticate(ctx, email, "pw", DeviceInfo{})
	if err != nil || !res.NeedsTwoFA {
		t.Fatalf("authenticate: %+v, %v", res, err)
	}
	return res.PreAuthToken
}

func TestCompleteTwoFA_Success(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	tok := preAuthFor(t, r, "u@x.io")
	res, err := r.svc.CompleteTwoFA(ctx, tok, validTOTP, DeviceInfo{})
	if err != nil || res.Pair == nil {
		t.Fatalf("res %+v err %v", res, err)
	}
	if _, ok := r.preAuth.m[tok]; ok {
		t.Error("pre-auth token not consumed")
	}
	if _, err = r.svc.CompleteTwoFA(ctx, tok, validTOTP, DeviceInfo{}); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("reuse of token = %v, want ErrTokenInvalid", err)
	}
}

func TestCompleteTwoFA_AttemptLimitDeletesToken(t *testing.T) {
	t.Parallel()
	r := newRig(Config{MaxTwoFAAttempts: 2}, totpUser("u"))
	r.limiter.max = 100 // only MaxTwoFAAttempts (via AttemptCounter) should trigger
	tok := preAuthFor(t, r, "u@x.io")

	if _, err := r.svc.CompleteTwoFA(ctx, tok, "000000", DeviceInfo{}); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("first wrong = %v", err)
	}
	if _, ok := r.preAuth.m[tok]; !ok {
		t.Fatal("token deleted too early")
	}
	if _, err := r.svc.CompleteTwoFA(ctx, tok, "000000", DeviceInfo{}); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("second wrong = %v", err)
	}
	if _, ok := r.preAuth.m[tok]; ok {
		t.Error("token must be deleted after MaxTwoFAAttempts failures")
	}
	// A fresh pre-auth token for the same user is still blocked: per-user key.
	tok2 := preAuthFor(t, r, "u@x.io")
	if _, err := r.svc.CompleteTwoFA(ctx, tok2, validTOTP, DeviceInfo{}); !errors.Is(err, ErrLockedOut) {
		t.Errorf("right code while locked = %v, want ErrLockedOut", err)
	}
	if _, ok := r.preAuth.m[tok2]; ok {
		t.Error("locked attempt must also drop the token")
	}
}

func TestCompleteTwoFA_LimiterThresholdWithoutCounter(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	r.svc.counter = nil
	r.svc.limiter = plainLimiter{r.limiter} // limiter max is 3
	tok := preAuthFor(t, r, "u@x.io")
	for range 3 {
		_, _ = r.svc.CompleteTwoFA(ctx, tok, "000000", DeviceInfo{})
	}
	if _, ok := r.preAuth.m[tok]; ok {
		t.Error("token should be gone once the limiter locks the user")
	}
}

func TestCompleteTwoFA_SuccessResetsCounter(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	tok := preAuthFor(t, r, "u@x.io")
	_, _ = r.svc.CompleteTwoFA(ctx, tok, "000000", DeviceInfo{})
	if r.limiter.counts["2fa:u"] != 1 {
		t.Fatalf("failure not recorded under 2fa:u: %v", r.limiter.counts)
	}
	if _, err := r.svc.CompleteTwoFA(ctx, tok, validTOTP, DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
	if r.limiter.counts["2fa:u"] != 0 {
		t.Error("counter not reset on success")
	}
}

func TestCompleteTwoFA_ReplayGuard(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	r.svc = r.svc.WithExtensions(Extensions{TOTPReplayGuard: &memReplay{}})

	tok := preAuthFor(t, r, "u@x.io")
	if _, err := r.svc.CompleteTwoFA(ctx, tok, validTOTP, DeviceInfo{}); err != nil {
		t.Fatalf("first use: %v", err)
	}
	tok2 := preAuthFor(t, r, "u@x.io")
	if _, err := r.svc.CompleteTwoFA(ctx, tok2, validTOTP, DeviceInfo{}); !errors.Is(err, ErrTOTPInvalid) {
		t.Errorf("replayed code = %v, want ErrTOTPInvalid", err)
	}
}

func TestCompleteTwoFA_ReplayGuardDiscoveredOnPreAuth(t *testing.T) {
	t.Parallel()
	type guardedPreAuth struct {
		*memPreAuth
		*memReplay
	}
	r := newRig(Config{})
	pa := guardedPreAuth{newPreAuth(), &memReplay{}}
	svc := NewService(r.access, r.refresh, nil, r.backup, nil, nil, nil, r.cache, pa, r.issuer, r.hasher,
		newLookup(totpUser("u")), r.limiter, fakeTOTP{}, r.creds, r.webauthn, Config{})
	if svc.replay == nil {
		t.Fatal("TOTPReplayGuard not discovered on PreAuthStore")
	}
}

func TestVerifyTOTPCode_ReplayAndSealedSecret(t *testing.T) {
	t.Parallel()
	r := newRig(Config{})
	svc := r.svc.WithExtensions(Extensions{TOTPReplayGuard: &memReplay{}, SecretBox: xorBox{}})

	sealed, err := svc.SealTOTPSecret("SECRET")
	if err != nil || sealed != sealedSecretPrefix+"1:secret" {
		t.Fatalf("sealed = %q, %v", sealed, err)
	}
	ok, err := svc.VerifyTOTPCode(ctx, "u", sealed, validTOTP)
	if err != nil || !ok {
		t.Fatalf("first verify = %v, %v", ok, err)
	}
	if ok, _ = svc.VerifyTOTPCode(ctx, "u", sealed, validTOTP); ok {
		t.Error("replay accepted")
	}
	// Legacy plaintext secrets keep working alongside the box.
	if ok, _ = svc.VerifyTOTPCode(ctx, "other", "SECRET", validTOTP); !ok {
		t.Error("plaintext secret rejected with SecretBox configured")
	}
	if !svc.ValidateTOTPCode(sealed, validTOTP) {
		t.Error("ValidateTOTPCode must open sealed secrets")
	}
	if _, err = svc.VerifyTOTPCode(ctx, "u", sealedSecretPrefix+"1:bad", validTOTP); err == nil {
		t.Error("undecryptable secret must error")
	}
	if _, err = r.svc.VerifyTOTPCode(ctx, "u", sealed, validTOTP); err == nil {
		t.Error("sealed secret without SecretBox must error")
	}
	setup, err := svc.GenerateTOTPSetup(ctx, "a@b.c")
	if err != nil || setup.SealedSecret != sealedSecretPrefix+"1:secret" || setup.Secret != "SECRET" {
		t.Errorf("setup = %+v, %v", setup, err)
	}
	plain, _ := r.svc.GenerateTOTPSetup(ctx, "a@b.c")
	if plain.SealedSecret != plain.Secret {
		t.Error("SealedSecret must equal Secret without a box")
	}
}

func TestBackupCodes_NormalizationAndLegacy(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	if err := r.svc.StoreBackupCodes(ctx, "u", []string{"ABCD1234", "WXYZ9876"}); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.ValidateBackupCode(ctx, "u", "abcd-1234"); err != nil {
		t.Errorf("normalized form rejected: %v", err)
	}
	if err := r.svc.ValidateBackupCode(ctx, "u", "ABCD1234"); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Errorf("reuse = %v, want ErrBackupCodeInvalid", err)
	}
	// A hash stored before normalization (raw, lower-case) still validates.
	r.backup.codes["u|"+tokenhash.Sum("legacy-code")] = BackupCode{
		ID:     "legacy",
		UserID: "u",
		Hash:   tokenhash.Sum("legacy-code"),
	}
	if err := r.svc.ValidateBackupCode(ctx, "u", "legacy-code"); err != nil {
		t.Errorf("legacy hash rejected: %v", err)
	}
	r.backup.err = errBoom
	if err := r.svc.ValidateBackupCode(ctx, "u", "x"); !errors.Is(err, errBoom) {
		t.Errorf("store error = %v, want propagated", err)
	}
}

func TestCompleteTwoFA_BackupCodeAndStoreError(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"))
	_ = r.svc.StoreBackupCodes(ctx, "u", []string{"ABCD1234"})
	tok := preAuthFor(t, r, "u@x.io")
	if _, err := r.svc.CompleteTwoFA(ctx, tok, "abcd1234", DeviceInfo{}); err != nil {
		t.Fatalf("backup code: %v", err)
	}
	tok = preAuthFor(t, r, "u@x.io")
	r.backup.err = errBoom
	if _, err := r.svc.CompleteTwoFA(ctx, tok, "000000", DeviceInfo{}); !errors.Is(err, errBoom) {
		t.Errorf("store error = %v, want propagated (not ErrTOTPInvalid)", err)
	}
}

func TestRegenerateBackupCodes(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser("u"), activeUser("plain"))
	codes, err := r.svc.RegenerateBackupCodes(ctx, "u")
	if err != nil || len(codes) != DefaultBackupCodeCount {
		t.Fatalf("codes %v err %v", codes, err)
	}
	if err = r.svc.ValidateBackupCode(ctx, "u", codes[0]); err != nil {
		t.Errorf("regenerated code unusable: %v", err)
	}
	if _, err = r.svc.RegenerateBackupCodes(ctx, "plain"); !errors.Is(err, ErrTOTPNotEnabled) {
		t.Errorf("no TOTP = %v, want ErrTOTPNotEnabled", err)
	}
}

// refreshRig logs u in and returns the rig plus the session's raw refresh token.
func refreshRig(t *testing.T, cfg Config) (r *rig, rawRefresh string) {
	t.Helper()
	r = newRig(cfg, activeUser("u"))
	res, err := r.svc.Authenticate(ctx, "u@x.io", "pw", DeviceInfo{})
	if err != nil {
		t.Fatal(err)
	}
	return r, res.Pair.Refresh
}

func TestRefresh_Rotates(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	pair, err := r.svc.Refresh(ctx, raw, DeviceInfo{})
	if err != nil || pair.Refresh == "" || pair.Refresh == raw {
		t.Fatalf("pair %+v err %v", pair, err)
	}
	if _, err = r.svc.ValidateAccess(ctx, pair.Access); err != nil {
		t.Errorf("new access token invalid: %v", err)
	}
}

func TestRefresh_ReuseRevokesFamily(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
	_, err := r.svc.Refresh(ctx, raw, DeviceInfo{})
	if !errors.Is(err, ErrTokenReuse) {
		t.Fatalf("err = %v, want ErrTokenReuse", err)
	}
	if r.refresh.activeFor("u") != 0 {
		t.Error("reuse must revoke every session")
	}
}

func TestRefresh_ExplicitlyRevokedIsNotTheft(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	// A second, unrelated session must survive.
	other, err := r.svc.Authenticate(ctx, "u@x.io", "pw", DeviceInfo{})
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := r.issuer.ValidateAccess(ctx, other.Pair.Access)
	if err = r.svc.Logout(ctx, claims.TokenID, raw); err != nil {
		t.Fatal(err)
	}
	_, err = r.svc.Refresh(ctx, raw, DeviceInfo{})
	if !errors.Is(err, ErrTokenRevoked) || errors.Is(err, ErrTokenReuse) {
		t.Fatalf("err = %v, want ErrTokenRevoked", err)
	}
	if len(r.refresh.revAll) != 0 || r.refresh.activeFor("u") != 1 {
		t.Errorf("other sessions revoked: revAll=%v active=%d", r.refresh.revAll, r.refresh.activeFor("u"))
	}
}

func TestRefresh_RaceWithLogoutIsNotTheft(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	r.refresh.rotateFn = func() error { // Logout lands between the read and the rotation
		_ = r.refresh.RevokeRefreshToken(ctx, "rt"+"2")
		return nil
	}
	_, err := r.svc.Refresh(ctx, raw, DeviceInfo{})
	if !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("err = %v, want ErrTokenRevoked", err)
	}
	if len(r.refresh.revAll) != 0 {
		t.Error("must not revoke family")
	}
}

func TestRefresh_ErrorMapping(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	if _, err := r.svc.Refresh(ctx, "unknown", DeviceInfo{}); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("unknown = %v, want ErrTokenInvalid", err)
	}
	r.refresh.findErr = errBoom
	_, err := r.svc.Refresh(ctx, raw, DeviceInfo{})
	if !errors.Is(err, errBoom) || errors.Is(err, ErrTokenInvalid) {
		t.Errorf("store error = %v, want propagated", err)
	}
}

func TestRefresh_Expiry(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	h := tokenhash.Sum(raw)
	tok := r.refresh.tokens[h]
	tok.ExpiresAt = time.Now().Add(-time.Second)
	r.refresh.tokens[h] = tok
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("err = %v, want ErrTokenExpired", err)
	}
}

func TestRefresh_MaxSessionAge(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{MaxSessionAge: time.Hour})
	h := tokenhash.Sum(raw)
	tok := r.refresh.tokens[h]
	tok.SessionStartedAt = time.Now().Add(-2 * time.Hour)
	r.refresh.tokens[h] = tok
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("err = %v, want ErrTokenExpired", err)
	}
	if r.refresh.tokens[h].RevokedAt == nil {
		t.Error("over-age token should be revoked")
	}

	// Within the cap the session start is carried to the rotated token.
	r2, raw2 := refreshRig(t, Config{MaxSessionAge: time.Hour})
	start := time.Now().Add(-30 * time.Minute)
	h2 := tokenhash.Sum(raw2)
	tok = r2.refresh.tokens[h2]
	tok.SessionStartedAt = start
	r2.refresh.tokens[h2] = tok
	pair, err := r2.svc.Refresh(ctx, raw2, DeviceInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if got := r2.refresh.tokens[tokenhash.Sum(pair.Refresh)].SessionStartedAt; !got.Equal(start) {
		t.Errorf("session start = %v, want carried %v", got, start)
	}
	// Without a recorded start it falls back to CreatedAt and is then carried.
	r3, raw3 := refreshRig(t, Config{})
	pair, err = r3.svc.Refresh(ctx, raw3, DeviceInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if r3.refresh.tokens[tokenhash.Sum(pair.Refresh)].SessionStartedAt.IsZero() {
		t.Error("session start should fall back to created_at")
	}
}

func TestRefresh_InactiveUser(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	u := r.lookup.byID["u"]
	u.Disabled = true
	r.lookup.byID["u"] = u
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrUserInactive) {
		t.Errorf("disabled = %v, want ErrUserInactive", err)
	}
	u.Disabled, u.Verified = false, false
	r.lookup.byID["u"] = u
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrUserInactive) {
		t.Errorf("unverified = %v, want ErrUserInactive", err)
	}
	delete(r.lookup.byID, "u")
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("deleted user = %v, want ErrTokenInvalid", err)
	}
}

func TestLogoutAndValidateAccess(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	res, _ := r.svc.Authenticate(ctx, "u@x.io", "pw", DeviceInfo{})
	claims, err := r.svc.ValidateAccess(ctx, res.Pair.Access)
	if err != nil || claims.UserID != "u" {
		t.Fatalf("claims %+v err %v", claims, err)
	}
	if err = r.svc.Logout(ctx, claims.TokenID, raw); err != nil {
		t.Fatal(err)
	}
	if _, err = r.svc.ValidateAccess(ctx, res.Pair.Access); !errors.Is(err, ErrTokenRevoked) {
		t.Errorf("revoked access = %v, want ErrTokenRevoked", err)
	}
	if r.refresh.tokens[tokenhash.Sum(raw)].RevokedAt == nil {
		t.Error("refresh token not revoked by Logout")
	}
	// Logging out with an unknown refresh token is fine.
	if err = r.svc.Logout(ctx, claims.TokenID, "unknown"); err != nil {
		t.Errorf("unknown refresh on logout = %v", err)
	}
	r.issuer.valErr = ErrTokenExpired
	if _, err = r.svc.ValidateAccess(ctx, "x"); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("issuer error = %v", err)
	}
}

func TestConsumeOTT(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"))
	raw, err := r.svc.IssueOTT(ctx, "u", OTTPasswordReset, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.svc.ConsumeOTT(ctx, raw, OTTEmailVerification); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("wrong kind = %v, want ErrTokenInvalid", err)
	}
	if _, err = r.svc.ConsumeOTT(ctx, "nope", OTTPasswordReset); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("unknown = %v, want ErrTokenInvalid", err)
	}
	if uid, err := r.svc.ConsumeOTT(ctx, raw, OTTPasswordReset); err != nil || uid != "u" {
		t.Errorf("consume = %q, %v", uid, err)
	}
	if _, err = r.svc.ConsumeOTT(ctx, raw, OTTPasswordReset); !errors.Is(err, ErrTokenUsed) {
		t.Errorf("second consume = %v, want ErrTokenUsed", err)
	}
	expired, _ := r.svc.IssueOTT(ctx, "u", OTTEmailChange, -time.Minute)
	if _, err = r.svc.ConsumeOTT(ctx, expired, OTTEmailChange); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("expired = %v, want ErrTokenExpired", err)
	}
}

func TestPermCache_HitMissInvalidate(t *testing.T) {
	t.Parallel()
	r := newRig(Config{})
	for range 2 {
		got, err := r.svc.GetPermissionsForUser(ctx, "u")
		if err != nil || len(got) != 1 {
			t.Fatalf("got %v, %v", got, err)
		}
	}
	if r.perms.calls != 1 {
		t.Errorf("db calls = %d, want 1 (second read cached)", r.perms.calls)
	}
	if err := r.svc.InvalidatePermCache(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	_, _ = r.svc.GetPermissionsForUser(ctx, "u")
	if r.perms.calls != 2 {
		t.Errorf("db calls = %d, want 2 after invalidate", r.perms.calls)
	}
}

func TestInvalidateAllPermCache(t *testing.T) {
	t.Parallel()
	r := newRig(Config{})
	_, _ = r.svc.GetPermissionsForUser(ctx, "a")
	_, _ = r.svc.GetPermissionsForUser(ctx, "b")
	if err := r.svc.InvalidateAllPermCache(ctx); err != nil {
		t.Fatal(err)
	}
	_, _ = r.svc.GetPermissionsForUser(ctx, "a")
	if r.perms.calls != 3 {
		t.Errorf("db calls = %d, want 3", r.perms.calls)
	}
	bare := NewService(
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		barePermCache{},
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		Config{},
	)
	if err := bare.InvalidateAllPermCache(ctx); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unsupported cache = %v, want ErrUnsupported", err)
	}
}

func regUser(r *rig) { r.creds.list = []Credential{{ID: "c1", UserID: "u"}} }

func TestWebAuthnLogin_NoEnumeration(t *testing.T) {
	t.Parallel()
	dis, unv := activeUser("dis"), activeUser("unv")
	dis.Disabled, unv.Verified = true, false
	r := newRig(Config{}, activeUser("u"), activeUser("nocred"), dis, unv)
	r.creds.list = []Credential{{ID: "c1", UserID: "u"}, {ID: "c2", UserID: "dis"}, {ID: "c3", UserID: "unv"}}
	for _, email := range []string{"ghost@x.io", "nocred@x.io", "dis@x.io", "unv@x.io"} {
		if _, _, err := r.svc.BeginWebAuthnLogin(ctx, email); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s = %v, want ErrInvalidCredentials", email, err)
		}
	}
	if _, cer, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io"); err != nil || cer.UserID != "u" {
		t.Errorf("valid begin = %+v, %v", cer, err)
	}
}

func TestWebAuthnFinishLogin(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"))
	regUser(r)
	res, err := r.svc.FinishWebAuthnLoginFor(ctx, "", LoginCeremony{UserID: "u", State: []byte("s")}, nil, DeviceInfo{})
	if err != nil || res.Pair == nil {
		t.Fatalf("res %+v err %v", res, err)
	}
	if r.creds.signCount["c1"] != 7 {
		t.Errorf("sign count = %v", r.creds.signCount)
	}

	r.webauthn.finishLoginErr = ErrWebAuthnVerificationFailed
	if _, err = r.svc.FinishWebAuthnLoginFor(
		ctx, "",
		LoginCeremony{UserID: "u"},
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("verification failure = %v", err)
	}

	for name, mut := range map[string]func(*UserIdentity){
		"disabled":   func(u *UserIdentity) { u.Disabled = true },
		"unverified": func(u *UserIdentity) { u.Verified = false },
	} {
		u := activeUser("u")
		mut(&u)
		r.lookup.byID["u"] = u
		if _, err = r.svc.FinishWebAuthnLoginFor(
			ctx, "",
			LoginCeremony{UserID: "u"},
			nil,
			DeviceInfo{},
		); !errors.Is(
			err,
			ErrUserInactive,
		) {
			t.Errorf("%s = %v, want ErrUserInactive", name, err)
		}
	}
	delete(r.lookup.byID, "u")
	if _, err = r.svc.FinishWebAuthnLoginFor(
		ctx, "",
		LoginCeremony{UserID: "u"},
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("unknown user = %v", err)
	}
}

func TestWebAuthnCeremonyStore_SingleUse(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"))
	regUser(r)
	r.svc = r.svc.WithExtensions(Extensions{CeremonyStore: &memCeremonies{}})

	_, cer, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io")
	if err != nil || !strings.HasPrefix(cer.ID, ceremonyIDPrefixLogin) {
		t.Fatalf("begin = %+v, %v", cer, err)
	}
	// The caller's copy of state/user is ignored in favor of the store's.
	forged := LoginCeremony{ID: cer.ID, UserID: "attacker", State: []byte("forged")}
	if _, err = r.svc.FinishWebAuthnLoginFor(ctx, "", forged, nil, DeviceInfo{}); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if r.webauthn.lastLogin.UserID != "u" || string(r.webauthn.lastLogin.State) != "login-state" {
		t.Errorf("finish used caller data: %+v", r.webauthn.lastLogin)
	}
	if _, err = r.svc.FinishWebAuthnLoginFor(
		ctx,
		"",
		cer,
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("replayed ceremony = %v, want ErrWebAuthnVerificationFailed", err)
	}
	if _, err = r.svc.FinishWebAuthnLoginFor(
		ctx, "",
		LoginCeremony{UserID: "u"},
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("missing ID = %v, want ErrWebAuthnVerificationFailed", err)
	}

	// A registration ceremony cannot be replayed as a login.
	_, reg, err := r.svc.BeginWebAuthnRegistration(ctx, "u", "n", "d")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.svc.FinishWebAuthnLoginFor(
		ctx, "",
		LoginCeremony{ID: reg.ID},
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("cross-kind = %v", err)
	}
	if err = r.svc.FinishWebAuthnRegistrationFor(ctx, reg.UserID, reg, nil); err != nil {
		t.Fatalf("finish registration: %v", err)
	}
	if err = r.svc.FinishWebAuthnRegistrationFor(
		ctx,
		reg.UserID,
		reg,
		nil,
	); !errors.Is(
		err,
		ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("registration replay = %v", err)
	}
}

func TestWebAuthnRegistration_NoStoreKeepsBehaviour(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"))
	_, cer, err := r.svc.BeginWebAuthnRegistration(ctx, "u", "n", "d")
	if err != nil || cer.ID != "" {
		t.Fatalf("cer = %+v, %v", cer, err)
	}
	if err = r.svc.FinishWebAuthnRegistrationFor(ctx, cer.UserID, cer, nil); err != nil {
		t.Fatal(err)
	}
	if len(r.creds.list) != 1 || r.creds.list[0].UserID != "u" {
		t.Errorf("credential not saved for user: %+v", r.creds.list)
	}
}

func TestWebAuthnRegistration_MaxCredentials(t *testing.T) {
	t.Parallel()
	r := newRig(Config{MaxCredentialsPerUser: 1}, activeUser("u"))
	if _, cer, err := r.svc.BeginWebAuthnRegistration(ctx, "u", "n", "d"); err != nil {
		t.Fatal(err)
	} else if err = r.svc.FinishWebAuthnRegistrationFor(ctx, cer.UserID, cer, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.svc.BeginWebAuthnRegistration(ctx, "u", "n", "d"); !errors.Is(err, ErrTooManyCredentials) {
		t.Errorf("begin at cap = %v, want ErrTooManyCredentials", err)
	}
	if err := r.svc.FinishWebAuthnRegistrationFor(
		ctx, "u",
		RegistrationCeremony{UserID: "u"},
		nil,
	); !errors.Is(
		err,
		ErrTooManyCredentials,
	) {
		t.Errorf("finish at cap = %v, want ErrTooManyCredentials", err)
	}
}

func TestRefresh_ReuseInsideTheGraceWindowIsNotTheft(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{RefreshReuseGrace: time.Minute})
	pair, err := r.svc.Refresh(ctx, raw, DeviceInfo{})
	if err != nil {
		t.Fatal(err)
	}
	// A second tab presents the token the first one just rotated.
	if _, err = r.svc.Refresh(
		ctx,
		raw,
		DeviceInfo{},
	); !errors.Is(err, ErrTokenRotated) ||
		errors.Is(err, ErrTokenReuse) {
		t.Fatalf("err = %v, want ErrTokenRotated", err)
	}
	if len(r.refresh.revAll) != 0 || r.refresh.activeFor("u") != 1 {
		t.Fatalf("the session must survive: revAll=%v active=%d", r.refresh.revAll, r.refresh.activeFor("u"))
	}
	// The winning request's token keeps working.
	if _, err = r.svc.Refresh(ctx, pair.Refresh, DeviceInfo{}); err != nil {
		t.Errorf("new token = %v, want it usable", err)
	}
}

func TestRefresh_ReuseAfterTheGraceWindowIsTheft(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{RefreshReuseGrace: time.Minute})
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
	old := r.refresh.tokens[tokenhash.Sum(raw)]
	rotatedAt := time.Now().Add(-2 * time.Minute)
	old.RevokedAt = &rotatedAt
	r.refresh.tokens[tokenhash.Sum(raw)] = old

	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrTokenReuse) {
		t.Fatalf("err = %v, want ErrTokenReuse", err)
	}
	if r.refresh.activeFor("u") != 0 {
		t.Error("reuse past the window must revoke every session")
	}
}

func TestRefresh_NoGraceByDefault(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrTokenReuse) {
		t.Fatalf("err = %v, want ErrTokenReuse without a window", err)
	}
}

func TestRefresh_ConcurrentRotationInsideTheWindow(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{RefreshReuseGrace: time.Minute})
	nested := false
	r.refresh.rotateFn = func() error { // the other tab wins between our read and our rotation
		if nested {
			return nil
		}
		nested = true
		_, err := r.svc.Refresh(ctx, raw, DeviceInfo{})

		return err
	}
	if _, err := r.svc.Refresh(ctx, raw, DeviceInfo{}); !errors.Is(err, ErrTokenRotated) {
		t.Fatalf("err = %v, want ErrTokenRotated for the loser of the race", err)
	}
	if len(r.refresh.revAll) != 0 || r.refresh.activeFor("u") != 1 {
		t.Errorf("the winner's session must survive: revAll=%v active=%d", r.refresh.revAll, r.refresh.activeFor("u"))
	}
}

func TestGenerateTOTPSetup_BackupCodeCountIsConfigurable(t *testing.T) {
	t.Parallel()
	r := newRig(Config{BackupCodeCount: 3}, activeUser("u"))
	setup, err := r.svc.GenerateTOTPSetup(ctx, "u@x.io")
	if err != nil {
		t.Fatal(err)
	}
	if len(setup.BackupCodes) != 3 {
		t.Errorf("backup codes = %d, want 3", len(setup.BackupCodes))
	}

	// A non-positive value keeps the default.
	r = newRig(Config{BackupCodeCount: -1}, activeUser("u"))
	setup, err = r.svc.GenerateTOTPSetup(ctx, "u@x.io")
	if err != nil {
		t.Fatal(err)
	}
	if len(setup.BackupCodes) != DefaultBackupCodeCount {
		t.Errorf("backup codes = %d, want the default %d", len(setup.BackupCodes), DefaultBackupCodeCount)
	}
}
