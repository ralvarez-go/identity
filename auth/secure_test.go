package auth

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

var (
	testPepper  = bytes.Repeat([]byte{0x42}, 32)
	testPepper2 = bytes.Repeat([]byte{0x43}, 32)
	testSignKey = bytes.Repeat([]byte{0x24}, 32)
)

// lockedBackup is a concurrency-safe single-user backup store.
type lockedBackup struct {
	codes map[string]*BackupCode // by hash
	mu    sync.Mutex
}

func (b *lockedBackup) SaveBackupCodes(_ context.Context, userID string, hashes []string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.codes = map[string]*BackupCode{}
	for i, h := range hashes {
		b.codes[h] = &BackupCode{ID: userID + string(rune('a'+i)), UserID: userID, Hash: h}
	}
	return nil
}

func (b *lockedBackup) DeleteAllBackupCodes(context.Context, string) error { return nil }

func (b *lockedBackup) FindBackupCodeByHash(_ context.Context, _, hash string) (BackupCode, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.codes[hash]
	if !ok {
		return BackupCode{}, ErrNotFound
	}
	return *c, nil
}

func (b *lockedBackup) MarkBackupCodeUsed(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.codes {
		if c.ID == id {
			if c.UsedAt != nil {
				return ErrBackupCodeInvalid
			}
			now := time.Now()
			c.UsedAt = &now
			return nil
		}
	}
	return ErrBackupCodeInvalid
}

func TestBackupCodes_NewCodesAre16CharsAndPepperedHashDiffers(t *testing.T) {
	t.Parallel()
	r := newRig(Config{BackupCodePepper: testPepper}, totpUser(userA))
	codes, err := r.svc.RegenerateBackupCodes(ctx, userA)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range codes {
		plain := normalizeBackupCode(c)
		if len(plain) != 16 || !newBackupCodeRE.MatchString(c) {
			t.Fatalf("bad code %q", c)
		}
		if _, ok := r.backup.codes[userA+"|"+tokenhash.Sum(plain)]; ok {
			t.Fatal("peppered config stored a plain SHA-256")
		}
		h := r.svc.hashBackupCode(plain)
		if !strings.HasPrefix(h, "h2:") || h == tokenhash.Sum(plain) {
			t.Fatalf("hash %q not peppered", h)
		}
		if _, ok := r.backup.codes[userA+"|"+h]; !ok {
			t.Fatal("peppered hash not stored")
		}
	}
	if err = r.svc.ValidateBackupCode(ctx, userA, strings.ToLower(codes[0])); err != nil {
		t.Fatalf("valid peppered code rejected: %v", err)
	}
	if err = r.svc.ValidateBackupCode(ctx, userA, codes[0]); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Fatalf("reuse = %v", err)
	}
}

func TestBackupCodes_BackupCodeLengthConfig(t *testing.T) {
	t.Parallel()
	codes, err := generateBackupCodes(3, 20)
	if err != nil || len(normalizeBackupCode(codes[0])) != 20 {
		t.Fatalf("len: %v %v", codes, err)
	}
	codes, _ = generateBackupCodes(1, 3)
	if len(normalizeBackupCode(codes[0])) != MinBackupCodeLength {
		t.Fatal("not clamped up")
	}
}

func TestBackupCodes_WrongPepperFails(t *testing.T) {
	t.Parallel()
	r := newRig(Config{BackupCodePepper: testPepper}, totpUser(userA))
	codes, _ := r.svc.RegenerateBackupCodes(ctx, userA)
	other := newRig(Config{BackupCodePepper: testPepper2}, totpUser(userA))
	other.backup.codes = r.backup.codes
	if err := other.svc.ValidateBackupCode(ctx, userA, codes[0]); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Fatalf("wrong pepper = %v", err)
	}
	noPepper := newRig(Config{}, totpUser(userA))
	noPepper.backup.codes = r.backup.codes
	if err := noPepper.svc.ValidateBackupCode(ctx, userA, codes[0]); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Fatalf("no pepper = %v", err)
	}
}

func TestBackupCodes_ShortPepperRejected(t *testing.T) {
	t.Parallel()
	r := newRig(Config{BackupCodePepper: []byte("short")}, totpUser(userA))
	if _, err := r.svc.RegenerateBackupCodes(ctx, userA); !errors.Is(err, ErrKeyTooShort) {
		t.Fatalf("regenerate = %v", err)
	}
	if err := r.svc.Validate(); !errors.Is(err, ErrKeyTooShort) {
		t.Fatalf("Validate = %v", err)
	}
}

func TestBackupCodes_LegacyStillValidatesWithPepperAndIsSingleUse(t *testing.T) {
	t.Parallel()
	r := newRig(Config{BackupCodePepper: testPepper}, totpUser(userA))
	if err := r.backup.SaveBackupCodes(ctx, userA, []string{tokenhash.Sum("ABCD2345")}); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.ValidateBackupCode(ctx, userA, "abcd-2345"); err != nil {
		t.Fatalf("legacy rejected under pepper: %v", err)
	}
	if err := r.svc.ValidateBackupCode(ctx, userA, "ABCD2345"); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Fatalf("legacy reuse = %v", err)
	}
}

func TestBackupCodes_RegenerationReplacesOldCodes(t *testing.T) {
	t.Parallel()
	r := newRig(Config{BackupCodePepper: testPepper}, totpUser(userA))
	first, _ := r.svc.RegenerateBackupCodes(ctx, userA)
	second, _ := r.svc.RegenerateBackupCodes(ctx, userA)
	if err := r.svc.ValidateBackupCode(ctx, userA, first[0]); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Fatalf("old code after regeneration = %v", err)
	}
	if err := r.svc.ValidateBackupCode(ctx, userA, second[0]); err != nil {
		t.Fatal(err)
	}
}

func TestBackupCodes_ConcurrentDoubleUse(t *testing.T) {
	t.Parallel()
	store := &lockedBackup{}
	r := newRig(Config{BackupCodePepper: testPepper}, totpUser(userA))
	svc := NewService(r.access, r.refresh, &memOTT{}, store, nil, nil, r.perms, r.cache, r.preAuth,
		r.issuer, r.hasher, r.lookup, r.limiter, fakeTOTP{}, r.creds, r.webauthn,
		Config{BackupCodePepper: testPepper})
	codes, err := svc.RegenerateBackupCodes(ctx, userA)
	if err != nil {
		t.Fatal(err)
	}
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if svc.ValidateBackupCode(ctx, userA, codes[0]) == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d concurrent successes, want 1", ok.Load())
	}
}

// --- WebAuthn ceremonies ---

func TestCeremony_RequireStoreFailsClosed(t *testing.T) {
	t.Parallel()
	r := newRig(Config{RequireCeremonyStore: true}, activeUser("u"))
	regUser(r)
	if err := r.svc.Validate(); !errors.Is(err, ErrCeremonyStoreRequired) {
		t.Fatalf("Validate = %v", err)
	}
	if _, _, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io"); !errors.Is(err, ErrCeremonyStoreRequired) {
		t.Fatalf("BeginLogin = %v", err)
	}
	if _, _, err := r.svc.BeginWebAuthnRegistration(ctx, "u", "n", "N"); !errors.Is(err, ErrCeremonyStoreRequired) {
		t.Fatalf("BeginReg = %v", err)
	}
	if err := r.svc.FinishWebAuthnRegistration(
		ctx,
		RegistrationCeremony{UserID: "u"},
		nil,
	); !errors.Is(
		err,
		ErrCeremonyStoreRequired,
	) {
		t.Fatalf("FinishReg = %v", err)
	}
	if _, err := r.svc.FinishWebAuthnLogin(
		ctx,
		LoginCeremony{UserID: "u"},
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrCeremonyStoreRequired,
	) {
		t.Fatalf("FinishLogin = %v", err)
	}

	wired := r.svc.WithExtensions(Extensions{CeremonyStore: &memCeremonies{}})
	if err := wired.Validate(); err != nil {
		t.Fatalf("Validate with store = %v", err)
	}
	if _, _, err := wired.BeginWebAuthnLogin(ctx, "u@x.io"); err != nil {
		t.Fatal(err)
	}
}

func TestCeremony_DefaultBehaviourUnchanged(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"))
	regUser(r)
	if err := r.svc.Validate(); err != nil {
		t.Fatal(err)
	}
	_, c, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io")
	if err != nil || len(c.Signature) != 0 || !c.ExpiresAt.IsZero() {
		t.Fatalf("default mode must be unsigned: %+v %v", c, err)
	}
	if _, err = r.svc.FinishWebAuthnLogin(ctx, c, nil, DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
}

func TestCeremony_SignedLoginRejectsTamperAndExpiry(t *testing.T) {
	t.Parallel()
	r := newRig(Config{CeremonySigningKey: testSignKey}, activeUser("u"))
	regUser(r)
	_, c, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io")
	if err != nil || len(c.Signature) == 0 {
		t.Fatalf("not signed: %+v %v", c, err)
	}
	if _, err = r.svc.FinishWebAuthnLogin(ctx, c, nil, DeviceInfo{}); err != nil {
		t.Fatalf("untouched ceremony rejected: %v", err)
	}

	tamperedState := c
	tamperedState.State = []byte(`{"userVerification":"discouraged"}`)
	tamperedUser := c
	tamperedUser.UserID = "someone-else"
	unsigned := c
	unsigned.Signature = nil
	later := c
	later.ExpiresAt = c.ExpiresAt.Add(time.Hour)
	for name, cer := range map[string]LoginCeremony{
		"state": tamperedState, "user": tamperedUser, "stripped": unsigned, "expiry": later,
	} {
		_, err = r.svc.FinishWebAuthnLogin(ctx, cer, nil, DeviceInfo{})
		if !errors.Is(err, ErrCeremonyTampered) || !errors.Is(err, ErrWebAuthnVerificationFailed) {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	r.svc.clock = func() time.Time { return time.Now().Add(DefaultCeremonyTTL + time.Minute) }
	if _, err = r.svc.FinishWebAuthnLogin(ctx, c, nil, DeviceInfo{}); !errors.Is(err, ErrCeremonyTampered) {
		t.Errorf("expired: %v", err)
	}
}

func TestCeremony_SignedRegistrationRejectsTamperAndKindSwap(t *testing.T) {
	t.Parallel()
	r := newRig(Config{CeremonySigningKey: testSignKey}, activeUser("u"))
	regUser(r)
	_, reg, err := r.svc.BeginWebAuthnRegistration(ctx, "u", "n", "N")
	if err != nil || len(reg.Signature) == 0 {
		t.Fatal(err)
	}
	bad := reg
	bad.State = append([]byte("x"), reg.State...)
	if err = r.svc.FinishWebAuthnRegistration(ctx, bad, nil); !errors.Is(err, ErrCeremonyTampered) {
		t.Fatalf("tampered = %v", err)
	}
	// A login ceremony signature must not validate as a registration one.
	_, login, _ := r.svc.BeginWebAuthnLogin(ctx, "u@x.io")
	swap := RegistrationCeremony{
		UserID:    login.UserID,
		State:     login.State,
		ExpiresAt: login.ExpiresAt,
		Signature: login.Signature,
	}
	if err = r.svc.FinishWebAuthnRegistration(ctx, swap, nil); !errors.Is(err, ErrCeremonyTampered) {
		t.Fatalf("kind swap = %v", err)
	}
	if err = r.svc.FinishWebAuthnRegistration(ctx, reg, nil); err != nil {
		t.Fatalf("valid = %v", err)
	}
}

func TestCeremony_ShortSigningKeyRejected(t *testing.T) {
	t.Parallel()
	r := newRig(Config{CeremonySigningKey: []byte("short")}, activeUser("u"))
	regUser(r)
	if _, _, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io"); !errors.Is(err, ErrKeyTooShort) {
		t.Fatalf("Begin = %v", err)
	}
	if err := r.svc.Validate(); !errors.Is(err, ErrKeyTooShort) {
		t.Fatalf("Validate = %v", err)
	}
}

func TestCeremony_StoreTakesPrecedenceOverSigning(t *testing.T) {
	t.Parallel()
	r := newRig(Config{CeremonySigningKey: testSignKey, RequireCeremonyStore: true}, activeUser("u"))
	regUser(r)
	svc := r.svc.WithExtensions(Extensions{CeremonyStore: &memCeremonies{}})
	_, c, err := svc.BeginWebAuthnLogin(ctx, "u@x.io")
	if err != nil || len(c.Signature) != 0 {
		t.Fatalf("store mode should not sign: %+v %v", c, err)
	}
	if _, err = svc.FinishWebAuthnLogin(ctx, c, nil, DeviceInfo{}); err != nil {
		t.Fatal(err)
	}
}

// --- user-bound finish ---

func TestFinishWebAuthnRegistrationFor(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"), activeUser("v"))
	svc := r.svc.WithExtensions(Extensions{CeremonyStore: &memCeremonies{}})
	begin := func() RegistrationCeremony {
		_, c, err := svc.BeginWebAuthnRegistration(ctx, "u", "n", "N")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, other := range []string{"v", ""} {
		c := begin()
		err := svc.FinishWebAuthnRegistrationFor(ctx, other, c, nil)
		if !errors.Is(err, ErrCeremonyUserMismatch) || !errors.Is(err, ErrWebAuthnVerificationFailed) {
			t.Fatalf("user %q: err = %v", other, err)
		}
		if len(r.creds.list) != 0 {
			t.Fatal("credential saved despite mismatch")
		}
		// the ceremony was consumed
		if err = svc.FinishWebAuthnRegistrationFor(ctx, "u", c, nil); !errors.Is(err, ErrWebAuthnVerificationFailed) {
			t.Fatalf("replay after mismatch = %v", err)
		}
	}
	if err := svc.FinishWebAuthnRegistrationFor(ctx, "u", begin(), nil); err != nil {
		t.Fatalf("match rejected: %v", err)
	}
	if len(r.creds.list) != 1 || r.creds.list[0].UserID != "u" {
		t.Fatalf("creds = %+v", r.creds.list)
	}
	// Old method keeps trusting the ceremony.
	if err := svc.FinishWebAuthnRegistration(
		ctx,
		begin(),
		nil,
	); err != nil {
		t.Fatalf("legacy finish = %v", err)
	}
}

func TestFinishWebAuthnLoginFor(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, activeUser("u"), activeUser("v"))
	regUser(r)
	svc := r.svc.WithExtensions(Extensions{CeremonyStore: &memCeremonies{}})
	begin := func() LoginCeremony {
		_, c, err := svc.BeginWebAuthnLogin(ctx, "u@x.io")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	_, err := svc.FinishWebAuthnLoginFor(ctx, "v", begin(), nil, DeviceInfo{})
	if !errors.Is(err, ErrCeremonyUserMismatch) || !errors.Is(err, ErrWebAuthnVerificationFailed) {
		t.Fatalf("mismatch = %v", err)
	}
	if res, err := svc.FinishWebAuthnLoginFor(ctx, "u", begin(), nil, DeviceInfo{}); err != nil || res.Pair == nil {
		t.Fatalf("match = %v", err)
	}
	if _, err = svc.FinishWebAuthnLoginFor(ctx, "", begin(), nil, DeviceInfo{}); err != nil {
		t.Fatalf("empty expected (discoverable) = %v", err)
	}
	if _, err = svc.FinishWebAuthnLogin(
		ctx,
		begin(),
		nil,
		DeviceInfo{},
	); err != nil {
		t.Fatalf("legacy finish = %v", err)
	}
}

func TestServiceImplementsForInterfaces(t *testing.T) {
	t.Parallel()
	var _ WebAuthnEnrollerFor = (*Service)(nil)
	var _ WebAuthnAuthenticatorFor = (*Service)(nil)
}

func TestCeremony_KeyRotation(t *testing.T) {
	t.Parallel()
	k2 := bytes.Repeat([]byte{2}, 32)
	k3 := bytes.Repeat([]byte{3}, 32)

	// A ceremony signed before the keyring, with the bare legacy key.
	before := newRig(Config{CeremonySigningKey: testSignKey}, activeUser("u"))
	regUser(before)
	_, legacy, err := before.svc.BeginWebAuthnLogin(ctx, "u@x.io")
	if err != nil || len(legacy.Signature) != ceremonyMACLen {
		t.Fatalf("legacy signature = %d bytes, %v", len(legacy.Signature), err)
	}

	// The keyring is added and v2 becomes current; the legacy key stays for
	// the ceremonies already in flight.
	r := newRig(Config{
		CeremonySigningKey:        testSignKey,
		CeremonySigningKeys:       map[int][]byte{2: k2, 3: k3},
		CeremonySigningKeyVersion: 2,
	}, activeUser("u"))
	regUser(r)
	if err = r.svc.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	if _, err = r.svc.FinishWebAuthnLogin(ctx, legacy, nil, DeviceInfo{}); err != nil {
		t.Fatalf("a legacy ceremony must verify during rotation: %v", err)
	}
	_, fresh, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io")
	if err != nil || len(fresh.Signature) != ceremonyVersionLen+ceremonyMACLen {
		t.Fatalf("fresh signature = %d bytes, %v", len(fresh.Signature), err)
	}
	if v := binary.BigEndian.Uint32(fresh.Signature); v != 2 {
		t.Fatalf("signed with version %d, want 2", v)
	}
	if _, err = r.svc.FinishWebAuthnLogin(ctx, fresh, nil, DeviceInfo{}); err != nil {
		t.Fatalf("fresh ceremony rejected: %v", err)
	}

	// The current version moves to 3: a v2 ceremony still verifies.
	next := newRig(Config{
		CeremonySigningKeys:       map[int][]byte{2: k2, 3: k3},
		CeremonySigningKeyVersion: 3,
	}, activeUser("u"))
	regUser(next)
	if _, err = next.svc.FinishWebAuthnLogin(ctx, fresh, nil, DeviceInfo{}); err != nil {
		t.Fatalf("v2 ceremony must verify while v2 is in the keyring: %v", err)
	}
	if _, err = next.svc.FinishWebAuthnLogin(ctx, legacy, nil, DeviceInfo{}); !errors.Is(err, ErrCeremonyTampered) {
		t.Errorf("legacy ceremony without the legacy key: %v, want ErrCeremonyTampered", err)
	}

	// v2 retired: its ceremonies are rejected, and so is a forged version.
	retired := newRig(Config{
		CeremonySigningKeys:       map[int][]byte{3: k3},
		CeremonySigningKeyVersion: 3,
	}, activeUser("u"))
	regUser(retired)
	forgedVersion := fresh
	forgedVersion.Signature = bytes.Clone(fresh.Signature)
	binary.BigEndian.PutUint32(forgedVersion.Signature, 3)
	flipped := fresh
	flipped.Signature = bytes.Clone(fresh.Signature)
	flipped.Signature[len(flipped.Signature)-1] ^= 1
	truncated := fresh
	truncated.Signature = fresh.Signature[:len(fresh.Signature)-1]
	for name, cer := range map[string]LoginCeremony{
		"retired version": fresh, "forged version": forgedVersion, "flipped": flipped, "truncated": truncated,
	} {
		_, err = retired.svc.FinishWebAuthnLogin(ctx, cer, nil, DeviceInfo{})
		if !errors.Is(err, ErrCeremonyTampered) || !errors.Is(err, ErrWebAuthnVerificationFailed) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	forgedVersion.UserID = "someone-else"
	if _, err = next.svc.FinishWebAuthnLogin(
		ctx,
		forgedVersion,
		nil,
		DeviceInfo{},
	); !errors.Is(
		err,
		ErrCeremonyTampered,
	) {
		t.Errorf("forged: err = %v", err)
	}
}

func TestCeremony_KeyringValidation(t *testing.T) {
	t.Parallel()
	good := bytes.Repeat([]byte{2}, 32)
	for name, cfg := range map[string]struct {
		want    error
		keys    map[int][]byte
		current int
	}{
		"current missing": {ErrUnknownKeyVersion, map[int][]byte{2: good}, 3},
		"current unset":   {ErrUnknownKeyVersion, map[int][]byte{2: good}, 0},
		"version zero":    {ErrUnknownKeyVersion, map[int][]byte{0: good}, 0},
		"short key":       {ErrKeyTooShort, map[int][]byte{2: []byte("short")}, 2},
	} {
		r := newRig(Config{CeremonySigningKeys: cfg.keys, CeremonySigningKeyVersion: cfg.current}, activeUser("u"))
		regUser(r)
		if err := r.svc.Validate(); !errors.Is(err, cfg.want) {
			t.Errorf("%s: Validate = %v, want %v", name, err, cfg.want)
		}
		if _, _, err := r.svc.BeginWebAuthnLogin(ctx, "u@x.io"); !errors.Is(err, cfg.want) {
			t.Errorf("%s: Begin = %v, want %v", name, err, cfg.want)
		}
	}
}
