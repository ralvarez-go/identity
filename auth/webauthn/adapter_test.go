package webauthn

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go.ralva.dev/identity/v3/auth"
)

var goodID = base64.RawURLEncoding.EncodeToString([]byte("credential-id"))

func newAdapter(t *testing.T, requireUV bool) *Adapter {
	t.Helper()
	a, err := New(Config{
		RPID: "localhost", RPDisplayName: "Test", RPOrigins: []string{"http://localhost"},
		RequireUserVerification: requireUV,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func cred(id string) auth.Credential {
	return auth.Credential{ID: id, PublicKey: []byte{1}, UserID: "u"}
}

func TestBeginLogin_UserVerification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		want      string
		requireUV bool
	}{{`"rpId":"localhost"`, false}, {`"userVerification":"required"`, true}} {
		opts, cer, err := newAdapter(t, tc.requireUV).BeginLogin("u", []auth.Credential{cred(goodID)})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(opts, []byte(tc.want)) {
			t.Errorf("requireUV=%v options %s lack %s", tc.requireUV, opts, tc.want)
		}
		if !tc.requireUV && bytes.Contains(opts, []byte("userVerification")) {
			t.Errorf("default must not add userVerification: %s", opts)
		}
		if cer.UserID != "u" || len(cer.State) == 0 {
			t.Errorf("ceremony = %+v", cer)
		}
	}
}

func TestBeginLogin_BadCredentialIDIsError(t *testing.T) {
	t.Parallel()
	a := newAdapter(t, false)
	if _, _, err := a.BeginLogin("u", []auth.Credential{cred("!!not base64!!")}); err == nil {
		t.Error("BeginLogin accepted an undecodable credential ID")
	}
	if _, _, err := a.BeginRegistration("u", "n", "d", []auth.Credential{cred("%%")}); err == nil {
		t.Error("BeginRegistration accepted an undecodable credential ID")
	}
	if _, _, err := a.FinishLogin(auth.LoginCeremony{UserID: "u", State: []byte("{}")},
		[]auth.Credential{cred("%%")}, []byte("{}")); err == nil {
		t.Error("FinishLogin accepted an undecodable credential ID")
	}
}

func TestFinish_InvalidInputIsVerificationFailure(t *testing.T) {
	t.Parallel()
	a := newAdapter(t, false)
	_, cer, err := a.BeginLogin("u", []auth.Credential{cred(goodID)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = a.FinishLogin(
		auth.LoginCeremony{UserID: "u", State: []byte("nope")},
		nil,
		nil,
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("bad state = %v", err)
	}
	if _, _, err = a.FinishLogin(
		cer,
		[]auth.Credential{cred(goodID)},
		[]byte("garbage"),
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("bad assertion = %v", err)
	}
	if _, err = a.FinishRegistration(
		auth.RegistrationCeremony{UserID: "u", State: []byte("nope")},
		nil,
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("bad registration state = %v", err)
	}
}

func TestCredentialIDCodec(t *testing.T) {
	t.Parallel()
	if got, err := decodeCredentialID(goodID); err != nil || string(got) != "credential-id" {
		t.Errorf("decode = %q, %v", got, err)
	}
	if _, err := decodeCredentialID("a b"); err == nil || !strings.Contains(err.Error(), "decode credential id") {
		t.Errorf("decode invalid = %v", err)
	}
	if encodeCredentialID([]byte("credential-id")) != goodID {
		t.Error("encode mismatch")
	}
}

// TestBegin_StampsEnforcedExpiry proves ceremony timeouts are enforced
// server-side: the ceremony state carries a future expiry, so it lapses even
// when the caller holds it without a CeremonyStore.
func TestBegin_StampsEnforcedExpiry(t *testing.T) {
	t.Parallel()
	a := newAdapter(t, false)

	_, reg, err := a.BeginRegistration("u1", "u1@x.io", "U1", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	_, login, err := a.BeginLogin("u1", []auth.Credential{cred(goodID)})
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	for name, state := range map[string][]byte{"registration": reg.State, "login": login.State} {
		var sd struct {
			Expires time.Time `json:"expires"`
		}
		if err := json.Unmarshal(state, &sd); err != nil {
			t.Fatalf("%s: decode state: %v", name, err)
		}
		if !sd.Expires.After(time.Now()) {
			t.Errorf("%s ceremony expires = %v, want a future time (Enforce)", name, sd.Expires)
		}
	}
}

func TestResidentKey_ShapesTheRegistrationOptions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		want string
		rk   ResidentKeyRequirement
	}{{`"residentKey":"preferred"`, ResidentKeyPreferred}, {`"residentKey":"required"`, ResidentKeyRequired}} {
		a, err := New(
			Config{RPID: "localhost", RPDisplayName: "T", RPOrigins: []string{"http://localhost"}, ResidentKey: tc.rk},
		)
		if err != nil {
			t.Fatal(err)
		}
		opts, _, err := a.BeginRegistration("u", "n", "d", nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(opts, []byte(tc.want)) {
			t.Errorf("ResidentKey %q: options %s lack %s", tc.rk, opts, tc.want)
		}
	}
	// Unset keeps the library default, which does not ask for a discoverable credential.
	opts, _, err := newAdapter(t, false).BeginRegistration("u", "n", "d", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(opts, []byte(`"residentKey":"required"`)) ||
		bytes.Contains(opts, []byte(`"residentKey":"preferred"`)) {
		t.Errorf("default options ask for a resident key: %s", opts)
	}
	if _, err = New(
		Config{RPID: "localhost", RPDisplayName: "T", RPOrigins: []string{"http://localhost"}, ResidentKey: "always"},
	); !errors.Is(
		err,
		ErrConfig,
	) {
		t.Errorf("unknown ResidentKey: %v, want ErrConfig", err)
	}
}

func TestBeginDiscoverableLogin_AlwaysRequiresUserVerification(t *testing.T) {
	t.Parallel()
	for _, requireUV := range []bool{false, true} {
		opts, c, err := newAdapter(t, requireUV).BeginDiscoverableLogin()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(opts, []byte(`"userVerification":"required"`)) ||
			bytes.Contains(opts, []byte("allowCredentials")) {
			t.Errorf(
				"requireUV=%v: options %s, want user verification required and no allowed credentials",
				requireUV,
				opts,
			)
		}
		if c.UserID != "" || len(c.State) == 0 {
			t.Errorf("ceremony = %+v, want state and no user", c)
		}
	}
}

func TestFinishDiscoverableLogin_InvalidInputIsVerificationFailure(t *testing.T) {
	t.Parallel()
	a := newAdapter(t, false)
	_, c, err := a.BeginDiscoverableLogin()
	if err != nil {
		t.Fatal(err)
	}
	resolve := func([]byte) (string, []auth.Credential, error) { return "u", []auth.Credential{cred(goodID)}, nil }
	if _, _, _, err = a.FinishDiscoverableLogin(
		auth.LoginCeremony{State: []byte("nope")},
		nil,
		resolve,
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("bad state = %v", err)
	}
	if _, _, _, err = a.FinishDiscoverableLogin(
		c,
		[]byte("garbage"),
		resolve,
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("bad assertion = %v", err)
	}
	// A ceremony begun for a user is not a discoverable one: the library refuses it.
	_, bound, err := a.BeginLogin("u", []auth.Credential{cred(goodID)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = a.FinishDiscoverableLogin(
		bound,
		[]byte("{}"),
		resolve,
	); !errors.Is(
		err,
		auth.ErrWebAuthnVerificationFailed,
	) {
		t.Errorf("user-bound ceremony = %v", err)
	}
}

func TestOfferMLDSA_AddsPostQuantumAlgorithmsAheadOfClassical(t *testing.T) {
	t.Parallel()
	classical, _, err := newAdapter(t, false).BeginRegistration("u", "n", "d", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(classical, []byte(`-48`)) {
		t.Errorf("default options already request ML-DSA: %s", classical)
	}
	a, err := New(Config{
		RPID: "localhost", RPDisplayName: "T", RPOrigins: []string{"http://localhost"}, OfferMLDSA: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	opts, _, err := a.BeginRegistration("u", "n", "d", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{`-48`, `-49`, `-50`} {
		if !bytes.Contains(opts, []byte(alg)) {
			t.Errorf("OfferMLDSA options %s lack ML-DSA algorithm %s", opts, alg)
		}
	}
}
