package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"go.ralva.dev/identity/v3/auth"
)

var goodID = base64.RawURLEncoding.EncodeToString([]byte("credential-id"))

type testCredentialOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
	} `json:"publicKey"`
}

type testAttestationObject struct {
	AttStmt  map[string]any `cbor:"attStmt"`
	Fmt      string         `cbor:"fmt"`
	AuthData []byte         `cbor:"authData"`
}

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
	for _, tc := range []string{"-48", "-49", "-50"} {
		if !bytes.Contains(opts, []byte(tc)) {
			t.Errorf("OfferMLDSA options %s lack ML-DSA algorithm %s", opts, tc)
		}
	}
}

func TestOfferMLDSA_RegistrationAndLoginMLDSA65AndClassicalFallback(t *testing.T) {
	t.Parallel()
	adapter, err := New(Config{
		RPID:                    "localhost",
		RPDisplayName:           "Test",
		RPOrigins:               []string{"http://localhost"},
		RequireUserVerification: true,
		OfferMLDSA:              true,
	})
	if err != nil {
		t.Fatal(err)
	}

	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mlCOSE, err := webauthncbor.Marshal(map[int]any{
		1:  7,
		3:  -49,
		-1: mlKey.PublicKey().Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecBytes := make([]byte, 32)
	ecYBytes := make([]byte, 32)
	ecKey.X.FillBytes(ecBytes)
	ecKey.Y.FillBytes(ecYBytes)
	ecCOSE, err := webauthncbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: ecBytes,
		-3: ecYBytes,
	})
	if err != nil {
		t.Fatal(err)
	}

	signMLDSA := func(msg []byte) ([]byte, error) {
		return mlKey.SignDeterministic(msg, &mldsa.Options{})
	}
	signES256 := func(msg []byte) ([]byte, error) {
		sum := sha256.Sum256(msg)
		return ecdsa.SignASN1(rand.Reader, ecKey, sum[:])
	}

	for _, tc := range []struct {
		sign   func([]byte) ([]byte, error)
		name   string
		credID []byte
		cose   []byte
	}{
		{name: "ML-DSA-65", credID: []byte("mldsa-65-cred-id"), cose: mlCOSE, sign: signMLDSA},
		{name: "ES256-fallback", credID: []byte("es256-cred-id"), cose: ecCOSE, sign: signES256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			regOpts, regCer, err := adapter.BeginRegistration("user-1", "u@example.com", "User One", nil)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			attBody := buildTestAttestation(t, regOpts, tc.credID, tc.cose)
			cred, err := adapter.FinishRegistration(regCer, attBody)
			if err != nil {
				t.Fatalf("FinishRegistration: %v", err)
			}
			if len(cred.PublicKey) != len(tc.cose) {
				t.Fatalf("stored public key len = %d, want %d", len(cred.PublicKey), len(tc.cose))
			}

			loginOpts, loginCer, err := adapter.BeginLogin("user-1", []auth.Credential{cred})
			if err != nil {
				t.Fatalf("BeginLogin: %v", err)
			}
			assertBody := buildTestAssertion(t, loginOpts, tc.credID, 1, tc.sign)
			matchedID, signCount, err := adapter.FinishLogin(loginCer, []auth.Credential{cred}, assertBody)
			if err != nil {
				t.Fatalf("FinishLogin: %v", err)
			}
			if matchedID != cred.ID || signCount != 1 {
				t.Fatalf("FinishLogin = (%q, %d), want (%q, 1)", matchedID, signCount, cred.ID)
			}
		})
	}
}

func buildTestAttestation(t *testing.T, optsJSON, credID, coseKey []byte) []byte {
	t.Helper()
	var opts testCredentialOptions
	if err := json.Unmarshal(optsJSON, &opts); err != nil {
		t.Fatal(err)
	}
	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   opts.PublicKey.Challenge,
		"origin":      "http://localhost",
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte("localhost"))
	authData := make([]byte, 0, 32+1+4+16+2+len(credID)+len(coseKey))
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x45) // UP | UV | AT
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(credID)))
	authData = append(authData, credID...)
	authData = append(authData, coseKey...)

	attObj, err := webauthncbor.Marshal(testAttestationObject{
		Fmt:      "none",
		AttStmt:  map[string]any{},
		AuthData: authData,
	})
	if err != nil {
		t.Fatal(err)
	}
	encID := base64.RawURLEncoding.EncodeToString(credID)
	body, err := json.Marshal(map[string]any{
		"id":    encID,
		"rawId": encID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func buildTestAssertion(
	t *testing.T,
	optsJSON, credID []byte,
	signCount uint32,
	sign func([]byte) ([]byte, error),
) []byte {
	t.Helper()
	var opts testCredentialOptions
	if err := json.Unmarshal(optsJSON, &opts); err != nil {
		t.Fatal(err)
	}
	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   opts.PublicKey.Challenge,
		"origin":      "http://localhost",
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte("localhost"))
	clientHash := sha256.Sum256(clientData)
	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x05) // UP | UV
	authData = binary.BigEndian.AppendUint32(authData, signCount)

	sig, err := sign(append(append([]byte{}, authData...), clientHash[:]...))
	if err != nil {
		t.Fatal(err)
	}
	encID := base64.RawURLEncoding.EncodeToString(credID)
	body, err := json.Marshal(map[string]any{
		"id":    encID,
		"rawId": encID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}
