package identitytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
)

const (
	// WebAuthnRPID is the relying-party id the test service is configured with;
	// a Passkey signs for it.
	WebAuthnRPID = "localhost"
	// WebAuthnOrigin is the origin the test service accepts; a Passkey signs
	// client data for it.
	WebAuthnOrigin = "http://localhost"

	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttested     = 0x40

	credentialIDBytes = 16
	coordinateBytes   = 32
	aaguidBytes       = 16

	publicKeyType = "public-key"

	// CBOR (RFC 8949) headers for the few shapes a passkey writes.
	cborMapOf3      = 0xa3
	cborMapOf5      = 0xa5
	cborEmptyMap    = 0xa0
	cborTextHeader  = 0x60 // plus the length, for strings under 24 bytes
	cborBytes1Len   = 0x58 // a byte string with a one-byte length
	coseKeyType     = 0x01
	coseKTYEC2      = 0x02
	coseAlgorithm   = 0x03
	coseES256       = 0x26 // -7
	coseCurve       = 0x20 // -1
	coseP256        = 0x01
	coseXCoordinate = 0x21 // -2
	coseYCoordinate = 0x22 // -3
)

// errNoChallenge is the cause of options that carry no challenge.
var errNoChallenge = errors.New("no challenge")

// ErrPasskey is returned, wrapped, when a Passkey cannot read the options it
// was given.
var ErrPasskey = errors.New("identitytest: passkey")

// Passkey is a software authenticator for tests: it makes the registration and
// assertion responses a browser would, so a flow can be driven end to end
// against the real WebAuthn verification, with no browser and no hardware. It
// holds one discoverable credential, signs with user verification unless
// SkipUserVerification is set, and uses a "none" attestation. It is not for production and not safe for
// concurrent use.
type Passkey struct {
	key          *ecdsa.PrivateKey
	credentialID []byte
	userHandle   []byte
	signCount    uint32
	// SkipUserVerification makes Assert answer as a touch-only security key: the
	// user is present but was not verified.
	SkipUserVerification bool
}

// responseJSON is the response member of a PublicKeyCredential: the attestation
// fields at registration, the assertion fields at sign-in.
type responseJSON struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AttestationObject string `json:"attestationObject,omitempty"`
	AuthenticatorData string `json:"authenticatorData,omitempty"`
	Signature         string `json:"signature,omitempty"`
	UserHandle        string `json:"userHandle,omitempty"`
}

// credentialJSON is the PublicKeyCredential a browser hands to the server.
type credentialJSON struct {
	ID       string       `json:"id"`
	RawID    string       `json:"rawId"`
	Type     string       `json:"type"`
	Response responseJSON `json:"response"`
}

// clientDataJSON is the collected client data the authenticator signs over.
type clientDataJSON struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// registrationOptions is the part of the registration options a Passkey reads.
type registrationOptions struct {
	PublicKey registrationPublicKey `json:"publicKey"`
}

// registrationPublicKey is the publicKey member of registrationOptions.
type registrationPublicKey struct {
	Challenge string      `json:"challenge"`
	RP        passkeyRP   `json:"rp"`
	User      passkeyUser `json:"user"`
}

// passkeyRP is the relying-party member of the registration options.
type passkeyRP struct {
	ID string `json:"id"`
}

// passkeyUser is the user member of the registration options.
type passkeyUser struct {
	ID string `json:"id"`
}

// assertionOptions is the part of the assertion options a Passkey reads.
type assertionOptions struct {
	PublicKey assertionPublicKey `json:"publicKey"`
}

// assertionPublicKey is the publicKey member of assertionOptions.
type assertionPublicKey struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rpId"`
}

// NewPasskey returns an authenticator with a fresh key and credential id. Call
// Register to enroll it, then Assert to sign in.
func NewPasskey(tb testing.TB) *Passkey {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("identitytest: generate passkey key: %v", err)
	}
	id := make([]byte, credentialIDBytes)
	if _, err = rand.Read(id); err != nil {
		tb.Fatalf("identitytest: generate credential id: %v", err)
	}

	return &Passkey{key: key, credentialID: id}
}

// CredentialID is the credential id as identity stores it (base64url).
func (p *Passkey) CredentialID() string {
	return base64.RawURLEncoding.EncodeToString(p.credentialID)
}

// Register answers the registration options a Begin call returned with the
// attestation response to hand to the Finish call, and remembers the user
// handle from them.
func (p *Passkey) Register(options []byte) ([]byte, error) {
	var opts registrationOptions
	if err := json.Unmarshal(options, &opts); err != nil || opts.PublicKey.Challenge == "" {
		return nil, fmt.Errorf("%w: registration options: %w", ErrPasskey, errors.Join(err, errNoChallenge))
	}
	handle, err := base64.RawURLEncoding.DecodeString(opts.PublicKey.User.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: user id: %w", ErrPasskey, err)
	}
	p.userHandle = handle

	authData := append(rpIDHash(opts.PublicKey.RP.ID), flagUserPresent|flagUserVerified|flagAttested)
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, make([]byte, aaguidBytes)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(min(len(p.credentialID), math.MaxUint16)))
	authData = append(authData, p.credentialID...)
	authData = append(authData, p.coseKey()...)

	clientData, err := clientData("webauthn.create", opts.PublicKey.Challenge)
	if err != nil {
		return nil, err
	}
	response := p.credential(responseJSON{
		ClientDataJSON:    b64(clientData),
		AttestationObject: b64(attestationObject(authData)),
	})

	return marshal(response)
}

// Assert answers the assertion options a Begin call returned with the response
// to hand to the Finish call, signing with the credential and returning the user
// handle the credential was registered with.
func (p *Passkey) Assert(options []byte) ([]byte, error) {
	return p.AssertAs(options, p.userHandle)
}

// AssertAs is Assert returning userHandle instead of the registered one, to
// test what happens when the handle does not match.
func (p *Passkey) AssertAs(options, userHandle []byte) ([]byte, error) {
	var opts assertionOptions
	if err := json.Unmarshal(options, &opts); err != nil || opts.PublicKey.Challenge == "" {
		return nil, fmt.Errorf("%w: assertion options: %w", ErrPasskey, errors.Join(err, errNoChallenge))
	}
	p.signCount++

	flags := byte(flagUserPresent | flagUserVerified)
	if p.SkipUserVerification {
		flags = flagUserPresent
	}
	authData := append(rpIDHash(opts.PublicKey.RPID), flags)
	authData = binary.BigEndian.AppendUint32(authData, p.signCount)
	clientData, err := clientData("webauthn.get", opts.PublicKey.Challenge)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(append(append([]byte{}, authData...), sha256Sum(clientData)...))
	signature, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("%w: sign: %w", ErrPasskey, err)
	}
	response := p.credential(responseJSON{
		ClientDataJSON:    b64(clientData),
		AuthenticatorData: b64(authData),
		Signature:         b64(signature),
		UserHandle:        b64(userHandle),
	})

	return marshal(response)
}

// credential wraps a response in the credential envelope.
func (p *Passkey) credential(response responseJSON) credentialJSON {
	return credentialJSON{ID: p.CredentialID(), RawID: p.CredentialID(), Type: publicKeyType, Response: response}
}

// coseKey is the credential public key as a COSE_Key map (ES256, P-256).
func (p *Passkey) coseKey() []byte {
	x := p.key.X.FillBytes(make([]byte, coordinateBytes))
	y := p.key.Y.FillBytes(make([]byte, coordinateBytes))
	out := []byte{
		cborMapOf5,
		coseKeyType, coseKTYEC2,
		coseAlgorithm, coseES256,
		coseCurve, coseP256,
		coseXCoordinate,
	}
	out = append(out, cborBytes(x)...)
	out = append(out, coseYCoordinate)

	return append(out, cborBytes(y)...)
}

// attestationObject is the CBOR map {"fmt":"none","attStmt":{},"authData":...}.
func attestationObject(authData []byte) []byte {
	out := []byte{cborMapOf3}
	out = append(out, cborText("fmt")...)
	out = append(out, cborText("none")...)
	out = append(out, cborText("attStmt")...)
	out = append(out, cborEmptyMap)
	out = append(out, cborText("authData")...)

	return append(out, cborBytes(authData)...)
}

// cborText encodes a short text string.
func cborText(s string) []byte {
	return append([]byte{cborTextHeader | byte(len(s)&math.MaxUint8)}, s...)
}

// cborBytes encodes a byte string shorter than 256 bytes.
func cborBytes(b []byte) []byte {
	return append([]byte{cborBytes1Len, byte(len(b) & math.MaxUint8)}, b...)
}

func marshal(v any) ([]byte, error) {
	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal: %w", ErrPasskey, err)
	}

	return out, nil
}

func clientData(kind, challenge string) ([]byte, error) {
	return marshal(clientDataJSON{Type: kind, Challenge: challenge, Origin: WebAuthnOrigin})
}

func rpIDHash(rpID string) []byte {
	if rpID == "" {
		rpID = WebAuthnRPID
	}

	return sha256Sum([]byte(rpID))
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)

	return sum[:]
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}
