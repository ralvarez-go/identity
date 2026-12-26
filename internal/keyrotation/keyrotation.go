// Package keyrotation moves a key directory (jwt.LoadKeyDir) through the stages
// of a signing key rotation, each of which can be rolled back:
//
//	stable --Publish--> published --Activate--> activated --Retire--> stable
//
// A key that may have signed a live token is never removed from the published
// set: that is refused until the token lifetime has passed. Key files are never
// deleted.
package keyrotation

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"go.ralva.dev/lib/fileio"

	"go.ralva.dev/identity/v3/auth/jwt"
)

// The stages of a rotation.
const (
	// StageStable has one signing key and no rotation in progress.
	StageStable Stage = "stable"
	// StagePublished publishes the next key, which does not sign yet.
	StagePublished Stage = "published"
	// StageActivated signs with the next key and still publishes the former one.
	StageActivated Stage = "activated"
)

const (
	privateSuffix = ".key"
	publicSuffix  = ".pub"

	// dirMode and privateMode keep private keys to their owner.
	dirMode     fs.FileMode = 0o700
	privateMode fs.FileMode = 0o600
	publicMode  fs.FileMode = 0o644
)

var (
	// ErrStage is returned for a step the current stage does not allow.
	ErrStage = errors.New("the rotation is not at a stage that allows this step")
	// ErrTooEarly is returned for a step that has to wait.
	ErrTooEarly = errors.New("too early")
	// ErrExists is returned by Init over a directory that is already one.
	ErrExists = errors.New("the directory already holds a key set")
)

// Stage is where a rotation stands.
type Stage string

// State is the manifest of a key directory. Signer and Published are what
// jwt.LoadKeyDir reads; the rest drives the rotation. It holds no key material.
type State struct {
	// Since is when the stage was entered; for stable, when the last activation
	// happened.
	Since time.Time `json:"since"`
	// SignedUntil is until when tokens signed by a published key that was rolled
	// back may be live.
	SignedUntil time.Time `json:"signed_until"`
	Stage       Stage     `json:"stage"`
	// Signer is the file of the signing key.
	Signer string `json:"signer"`
	// Other is the file of the second key: the next one when published, the
	// former one when activated, the retired one (unpublished) when stable.
	Other string `json:"other,omitempty"`
	// TokenTTL is the longest lifetime of anything the keys sign.
	TokenTTL string `json:"token_ttl,omitempty"`
	// Published are the files of the keys published besides the signer.
	Published []string `json:"published"`
}

// Dir is a key directory.
type Dir struct {
	// Now is the clock; nil means time.Now.
	Now  func() time.Time
	Path string
}

// Init creates a key directory whose signing key is signer.
func (d Dir) Init(signer jwt.Signer) (State, error) {
	if _, err := os.Stat(d.manifest()); !errors.Is(err, fs.ErrNotExist) {
		return State{}, fmt.Errorf("%s: %w", d.Path, errors.Join(ErrExists, err))
	}
	if err := os.MkdirAll(d.Path, dirMode); err != nil {
		return State{}, fmt.Errorf("create the key directory: %w", err)
	}
	if err := d.writeKey(signer); err != nil {
		return State{}, err
	}

	return d.save(State{Stage: StageStable, Signer: signer.KID() + privateSuffix, Since: d.now()})
}

// Publish adds next as a published key that does not sign yet. tokenTTL is the
// longest lifetime of anything the keys sign, clock skew included; later steps
// wait by it.
func (d Dir) Publish(next jwt.Signer, tokenTTL time.Duration) (State, error) {
	state, err := d.Load()
	if err != nil {
		return State{}, err
	}
	if state.Stage != StageStable {
		return State{}, fmt.Errorf("publish at %q: %w", state.Stage, ErrStage)
	}
	if tokenTTL <= 0 {
		return State{}, errors.New("publish: the token lifetime must be positive")
	}
	if next.KID()+privateSuffix == state.Signer {
		return State{}, errors.New("publish: the next key is the signing key")
	}
	if err := d.writeKey(next); err != nil {
		return State{}, err
	}
	state.Stage, state.Other = StagePublished, next.KID()+privateSuffix
	state.TokenTTL, state.Since, state.SignedUntil = tokenTTL.String(), d.now(), time.Time{}

	return d.save(state)
}

// Activate makes the published key sign and keeps the former one published. It
// refuses before the key has been published for minPublished, the time every
// verifier needs to learn it.
func (d Dir) Activate(minPublished time.Duration) (State, error) {
	state, err := d.Load()
	if err != nil {
		return State{}, err
	}
	if state.Stage != StagePublished {
		return State{}, fmt.Errorf("activate at %q: %w", state.Stage, ErrStage)
	}
	if err := d.wait(state.Since.Add(minPublished), "the key has to stay published"); err != nil {
		return State{}, err
	}
	state.Stage, state.Signer, state.Other = StageActivated, state.Other, state.Signer
	state.Since, state.SignedUntil = d.now(), time.Time{}

	return d.save(state)
}

// Retire stops publishing the former key, once every token it signed has
// expired.
func (d Dir) Retire() (State, error) {
	state, err := d.Load()
	if err != nil {
		return State{}, err
	}
	if state.Stage != StageActivated {
		return State{}, fmt.Errorf("retire at %q: %w", state.Stage, ErrStage)
	}
	ttl, err := state.tokenTTL()
	if err != nil {
		return State{}, err
	}
	if err := d.wait(state.Since.Add(ttl), "tokens of the former key are still live"); err != nil {
		return State{}, err
	}
	state.Stage = StageStable

	return d.save(state)
}

// Rollback undoes the last step: it unpublishes the next key, returns signing to
// the former one, or publishes the retired one again. A key that signed stays
// published until its tokens have expired.
func (d Dir) Rollback() (State, error) {
	state, err := d.Load()
	if err != nil {
		return State{}, err
	}
	switch {
	case state.Stage == StagePublished:
		if err := d.wait(state.SignedUntil, "tokens of the next key are still live"); err != nil {
			return State{}, err
		}
		state.Stage, state.Other, state.TokenTTL = StageStable, "", ""
		state.SignedUntil = time.Time{}
	case state.Stage == StageActivated:
		ttl, err := state.tokenTTL()
		if err != nil {
			return State{}, err
		}
		state.Stage, state.Signer, state.Other = StagePublished, state.Other, state.Signer
		state.Since = d.now()
		state.SignedUntil = state.Since.Add(ttl)
	case state.Stage == StageStable && state.Other != "":
		state.Stage = StageActivated
	default:
		return State{}, fmt.Errorf("rollback: nothing to undo: %w", ErrStage)
	}

	return d.save(state)
}

// Next returns the published key that does not sign yet.
func (d Dir) Next() (jwt.Signer, error) {
	state, err := d.Load()
	if err != nil {
		return jwt.Signer{}, err
	}
	if state.Stage != StagePublished {
		return jwt.Signer{}, fmt.Errorf("no next key at %q: %w", state.Stage, ErrStage)
	}
	data, err := os.ReadFile(filepath.Join(d.Path, filepath.Base(state.Other)))
	if err != nil {
		return jwt.Signer{}, fmt.Errorf("read the next key: %w", err)
	}
	signer, err := jwt.ParseSignerPEM(data)
	if err != nil {
		return jwt.Signer{}, fmt.Errorf("the next key: %w", err)
	}

	return signer, nil
}

// Load reads the manifest.
func (d Dir) Load() (State, error) {
	data, err := os.ReadFile(d.manifest())
	if err != nil {
		return State{}, fmt.Errorf("read the key directory: %w", err)
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", jwt.KeyDirManifest, err)
	}
	switch state.Stage {
	case StageStable, StagePublished, StageActivated:
	default:
		return State{}, fmt.Errorf("stage %q: %w", state.Stage, ErrStage)
	}

	return state, nil
}

// tokenTTL parses the recorded token lifetime.
func (s State) tokenTTL() (time.Duration, error) {
	ttl, err := time.ParseDuration(s.TokenTTL)
	if err != nil || ttl <= 0 {
		return 0, fmt.Errorf("%s: token_ttl %q is not a positive duration", jwt.KeyDirManifest, s.TokenTTL)
	}

	return ttl, nil
}

// wait refuses a step before until.
func (d Dir) wait(until time.Time, why string) error {
	if d.now().Before(until) {
		return fmt.Errorf("%w: %s until %s", ErrTooEarly, why, until.UTC().Format(time.RFC3339))
	}

	return nil
}

// save derives the published set from the stage, checks a staged copy loads,
// and replaces the manifest atomically through the shared fileio writer.
func (d Dir) save(state State) (State, error) {
	state.Published = []string{}
	if state.Stage != StageStable {
		state.Published = []string{publicName(state.Other)}
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return State{}, fmt.Errorf("encode %s: %w", jwt.KeyDirManifest, err)
	}
	data = append(data, '\n')
	if err := d.verifyCandidate(state, data); err != nil {
		return State{}, fmt.Errorf("check the key directory: %w", err)
	}
	if err := fileio.WriteFileAtomic(d.manifest(), data, publicMode); err != nil {
		return State{}, fmt.Errorf("write %s: %w", jwt.KeyDirManifest, err)
	}

	return state, nil
}

// verifyCandidate validates the candidate manifest and its referenced key files
// in a temporary directory before replacing the live manifest.
func (d Dir) verifyCandidate(state State, manifest []byte) error {
	stage, err := os.MkdirTemp("", "keyrotation-check-*")
	if err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stage)

	if err := os.WriteFile(filepath.Join(stage, jwt.KeyDirManifest), manifest, publicMode); err != nil {
		return fmt.Errorf("write staged %s: %w", jwt.KeyDirManifest, err)
	}
	files := append([]string{state.Signer}, state.Published...)
	for _, name := range files {
		clean := filepath.Base(name)
		if clean == "." || clean == ".." || clean == string(filepath.Separator) {
			return fmt.Errorf("invalid key file name %q", name)
		}
		raw, err := os.ReadFile(filepath.Join(d.Path, clean))
		if err != nil {
			return fmt.Errorf("read %s: %w", clean, err)
		}
		mode := publicMode
		if filepath.Ext(clean) == privateSuffix {
			mode = privateMode
		}
		dst := filepath.Join(stage, clean)
		if err := os.WriteFile(dst, raw, mode); err != nil { //nolint:gosec // dst is in temp stage dir
			return fmt.Errorf("stage %s: %w", clean, err)
		}
	}
	if _, err := jwt.LoadKeyDir(stage); err != nil {
		return fmt.Errorf("load staged key dir: %w", err)
	}

	return nil
}

// writeKey stores both halves of signer. A private key file that already exists
// must hold the same key, and is left as it is.
func (d Dir) writeKey(signer jwt.Signer) error {
	private, err := signer.MarshalPEM()
	if err != nil {
		return fmt.Errorf("encode the private key: %w", err)
	}
	public, err := signer.VerificationKey().MarshalPEM()
	if err != nil {
		return fmt.Errorf("encode the public key: %w", err)
	}
	name := signer.KID() + privateSuffix
	file, err := os.OpenFile(filepath.Join(d.Path, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateMode)
	switch {
	case errors.Is(err, fs.ErrExist):
	case err != nil:
		return fmt.Errorf("create the private key file: %w", err)
	default:
		_, writeErr := file.Write(private)
		if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
			return fmt.Errorf("write the private key file: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(d.Path, publicName(name)), public, publicMode); err != nil {
		return fmt.Errorf("write the public key file: %w", err)
	}

	return nil
}

func (d Dir) manifest() string {
	return filepath.Join(d.Path, jwt.KeyDirManifest)
}

func (d Dir) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}

	return time.Now()
}

// publicName is the public key file that goes with a private one.
func publicName(private string) string {
	return private[:len(private)-len(filepath.Ext(private))] + publicSuffix
}
