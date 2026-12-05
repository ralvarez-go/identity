package jwt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// KeyDirManifest is the file of a key directory that says which key signs and
// which others are published. "identity keys rotate" writes it.
const KeyDirManifest = "keys.json"

// KeyDir is the content of a key directory, as KeyedConfig takes it.
type KeyDir struct {
	// Signer signs new tokens.
	Signer Signer
	// Published also verify and appear in the JWKS.
	Published []VerificationKey
}

// keyDirManifest is the part of the manifest a reader needs. Both fields hold
// file names inside the directory.
type keyDirManifest struct {
	Signer    string   `json:"signer"`
	Published []string `json:"published"`
}

// LoadKeyDir reads a key directory, so a deployment configures one path and each
// rotation step, including a change of algorithm, is a change of its content
// followed by a restart:
//
//	keys, err := jwt.LoadKeyDir(dir)
//	cfg := jwt.KeyedConfig{Signer: keys.Signer, Published: keys.Published, ...}
func LoadKeyDir(dir string) (KeyDir, error) {
	data, err := os.ReadFile(filepath.Join(dir, KeyDirManifest))
	if err != nil {
		return KeyDir{}, fmt.Errorf("jwt: read key directory: %w", err)
	}
	var manifest keyDirManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return KeyDir{}, fmt.Errorf("jwt: parse %s: %w", KeyDirManifest, err)
	}

	private, err := readKeyFile(dir, manifest.Signer)
	if err != nil {
		return KeyDir{}, err
	}
	var keys KeyDir
	if keys.Signer, err = ParseSignerPEM(private); err != nil {
		return KeyDir{}, fmt.Errorf("jwt: key file %q: %w", manifest.Signer, err)
	}
	for _, name := range manifest.Published {
		public, err := readKeyFile(dir, name)
		if err != nil {
			return KeyDir{}, err
		}
		key, err := ParsePublicKeyPEM(public)
		if err != nil {
			return KeyDir{}, fmt.Errorf("jwt: key file %q: %w", name, err)
		}
		keys.Published = append(keys.Published, key)
	}

	return keys, nil
}

// readKeyFile reads a file the manifest names, which must be inside dir.
func readKeyFile(dir, name string) ([]byte, error) {
	if name == "" || filepath.Base(name) != name || !filepath.IsLocal(name) {
		return nil, fmt.Errorf("%w: %s names %q, want a file name", ErrInvalidKey, KeyDirManifest, name)
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, fmt.Errorf("jwt: read key file: %w", err)
	}

	return data, nil
}
