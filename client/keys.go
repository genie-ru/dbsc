// Package client is a browser-like DBSC client: it registers sessions, keeps
// keys behind a signing-only interface, defers requests whose bound cookie is
// missing, and refreshes them (DBSC notes §2, spec §8).
package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"

	"github.com/genie-ru/dbsc/protocol/proof"
)

// KeyStore stands in for a TPM: it creates a fresh key pair per session.
type KeyStore interface {
	Generate(alg proof.Alg) (KeyHandle, error)
}

// KeyHandle exposes signing but no way to read the private key (assumption A1).
type KeyHandle interface {
	proof.Signer
	Destroy()
}

// SoftwareKeyStore keeps ES256 keys in process memory.
type SoftwareKeyStore struct{}

// Generate creates a new ES256 key. Other algorithms, including none, are refused.
func (SoftwareKeyStore) Generate(alg proof.Alg) (KeyHandle, error) {
	if alg != proof.ES256 {
		return nil, fmt.Errorf("client: unsupported algorithm %q", alg)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	jwk, err := proof.JWKFromPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &softwareKey{priv: priv, jwk: jwk}, nil
}

type softwareKey struct {
	mu   sync.Mutex
	priv *ecdsa.PrivateKey // unexported; never returned
	jwk  proof.JWK
}

var errDestroyed = errors.New("client: key destroyed")

func (k *softwareKey) Alg() proof.Alg       { return proof.ES256 }
func (k *softwareKey) PublicJWK() proof.JWK { return k.jwk }

func (k *softwareKey) Sign(in []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.priv == nil {
		return nil, errDestroyed
	}
	return proof.SignES256(k.priv, in)
}

func (k *softwareKey) Destroy() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.priv = nil
}
