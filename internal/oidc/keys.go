package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// SigningKey holds an RSA key pair with a stable key ID for JWK publication.
type SigningKey struct {
	KID        string
	PrivateKey *rsa.PrivateKey
	CreatedAt  time.Time
}

// JWK is the RFC 7517 JSON Web Key public representation.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	KID string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// KeyManager manages active and recently rotated RSA signing keys.
type KeyManager struct {
	mu     sync.RWMutex
	active *SigningKey
	keys   map[string]*SigningKey
}

func NewKeyManager() (*KeyManager, error) {
	km := &KeyManager{
		keys: make(map[string]*SigningKey),
	}
	if _, err := km.Rotate(); err != nil {
		return nil, err
	}
	return km, nil
}

// Rotate generates a fresh RSA-2048 signing key and keeps previous keys for verification.
func (km *KeyManager) Rotate() (*SigningKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}
	pubHash := sha256.Sum256(priv.N.Bytes())
	kid := "key-" + hex.EncodeToString(pubHash[:6])
	sk := &SigningKey{
		KID:        kid,
		PrivateKey: priv,
		CreatedAt:  time.Now().UTC(),
	}
	km.mu.Lock()
	km.active = sk
	km.keys[kid] = sk
	km.mu.Unlock()
	return sk, nil
}

func (km *KeyManager) Active() *SigningKey {
	km.mu.RLock()
	defer km.mu.RUnlock()
	return km.active
}

func (km *KeyManager) PublicKey(kid string) (*rsa.PublicKey, bool) {
	km.mu.RLock()
	defer km.mu.RUnlock()
	sk, ok := km.keys[kid]
	if !ok {
		return nil, false
	}
	return &sk.PrivateKey.PublicKey, true
}

func (km *KeyManager) JWKS() JWKS {
	km.mu.RLock()
	defer km.mu.RUnlock()
	out := JWKS{Keys: make([]JWK, 0, len(km.keys))}
	for _, sk := range km.keys {
		pub := sk.PrivateKey.PublicKey
		out.Keys = append(out.Keys, JWK{
			Kty: "RSA",
			Use: "sig",
			Alg: "RS256",
			KID: sk.KID,
			N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	return out
}
