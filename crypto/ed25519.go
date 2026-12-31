package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/IMetZach/matcha/id"
)

// Ed25519Key is a device signing key pair.
type Ed25519Key struct {
	priv ed25519.PrivateKey
}

// GenerateEd25519 creates a new Ed25519 key pair from crypto/rand.
func GenerateEd25519() (*Ed25519Key, error) {
	return GenerateEd25519From(rand.Reader)
}

// GenerateEd25519From creates an Ed25519 key pair from r.
func GenerateEd25519From(r io.Reader) (*Ed25519Key, error) {
	_, priv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate ed25519: %w", err)
	}
	return &Ed25519Key{priv: priv}, nil
}

// Ed25519FromPrivate reconstructs a key pair from a 32-byte seed or a
// 64-byte private key.
func Ed25519FromPrivate(priv []byte) (*Ed25519Key, error) {
	switch len(priv) {
	case ed25519.SeedSize:
		return &Ed25519Key{priv: ed25519.NewKeyFromSeed(priv)}, nil
	case ed25519.PrivateKeySize:
		out := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(out, priv)
		return &Ed25519Key{priv: out}, nil
	default:
		return nil, ErrBadKey
	}
}

// Seed returns a copy of the 32-byte Ed25519 seed.
func (k *Ed25519Key) Seed() []byte {
	if k == nil || k.priv == nil {
		return nil
	}
	s := k.priv.Seed()
	out := make([]byte, len(s))
	copy(out, s)
	return out
}

// PublicBytes returns a copy of the 32-byte public key.
func (k *Ed25519Key) PublicBytes() []byte {
	if k == nil || k.priv == nil {
		return nil
	}
	pub := k.priv.Public().(ed25519.PublicKey)
	out := make([]byte, len(pub))
	copy(out, pub)
	return out
}

// PublicBase64 returns the unpadded Base64 encoding of the public key.
func (k *Ed25519Key) PublicBase64() string {
	return id.EncodeUnpadded(k.PublicBytes())
}

// Sign returns the Ed25519 signature of message.
func (k *Ed25519Key) Sign(message []byte) []byte {
	return ed25519.Sign(k.priv, message)
}

// SignBase64 returns the unpadded Base64 signature of message.
func (k *Ed25519Key) SignBase64(message []byte) string {
	return id.EncodeUnpadded(k.Sign(message))
}

// VerifyEd25519 reports whether sig is a valid signature of message by pub.
func VerifyEd25519(pub, message, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), message, sig)
}

// DecodeEd25519Public decodes an unpadded Base64 Ed25519 public key.
func DecodeEd25519Public(s string) ([]byte, error) {
	b, err := id.DecodeUnpadded(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, ErrBadKey
	}
	return b, nil
}

// DecodeEd25519Signature decodes an unpadded Base64 Ed25519 signature.
func DecodeEd25519Signature(s string) ([]byte, error) {
	b, err := id.DecodeUnpadded(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.SignatureSize {
		return nil, ErrBadSignature
	}
	return b, nil
}
