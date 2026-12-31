package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/IMetZach/matcha/id"
)

// Curve25519Key is a Curve25519 key pair used for Olm identity, one-time,
// fallback, and ratchet keys.
type Curve25519Key struct {
	priv *ecdh.PrivateKey
}

// GenerateCurve25519 creates a new Curve25519 key pair from crypto/rand.
func GenerateCurve25519() (*Curve25519Key, error) {
	return GenerateCurve25519From(rand.Reader)
}

// GenerateCurve25519From creates a Curve25519 key pair from r.
func GenerateCurve25519From(r io.Reader) (*Curve25519Key, error) {
	priv, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate curve25519: %w", err)
	}
	return &Curve25519Key{priv: priv}, nil
}

// Curve25519FromPrivate reconstructs a key pair from a 32-byte private key.
func Curve25519FromPrivate(priv []byte) (*Curve25519Key, error) {
	if len(priv) != KeySize {
		return nil, ErrBadKey
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	return &Curve25519Key{priv: k}, nil
}

// PrivateBytes returns a copy of the 32-byte private key.
func (k *Curve25519Key) PrivateBytes() []byte {
	if k == nil || k.priv == nil {
		return nil
	}
	b := k.priv.Bytes()
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// PublicBytes returns a copy of the 32-byte public key.
func (k *Curve25519Key) PublicBytes() []byte {
	if k == nil || k.priv == nil {
		return nil
	}
	b := k.priv.PublicKey().Bytes()
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// PublicBase64 returns the unpadded Base64 encoding of the public key.
func (k *Curve25519Key) PublicBase64() string {
	return id.EncodeUnpadded(k.PublicBytes())
}

// ECDH computes the Curve25519 shared secret with a remote 32-byte public key.
func (k *Curve25519Key) ECDH(remotePublic []byte) ([]byte, error) {
	if k == nil || k.priv == nil {
		return nil, ErrBadKey
	}
	if len(remotePublic) != KeySize {
		return nil, ErrBadKey
	}
	pub, err := ecdh.X25519().NewPublicKey(remotePublic)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	secret, err := k.priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: curve25519 ECDH: %w", err)
	}
	return secret, nil
}

// DecodeCurve25519Public decodes an unpadded Base64 Curve25519 public key.
func DecodeCurve25519Public(s string) ([]byte, error) {
	b, err := id.DecodeUnpadded(s)
	if err != nil {
		return nil, err
	}
	if len(b) != KeySize {
		return nil, ErrBadKey
	}
	if _, err := ecdh.X25519().NewPublicKey(b); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	return b, nil
}
