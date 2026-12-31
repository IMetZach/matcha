package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

const (
	hkdfDefaultSaltLen = sha256.Size
	// KeySize is the length of Olm Curve25519, Ed25519, chain, and root keys.
	KeySize = 32
)

// defaultHKDFSalt is HashLen zero bytes, matching HKDF "default salt" and
// libolm's 32-byte zero salt. HMAC-SHA256 pads any all-zero salt shorter
// than the 64-byte block to the same key, so a one-byte zero salt is
// equivalent.
var defaultHKDFSalt = make([]byte, hkdfDefaultSaltLen)

// HKDFSHA256 derives n bytes from secret, salt, and info using HKDF-SHA-256.
// A nil salt uses the default salt of HashLen zeros.
func HKDFSHA256(secret, salt, info []byte, n int) ([]byte, error) {
	if n <= 0 {
		return nil, fmt.Errorf("crypto: HKDF length %d", n)
	}
	if salt == nil {
		salt = defaultHKDFSalt
	}
	out, err := hkdf.Key(sha256.New, secret, salt, string(info), n)
	if err != nil {
		return nil, fmt.Errorf("crypto: HKDF: %w", err)
	}
	return out, nil
}

// HMACSHA256 returns HMAC-SHA-256(key, data).
func HMACSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

// HMACEqual reports whether two MACs are equal in constant time.
func HMACEqual(a, b []byte) bool {
	return hmac.Equal(a, b)
}
