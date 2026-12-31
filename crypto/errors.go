package crypto

import "errors"

var (
	// ErrBadMAC is returned when a message authentication code does not match.
	ErrBadMAC = errors.New("crypto: bad MAC")
	// ErrBadPadding is returned when PKCS#7 padding is invalid.
	ErrBadPadding = errors.New("crypto: bad padding")
	// ErrBadKey is returned when a public or private key has the wrong length.
	ErrBadKey = errors.New("crypto: invalid key")
	// ErrBadSignature is returned when an Ed25519 signature does not verify.
	ErrBadSignature = errors.New("crypto: bad signature")
	// ErrCanonicalJSON is returned when a value cannot be encoded as Canonical JSON.
	ErrCanonicalJSON = errors.New("crypto: invalid canonical JSON")
	// ErrUnknownOneTimeKey is returned when a pre-key message names a key this
	// account does not hold.
	ErrUnknownOneTimeKey = errors.New("crypto: unknown one-time key")
	// ErrNoFallbackKey is returned when a fallback key is requested before one
	// has been generated.
	ErrNoFallbackKey = errors.New("crypto: no fallback key")
)
