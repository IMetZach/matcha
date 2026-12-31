package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

const (
	picklePlainMagic  = "MCHU"
	pickleSealedMagic = "MCHE"
	pickleVersion     = 1
	pickleMACSize     = 32
)

var pickleKDFInfo = []byte("MATCHA_PICKLE")

// ErrBadPickle is returned when a pickle is truncated, the wrong version,
// or fails authentication.
var ErrBadPickle = fmt.Errorf("crypto: bad pickle")

// SealPickle encodes plaintext for storage. An empty key writes an
// unencrypted pickle. A non-empty key encrypts with AES-256-CBC and
// authenticates with HMAC-SHA-256.
func SealPickle(key, plaintext []byte) ([]byte, error) {
	if len(key) == 0 {
		out := make([]byte, 0, 5+len(plaintext))
		out = append(out, picklePlainMagic...)
		out = append(out, pickleVersion)
		return append(out, plaintext...), nil
	}
	aesKey, macKey, err := pickleKeys(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aesIVSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ct, err := AESCBCEncrypt(aesKey, iv, plaintext)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, 5+aesIVSize+4+len(ct)+pickleMACSize)
	header = append(header, pickleSealedMagic...)
	header = append(header, pickleVersion)
	header = append(header, iv...)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(ct)))
	header = append(header, n[:]...)
	header = append(header, ct...)
	mac := HMACSHA256(macKey, header)
	return append(header, mac...), nil
}

// OpenPickle reverses SealPickle. The same key used to seal must be given.
func OpenPickle(key, pickle []byte) ([]byte, error) {
	if len(pickle) < 5 {
		return nil, ErrBadPickle
	}
	magic := string(pickle[:4])
	if pickle[4] != pickleVersion {
		return nil, ErrBadPickle
	}
	switch magic {
	case picklePlainMagic:
		if len(key) != 0 {
			return nil, ErrBadPickle
		}
		out := make([]byte, len(pickle)-5)
		copy(out, pickle[5:])
		return out, nil
	case pickleSealedMagic:
		if len(key) == 0 {
			return nil, ErrBadPickle
		}
		if len(pickle) < 5+aesIVSize+4+pickleMACSize {
			return nil, ErrBadPickle
		}
		aesKey, macKey, err := pickleKeys(key)
		if err != nil {
			return nil, err
		}
		body := pickle[:len(pickle)-pickleMACSize]
		mac := pickle[len(pickle)-pickleMACSize:]
		if !HMACEqual(HMACSHA256(macKey, body), mac) {
			return nil, ErrBadMAC
		}
		iv := pickle[5 : 5+aesIVSize]
		n := binary.BigEndian.Uint32(pickle[5+aesIVSize : 5+aesIVSize+4])
		ct := pickle[5+aesIVSize+4 : len(pickle)-pickleMACSize]
		if int(n) != len(ct) {
			return nil, ErrBadPickle
		}
		pt, err := AESCBCDecrypt(aesKey, iv, ct)
		if err != nil {
			return nil, ErrBadPickle
		}
		return pt, nil
	default:
		return nil, ErrBadPickle
	}
}

func pickleKeys(key []byte) (aesKey, macKey []byte, err error) {
	out, err := HKDFSHA256(key, nil, pickleKDFInfo, 64)
	if err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}
