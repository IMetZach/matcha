package megolm

import (
	"fmt"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

const (
	messageVersion    = 0x03
	sessionKeyVersion = 0x02
	sessionExportVer  = 0x01
	macLength         = 8
	signatureLength   = 64
	sessionKeyLength  = 229
	sessionExportLen  = 165
	sessionKeySigned  = 165
	tagMessageIndex   = 0x08
	tagCiphertext     = 0x12
)

var megolmKeysInfo = []byte("MEGOLM_KEYS")

type cipherKeys struct {
	aesKey []byte
	macKey []byte
	iv     []byte
}

func deriveKeys(ratchet []byte) (cipherKeys, error) {
	if len(ratchet) != ratchetLength {
		return cipherKeys{}, crypto.ErrBadKey
	}
	expanded, err := crypto.HKDFSHA256(ratchet, nil, megolmKeysInfo, 80)
	if err != nil {
		return cipherKeys{}, err
	}
	return cipherKeys{
		aesKey: expanded[0:32],
		macKey: expanded[32:64],
		iv:     expanded[64:80],
	}, nil
}

func seal(ratchet, plaintext []byte, index uint32, sign *crypto.Ed25519Key) ([]byte, error) {
	keys, err := deriveKeys(ratchet)
	if err != nil {
		return nil, err
	}
	ct, err := crypto.AESCBCEncrypt(keys.aesKey, keys.iv, plaintext)
	if err != nil {
		return nil, err
	}
	var payload []byte
	payload = append(payload, tagMessageIndex)
	payload = appendUvarint(payload, uint64(index))
	payload = append(payload, tagCiphertext)
	payload = appendUvarint(payload, uint64(len(ct)))
	payload = append(payload, ct...)
	framed := append([]byte{messageVersion}, payload...)
	mac := crypto.HMACSHA256(keys.macKey, framed)[:macLength]
	signed := append(framed, mac...)
	if sign == nil {
		return nil, fmt.Errorf("megolm: signing key required")
	}
	sig := sign.Sign(signed)
	return append(signed, sig...), nil
}

type decodedMessage struct {
	index      uint32
	ciphertext []byte
	mac        []byte
	framed     []byte
	signed     []byte
	signature  []byte
}

func openMessage(raw []byte) (decodedMessage, error) {
	if len(raw) < 1+macLength+signatureLength {
		return decodedMessage{}, fmt.Errorf("megolm: message too short")
	}
	if raw[0] != messageVersion {
		return decodedMessage{}, fmt.Errorf("megolm: unsupported version %d", raw[0])
	}
	sig := raw[len(raw)-signatureLength:]
	signed := raw[:len(raw)-signatureLength]
	mac := signed[len(signed)-macLength:]
	framed := signed[:len(signed)-macLength]
	index, ct, err := parsePayload(framed[1:])
	if err != nil {
		return decodedMessage{}, err
	}
	return decodedMessage{
		index:      index,
		ciphertext: ct,
		mac:        mac,
		framed:     framed,
		signed:     signed,
		signature:  sig,
	}, nil
}

func parsePayload(src []byte) (uint32, []byte, error) {
	var index uint32
	var haveIndex bool
	var ct []byte
	for len(src) > 0 {
		tag := src[0]
		src = src[1:]
		switch tag {
		case tagMessageIndex:
			v, n, err := readUvarint(src)
			if err != nil {
				return 0, nil, err
			}
			if v > 0xffffffff {
				return 0, nil, fmt.Errorf("megolm: message index overflow")
			}
			index = uint32(v)
			haveIndex = true
			src = src[n:]
		case tagCiphertext:
			n, used, err := readUvarint(src)
			if err != nil {
				return 0, nil, err
			}
			src = src[used:]
			if uint64(len(src)) < n {
				return 0, nil, fmt.Errorf("megolm: truncated ciphertext")
			}
			ct = append([]byte(nil), src[:n]...)
			src = src[n:]
		default:
			return 0, nil, fmt.Errorf("megolm: unknown payload tag %d", tag)
		}
	}
	if !haveIndex || len(ct) == 0 {
		return 0, nil, fmt.Errorf("megolm: incomplete message")
	}
	return index, ct, nil
}

func decryptPayload(ratchet []byte, msg decodedMessage) ([]byte, error) {
	keys, err := deriveKeys(ratchet)
	if err != nil {
		return nil, err
	}
	want := crypto.HMACSHA256(keys.macKey, msg.framed)[:macLength]
	if !crypto.HMACEqual(want, msg.mac) {
		return nil, crypto.ErrBadMAC
	}
	return crypto.AESCBCDecrypt(keys.aesKey, keys.iv, msg.ciphertext)
}

func appendUvarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func readUvarint(src []byte) (uint64, int, error) {
	var v uint64
	var shift uint
	for i, b := range src {
		if i >= 10 {
			return 0, 0, fmt.Errorf("megolm: varint overflow")
		}
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return v, i + 1, nil
		}
		shift += 7
	}
	return 0, 0, fmt.Errorf("megolm: truncated varint")
}

// Encode returns the unpadded Base64 form used in Matrix events.
func Encode(raw []byte) string {
	return id.EncodeUnpadded(raw)
}

// Decode parses unpadded Base64 into raw Megolm bytes.
func Decode(s string) ([]byte, error) {
	return id.DecodeUnpadded(s)
}
