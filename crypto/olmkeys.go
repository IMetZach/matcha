package crypto

// Olm v1 authenticated encryption: HKDF-SHA-256 with info "OLM_KEYS"
// expands a 32-byte message key into a 32-byte AES key, a 32-byte HMAC
// key, and a 16-byte IV. The MAC is HMAC-SHA-256 truncated to 8 bytes.

var olmKeysInfo = []byte("OLM_KEYS")

type olmCipherKeys struct {
	aesKey []byte
	macKey []byte
	iv     []byte
}

func deriveOlmKeys(messageKey []byte) (olmCipherKeys, error) {
	if len(messageKey) != KeySize {
		return olmCipherKeys{}, ErrBadKey
	}
	expanded, err := HKDFSHA256(messageKey, nil, olmKeysInfo, 80)
	if err != nil {
		return olmCipherKeys{}, err
	}
	return olmCipherKeys{
		aesKey: expanded[0:32],
		macKey: expanded[32:64],
		iv:     expanded[64:80],
	}, nil
}

// OlmEncrypt encrypts plaintext with an Olm v1 message key and returns the
// ciphertext. Callers still MAC the framed message separately.
func OlmEncrypt(messageKey, plaintext []byte) ([]byte, error) {
	keys, err := deriveOlmKeys(messageKey)
	if err != nil {
		return nil, err
	}
	return AESCBCEncrypt(keys.aesKey, keys.iv, plaintext)
}

// OlmDecrypt decrypts Olm v1 ciphertext with a message key.
func OlmDecrypt(messageKey, ciphertext []byte) ([]byte, error) {
	keys, err := deriveOlmKeys(messageKey)
	if err != nil {
		return nil, err
	}
	return AESCBCDecrypt(keys.aesKey, keys.iv, ciphertext)
}

// OlmMAC returns the truncated 8-byte HMAC-SHA-256 of framed for an Olm
// message key.
func OlmMAC(messageKey, framed []byte) ([]byte, error) {
	keys, err := deriveOlmKeys(messageKey)
	if err != nil {
		return nil, err
	}
	mac := HMACSHA256(keys.macKey, framed)
	return mac[:macSize], nil
}

// OlmVerifyMAC reports whether mac is the truncated Olm MAC of framed.
func OlmVerifyMAC(messageKey, framed, mac []byte) error {
	if len(mac) != macSize {
		return ErrBadMAC
	}
	want, err := OlmMAC(messageKey, framed)
	if err != nil {
		return err
	}
	if !HMACEqual(want, mac) {
		return ErrBadMAC
	}
	return nil
}
