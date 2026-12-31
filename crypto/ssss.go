package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"fmt"
	"strings"
	"unicode"

	"github.com/IMetZach/matcha/id"
)

const (
	// SecretStorageAlgorithm is the SSSS encryption algorithm.
	SecretStorageAlgorithm = "m.secret_storage.v1.aes-hmac-sha2"
	// SecretStoragePassphraseAlgorithm is PBKDF2 passphrase derivation.
	SecretStoragePassphraseAlgorithm = "m.pbkdf2"
	// DefaultPBKDF2Iterations is the iteration count used when creating a passphrase key.
	DefaultPBKDF2Iterations = 100000

	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// SecretStorageEncrypted is one AES-CTR ciphertext with its IV and MAC.
type SecretStorageEncrypted struct {
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
	MAC        string `json:"mac"`
}

// SecretStorageKeyDescription is m.secret_storage.key.[key ID] account data.
type SecretStorageKeyDescription struct {
	Name       string                   `json:"name,omitempty"`
	Algorithm  string                   `json:"algorithm"`
	IV         string                   `json:"iv,omitempty"`
	MAC        string                   `json:"mac,omitempty"`
	Passphrase *SecretStoragePassphrase `json:"passphrase,omitempty"`
}

// SecretStoragePassphrase describes m.pbkdf2 derivation.
type SecretStoragePassphrase struct {
	Algorithm  string `json:"algorithm"`
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	Bits       int    `json:"bits,omitempty"`
}

// GenerateSecretStorageKey returns a random 32-byte storage key.
func GenerateSecretStorageKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// EncodeRecoveryKey formats key with the Matrix recovery-key representation.
func EncodeRecoveryKey(key []byte) string {
	buf := make([]byte, 0, 2+len(key)+1)
	buf = append(buf, 0x8b, 0x01)
	buf = append(buf, key...)
	var parity byte
	for _, b := range buf {
		parity ^= b
	}
	buf = append(buf, parity)
	encoded := encodeBase58(buf)
	var b strings.Builder
	for i, r := range encoded {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// DecodeRecoveryKey parses a recovery key, ignoring whitespace.
func DecodeRecoveryKey(s string) ([]byte, error) {
	var cleaned strings.Builder
	for _, r := range s {
		if unicode.IsSpace(r) {
			continue
		}
		cleaned.WriteRune(r)
	}
	raw, err := decodeBase58(cleaned.String())
	if err != nil {
		return nil, err
	}
	if len(raw) < 4 || raw[0] != 0x8b || raw[1] != 0x01 {
		return nil, fmt.Errorf("crypto: bad recovery key header")
	}
	var parity byte
	for _, b := range raw[:len(raw)-1] {
		parity ^= b
	}
	if parity != raw[len(raw)-1] {
		return nil, fmt.Errorf("crypto: recovery key parity mismatch")
	}
	key := make([]byte, len(raw)-3)
	copy(key, raw[2:len(raw)-1])
	return key, nil
}

// PBKDF2SHA512 derives keyLen bytes with PBKDF2-HMAC-SHA-512.
func PBKDF2SHA512(password, salt []byte, iterations, keyLen int) ([]byte, error) {
	if iterations <= 0 || keyLen <= 0 {
		return nil, fmt.Errorf("crypto: bad PBKDF2 parameters")
	}
	prf := hmac.New(sha512.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	var block [4]byte
	U := make([]byte, hashLen)
	T := make([]byte, hashLen)
	for i := 1; i <= blocks; i++ {
		block[0] = byte(i >> 24)
		block[1] = byte(i >> 16)
		block[2] = byte(i >> 8)
		block[3] = byte(i)
		prf.Reset()
		_, _ = prf.Write(salt)
		_, _ = prf.Write(block[:])
		U = prf.Sum(U[:0])
		copy(T, U)
		for j := 1; j < iterations; j++ {
			prf.Reset()
			_, _ = prf.Write(U)
			U = prf.Sum(U[:0])
			for k := range T {
				T[k] ^= U[k]
			}
		}
		out = append(out, T...)
	}
	return out[:keyLen], nil
}

// DeriveSecretStorageKey derives a storage key from a passphrase description.
func DeriveSecretStorageKey(passphrase string, desc SecretStoragePassphrase) ([]byte, error) {
	if desc.Algorithm != SecretStoragePassphraseAlgorithm {
		return nil, fmt.Errorf("crypto: unsupported passphrase algorithm %s", desc.Algorithm)
	}
	bits := desc.Bits
	if bits == 0 {
		bits = 256
	}
	if bits%8 != 0 {
		return nil, fmt.Errorf("crypto: passphrase bits %d", bits)
	}
	return PBKDF2SHA512([]byte(passphrase), []byte(desc.Salt), desc.Iterations, bits/8)
}

func expandSecretStorageKey(key []byte, name string) (aesKey, macKey []byte, err error) {
	out, err := HKDFSHA256(key, make([]byte, 32), []byte(name), 64)
	if err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}

func secretStorageIV() ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	iv[8] &= 0x7f
	return iv, nil
}

func aesCTRSecret(key, iv, src []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(src))
	cipher.NewCTR(block, iv).XORKeyStream(out, src)
	return out, nil
}

// EncryptSecretStorage encrypts plaintext for secret name with key.
func EncryptSecretStorage(key []byte, name string, plaintext []byte) (SecretStorageEncrypted, error) {
	aesKey, macKey, err := expandSecretStorageKey(key, name)
	if err != nil {
		return SecretStorageEncrypted{}, err
	}
	iv, err := secretStorageIV()
	if err != nil {
		return SecretStorageEncrypted{}, err
	}
	ciphertext, err := aesCTRSecret(aesKey, iv, plaintext)
	if err != nil {
		return SecretStorageEncrypted{}, err
	}
	mac := HMACSHA256(macKey, ciphertext)
	return SecretStorageEncrypted{
		IV:         id.EncodeUnpadded(iv),
		Ciphertext: id.EncodeUnpadded(ciphertext),
		MAC:        id.EncodeUnpadded(mac),
	}, nil
}

// DecryptSecretStorage decrypts and checks the MAC.
func DecryptSecretStorage(key []byte, name string, enc SecretStorageEncrypted) ([]byte, error) {
	aesKey, macKey, err := expandSecretStorageKey(key, name)
	if err != nil {
		return nil, err
	}
	iv, err := id.DecodeUnpadded(enc.IV)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("crypto: secret storage IV length %d", len(iv))
	}
	ciphertext, err := id.DecodeUnpadded(enc.Ciphertext)
	if err != nil {
		return nil, err
	}
	mac, err := id.DecodeUnpadded(enc.MAC)
	if err != nil {
		return nil, err
	}
	want := HMACSHA256(macKey, ciphertext)
	if subtle.ConstantTimeCompare(mac, want) != 1 {
		return nil, fmt.Errorf("crypto: secret storage MAC mismatch")
	}
	return aesCTRSecret(aesKey, iv, ciphertext)
}

// SecretStorageKeyCheck builds the iv and mac used to verify a storage key.
func SecretStorageKeyCheck(key []byte) (iv, mac string, err error) {
	enc, err := EncryptSecretStorage(key, "", make([]byte, 32))
	if err != nil {
		return "", "", err
	}
	return enc.IV, enc.MAC, nil
}

// CheckSecretStorageKey reports whether key matches the stored iv and mac.
// Missing iv or mac means the key is assumed valid.
func CheckSecretStorageKey(key []byte, desc SecretStorageKeyDescription) error {
	if desc.IV == "" || desc.MAC == "" {
		return nil
	}
	_, err := DecryptSecretStorage(key, "", SecretStorageEncrypted{
		IV: desc.IV, Ciphertext: "", MAC: desc.MAC,
	})
	if err == nil {
		return nil
	}
	// The check ciphertext is the encryption of 32 zero bytes. Recompute it.
	aesKey, macKey, err2 := expandSecretStorageKey(key, "")
	if err2 != nil {
		return err2
	}
	iv, err2 := id.DecodeUnpadded(desc.IV)
	if err2 != nil {
		return err2
	}
	mac, err2 := id.DecodeUnpadded(desc.MAC)
	if err2 != nil {
		return err2
	}
	ciphertext, err2 := aesCTRSecret(aesKey, iv, make([]byte, 32))
	if err2 != nil {
		return err2
	}
	want := HMACSHA256(macKey, ciphertext)
	if subtle.ConstantTimeCompare(mac, want) != 1 {
		return fmt.Errorf("crypto: secret storage key check failed")
	}
	return nil
}

func encodeBase58(input []byte) string {
	zeros := 0
	for zeros < len(input) && input[zeros] == 0 {
		zeros++
	}
	size := (len(input)-zeros)*138/100 + 1
	buf := make([]byte, size)
	high := size - 1
	for _, b := range input[zeros:] {
		carry := int(b)
		j := size - 1
		for ; j > high || carry != 0; j-- {
			carry += 256 * int(buf[j])
			buf[j] = byte(carry % 58)
			carry /= 58
		}
		high = j
	}
	i := 0
	for i < size && buf[i] == 0 {
		i++
	}
	var out strings.Builder
	for ; zeros > 0; zeros-- {
		out.WriteByte(base58Alphabet[0])
	}
	for ; i < size; i++ {
		out.WriteByte(base58Alphabet[buf[i]])
	}
	return out.String()
}

func decodeBase58(input string) ([]byte, error) {
	if input == "" {
		return nil, fmt.Errorf("crypto: empty base58")
	}
	zeros := 0
	for zeros < len(input) && input[zeros] == base58Alphabet[0] {
		zeros++
	}
	size := len(input)*733/1000 + 1
	buf := make([]byte, size)
	high := size - 1
	for _, r := range input[zeros:] {
		carry := strings.IndexRune(base58Alphabet, r)
		if carry < 0 {
			return nil, fmt.Errorf("crypto: invalid base58")
		}
		j := size - 1
		for ; j > high || carry != 0; j-- {
			carry += 58 * int(buf[j])
			buf[j] = byte(carry % 256)
			carry /= 256
		}
		high = j
	}
	i := 0
	for i < size && buf[i] == 0 {
		i++
	}
	out := make([]byte, zeros+size-i)
	copy(out[zeros:], buf[i:])
	return out, nil
}
