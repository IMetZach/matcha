package media

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"

	"github.com/IMetZach/matcha/id"
)

const encryptedFileVersion = "v2"

// JWK is the JSON Web Key that carries an attachment AES-CTR key.
type JWK struct {
	Alg    string   `json:"alg"`
	Ext    bool     `json:"ext"`
	K      string   `json:"k"`
	KeyOps []string `json:"key_ops"`
	Kty    string   `json:"kty"`
}

// EncryptedFile is the Matrix EncryptedFile object for an uploaded blob.
type EncryptedFile struct {
	URL    string            `json:"url"`
	V      string            `json:"v"`
	Key    JWK               `json:"key"`
	IV     string            `json:"iv"`
	Hashes map[string]string `json:"hashes"`
}

// EncryptAttachment encrypts plaintext with a fresh AES-256-CTR key.
// The 128-bit counter block is a random 64-bit IV followed by a 64-bit
// counter that starts at zero.
func EncryptAttachment(plaintext []byte) ([]byte, EncryptedFile, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, EncryptedFile{}, err
	}
	iv := make([]byte, 16)
	if _, err := rand.Read(iv[:8]); err != nil {
		return nil, EncryptedFile{}, err
	}
	ct, err := aesCTR(key, iv, plaintext)
	if err != nil {
		return nil, EncryptedFile{}, err
	}
	sum := sha256.Sum256(ct)
	return ct, EncryptedFile{
		V: encryptedFileVersion,
		Key: JWK{
			Alg:    "A256CTR",
			Ext:    true,
			K:      id.EncodeUnpaddedURL(key),
			KeyOps: []string{"encrypt", "decrypt"},
			Kty:    "oct",
		},
		IV: id.EncodeUnpadded(iv),
		Hashes: map[string]string{
			"sha256": id.EncodeUnpadded(sum[:]),
		},
	}, nil
}

// DecryptAttachment verifies the ciphertext hash and decrypts the file.
func DecryptAttachment(ciphertext []byte, file EncryptedFile) ([]byte, error) {
	if file.V != encryptedFileVersion {
		return nil, fmt.Errorf("media: unsupported encrypted file version %q", file.V)
	}
	if file.Key.Alg != "A256CTR" {
		return nil, fmt.Errorf("media: unsupported attachment algorithm %q", file.Key.Alg)
	}
	if file.Key.Kty != "" && file.Key.Kty != "oct" {
		return nil, fmt.Errorf("media: unsupported attachment key type %q", file.Key.Kty)
	}
	want, ok := file.Hashes["sha256"]
	if !ok || want == "" {
		return nil, fmt.Errorf("media: encrypted file missing sha256 hash")
	}
	sum := sha256.Sum256(ciphertext)
	wantRaw, err := id.DecodeUnpadded(want)
	if err != nil || len(wantRaw) != sha256.Size || subtle.ConstantTimeCompare(sum[:], wantRaw) != 1 {
		return nil, fmt.Errorf("media: encrypted file hash mismatch")
	}
	key, err := decodeAttachmentKey(file.Key.K)
	if err != nil {
		return nil, err
	}
	iv, err := id.DecodeUnpadded(file.IV)
	if err != nil {
		return nil, err
	}
	if len(iv) != 16 {
		return nil, fmt.Errorf("media: attachment IV length %d", len(iv))
	}
	for _, b := range iv[8:] {
		if b != 0 {
			return nil, fmt.Errorf("media: attachment IV counter is not zero")
		}
	}
	return aesCTR(key, iv, ciphertext)
}

func decodeAttachmentKey(k string) ([]byte, error) {
	if b, err := id.DecodeUnpaddedURL(k); err == nil {
		return b, nil
	}
	return id.DecodeUnpadded(k)
}

func aesCTR(key, iv, src []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("media: attachment key length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(src))
	cipher.NewCTR(block, iv).XORKeyStream(out, src)
	return out, nil
}
