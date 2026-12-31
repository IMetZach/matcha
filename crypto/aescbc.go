package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

const (
	aesKeySize = 32
	aesIVSize  = aes.BlockSize
	macSize    = 8
)

// PKCS7Pad pads src to a multiple of blockSize using PKCS#7.
func PKCS7Pad(src []byte, blockSize int) []byte {
	if blockSize <= 0 {
		return nil
	}
	n := blockSize - (len(src) % blockSize)
	out := make([]byte, len(src)+n)
	copy(out, src)
	for i := len(src); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

// PKCS7Unpad removes PKCS#7 padding. Every padding byte is checked.
func PKCS7Unpad(src []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 || len(src) == 0 || len(src)%blockSize != 0 {
		return nil, ErrBadPadding
	}
	n := int(src[len(src)-1])
	if n == 0 || n > blockSize || n > len(src) {
		return nil, ErrBadPadding
	}
	var diff byte
	for i := len(src) - n; i < len(src); i++ {
		diff |= src[i] ^ byte(n)
	}
	if diff != 0 {
		return nil, ErrBadPadding
	}
	return src[:len(src)-n], nil
}

// AESCBCEncrypt encrypts plaintext with AES-256-CBC and PKCS#7 padding.
func AESCBCEncrypt(key, iv, plaintext []byte) ([]byte, error) {
	if len(key) != aesKeySize || len(iv) != aesIVSize {
		return nil, ErrBadKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: AES: %w", err)
	}
	padded := PKCS7Pad(plaintext, aes.BlockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

// AESCBCDecrypt decrypts AES-256-CBC ciphertext and removes PKCS#7 padding.
func AESCBCDecrypt(key, iv, ciphertext []byte) ([]byte, error) {
	if len(key) != aesKeySize || len(iv) != aesIVSize {
		return nil, ErrBadKey
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, ErrBadPadding
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: AES: %w", err)
	}
	padded := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, ciphertext)
	return PKCS7Unpad(padded, aes.BlockSize)
}
