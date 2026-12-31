package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestRecoveryKeyRoundTrip(t *testing.T) {
	key, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	encoded := EncodeRecoveryKey(key)
	if encoded == "" || encoded[4] != ' ' {
		t.Fatalf("recovery key grouping %q", encoded)
	}
	got, err := DecodeRecoveryKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatalf("decoded %x", got)
	}
	bad := []byte(encoded)
	if bad[0] == '2' {
		bad[0] = '3'
	} else {
		bad[0] = '2'
	}
	if _, err := DecodeRecoveryKey(string(bad)); err == nil {
		t.Fatal("expected recovery key failure")
	}
}

func TestSecretStorageRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	plain := []byte("c2VjcmV0LWtleQ")
	enc, err := EncryptSecretStorage(key, SecretCrossSigningMaster, plain)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptSecretStorage(key, SecretCrossSigningMaster, enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plain %q", got)
	}
	enc.MAC = "AAAA"
	if _, err := DecryptSecretStorage(key, SecretCrossSigningMaster, enc); err == nil {
		t.Fatal("expected MAC failure")
	}
	iv, mac, err := SecretStorageKeyCheck(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSecretStorageKey(key, SecretStorageKeyDescription{IV: iv, MAC: mac}); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecretStorageKey(bytes.Repeat([]byte{8}, 32), SecretStorageKeyDescription{IV: iv, MAC: mac}); err == nil {
		t.Fatal("expected key check failure")
	}
}

func TestPBKDF2SHA512Known(t *testing.T) {
	// RFC 6070 does not cover SHA-512. This vector is PBKDF2-HMAC-SHA-512
	// password "password", salt "salt", 1 iteration, 64 bytes, from the
	// widely published RFC 6070 companion set.
	got, err := PBKDF2SHA512([]byte("password"), []byte("salt"), 1, 64)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce")
	if !bytes.Equal(got, want) {
		t.Fatalf("pbkdf2\n got %x\nwant %x", got, want)
	}
	key, err := DeriveSecretStorageKey("correct horse", SecretStoragePassphrase{
		Algorithm: SecretStoragePassphraseAlgorithm, Salt: "MmMsAlty", Iterations: 2, Bits: 256,
	})
	if err != nil || len(key) != 32 {
		t.Fatalf("derive %v %d", err, len(key))
	}
}

func FuzzSecretStorageDecrypt(f *testing.F) {
	f.Add("aaaa", "bbbb", "cccc")
	key := bytes.Repeat([]byte{1}, 32)
	f.Fuzz(func(t *testing.T, iv, ct, mac string) {
		_, _ = DecryptSecretStorage(key, "m.cross_signing.master", SecretStorageEncrypted{IV: iv, Ciphertext: ct, MAC: mac})
	})
}
