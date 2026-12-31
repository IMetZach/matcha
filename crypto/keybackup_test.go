package crypto

import (
	"bytes"
	"testing"

	"github.com/IMetZach/matcha/id"
)

func TestKeyBackupRoundTrip(t *testing.T) {
	backup, err := GenerateKeyBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	session := BackedUpSessionData{
		Algorithm:                    AlgorithmMegolm,
		ForwardingCurve25519KeyChain: []string{},
		SenderClaimedKeys:            map[string]string{"ed25519": "abc"},
		SenderKey:                    "sender",
		SessionKey:                   "session-export",
	}
	enc, err := EncryptKeyBackup(backup.PublicBytes(), session)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptKeyBackup(backup.PrivateBytes(), enc)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionKey != session.SessionKey || got.SenderKey != session.SenderKey {
		t.Fatalf("session %+v", got)
	}
	enc.MAC = id.EncodeUnpadded(bytes.Repeat([]byte{1}, 8))
	if _, err := DecryptKeyBackup(backup.PrivateBytes(), enc); err == nil {
		t.Fatal("expected MAC failure")
	}
}

func TestKeyBackupAuthDataSignature(t *testing.T) {
	backup, err := GenerateKeyBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	sign, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := SignKeyBackupAuthData(KeyBackupAuthData{PublicKey: backup.PublicBase64()}, "@alice:example.org", "DEVICE", sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyKeyBackupAuthData(auth, "@alice:example.org", "DEVICE", sign.PublicBytes()); err != nil {
		t.Fatal(err)
	}
	auth.PublicKey = "other"
	if err := VerifyKeyBackupAuthData(auth, "@alice:example.org", "DEVICE", sign.PublicBytes()); err == nil {
		t.Fatal("expected signature failure")
	}
}

func FuzzKeyBackupDecrypt(f *testing.F) {
	f.Add("aaaa", "bbbb", "cccc")
	priv := bytes.Repeat([]byte{3}, 32)
	f.Fuzz(func(t *testing.T, ephemeral, ciphertext, mac string) {
		_, _ = DecryptKeyBackup(priv, KeyBackupSessionData{Ephemeral: ephemeral, Ciphertext: ciphertext, MAC: mac})
	})
}
