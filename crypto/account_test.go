package crypto

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestNewAccountIdentityKeys(t *testing.T) {
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	ids := a.IdentityKeys()
	if ids.Ed25519 == "" || ids.Curve25519 == "" {
		t.Fatalf("missing identity keys: %+v", ids)
	}
	if _, err := DecodeEd25519Public(ids.Ed25519); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCurve25519Public(ids.Curve25519); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Ed25519Public(), a.Curve25519Public()) {
		t.Fatal("ed25519 and curve25519 identity keys must be distinct")
	}
}

func TestOneTimeAndFallbackKeys(t *testing.T) {
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.GenerateOneTimeKeys(5); err != nil {
		t.Fatal(err)
	}
	otks := a.OneTimeKeys()
	if len(otks) != 5 {
		t.Fatalf("got %d unpublished OTKs", len(otks))
	}
	a.MarkKeysAsPublished()
	if len(a.OneTimeKeys()) != 0 {
		t.Fatal("published OTKs still unpublished")
	}
	if err := a.GenerateFallbackKey(); err != nil {
		t.Fatal(err)
	}
	fb, ok := a.FallbackKey()
	if !ok || !fb.Fallback || len(fb.Public) != KeySize {
		t.Fatalf("fallback: %+v ok=%v", fb, ok)
	}
	first := fb.Public
	if err := a.GenerateFallbackKey(); err != nil {
		t.Fatal(err)
	}
	fb2, _ := a.FallbackKey()
	if bytes.Equal(first, fb2.Public) {
		t.Fatal("fallback key did not rotate")
	}
	a.RemoveOneTimeKey(otks[0].Public)
	if _, found := a.lookupPrivate(otks[0].Public); found {
		t.Fatal("removed one-time key still present")
	}
	if _, found := a.lookupPrivate(first); !found {
		t.Fatal("previous fallback key should be retained")
	}
	a.ForgetOldFallbackKey()
	if _, found := a.lookupPrivate(first); found {
		t.Fatal("forgotten fallback key still present")
	}
}

func TestDeviceKeysJSONSignature(t *testing.T) {
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	obj, err := a.DeviceKeysJSON("@alice:example.org", "DEVICE")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	sigs := obj["signatures"].(map[string]any)
	user := sigs["@alice:example.org"].(map[string]any)
	sigB64 := user["ed25519:DEVICE"].(string)
	sig, err := DecodeEd25519Signature(sigB64)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyJSONBytes(a.Ed25519Public(), raw, sig); err != nil {
		t.Fatal(err)
	}
	if err := a.GenerateOneTimeKeys(1); err != nil {
		t.Fatal(err)
	}
	otk := a.OneTimeKeys()[0]
	signed, err := a.SignedOneTimeKeyJSON("@alice:example.org", "DEVICE", otk)
	if err != nil {
		t.Fatal(err)
	}
	sraw, _ := json.Marshal(signed)
	ssig, err := DecodeEd25519Signature(signed["signatures"].(map[string]any)["@alice:example.org"].(map[string]any)["ed25519:DEVICE"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyJSONBytes(a.Ed25519Public(), sraw, ssig); err != nil {
		t.Fatal(err)
	}
}

func TestOneTimeKeyCap(t *testing.T) {
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.GenerateOneTimeKeys(MaxOneTimeKeys() + 10); err != nil {
		t.Fatal(err)
	}
	a.MarkKeysAsPublished()
	if err := a.GenerateOneTimeKeys(5); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	n := len(a.oneTime)
	a.mu.Unlock()
	if n > MaxOneTimeKeys() {
		t.Fatalf("stored %d keys, cap %d", n, MaxOneTimeKeys())
	}
}
