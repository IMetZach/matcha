package crypto

import (
	"encoding/json"
	"testing"
)

func TestParseDeviceKeysAndSignedOTK(t *testing.T) {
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
	dk, err := ParseDeviceKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !dk.SupportsOlm() {
		t.Fatal("expected Olm algorithm")
	}
	if err := a.GenerateOneTimeKeys(1); err != nil {
		t.Fatal(err)
	}
	signed, err := a.SignedOneTimeKeyJSON("@alice:example.org", "DEVICE", a.OneTimeKeys()[0])
	if err != nil {
		t.Fatal(err)
	}
	pub, fallback, err := ParseSignedCurve25519("@alice:example.org", "DEVICE", dk.Ed25519, signed)
	if err != nil {
		t.Fatal(err)
	}
	if fallback || len(pub) != KeySize {
		t.Fatalf("pub=%d fallback=%v", len(pub), fallback)
	}
	signed["key"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, _, err := ParseSignedCurve25519("@alice:example.org", "DEVICE", dk.Ed25519, signed); err == nil {
		t.Fatal("tampered key verified")
	}
}

func TestMemoryStoreClearAndSoftKeep(t *testing.T) {
	ctx := t.Context()
	st := NewMemoryStore()
	acct, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	got, err := st.Account(ctx)
	if err != nil || got == nil {
		t.Fatalf("account missing: %v", err)
	}
	if err := st.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	got, err = st.Account(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatal("Clear left the account in the store")
	}
}

func FuzzParseDeviceKeys(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"user_id":"@a:b","device_id":"D","keys":{},"signatures":{}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseDeviceKeys(data)
	})
}
