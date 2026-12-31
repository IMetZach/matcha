package crypto

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
)

func TestAccountPickleRoundTrip(t *testing.T) {
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.GenerateOneTimeKeys(3); err != nil {
		t.Fatal(err)
	}
	if err := a.GenerateFallbackKey(); err != nil {
		t.Fatal(err)
	}
	a.MarkKeysAsPublished()
	key := bytes.Repeat([]byte{0x11}, 32)
	blob, err := a.Pickle(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnpickleAccount(key, blob)
	if err != nil {
		t.Fatal(err)
	}
	if got.IdentityKeys() != a.IdentityKeys() {
		t.Fatalf("identity %+v vs %+v", got.IdentityKeys(), a.IdentityKeys())
	}
	if len(got.OneTimeKeys()) != 0 {
		t.Fatalf("published keys should stay published: %+v", got.OneTimeKeys())
	}
	fb, ok := got.FallbackKey()
	if !ok || fb.ID == "" {
		t.Fatal("fallback missing")
	}
	if _, err := UnpickleAccount([]byte("wrong-key-wrong-key-wrong-key!!"), blob); err == nil {
		t.Fatal("wrong key should fail")
	}
}

func TestUnencryptedAccountPickle(t *testing.T) {
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := a.Pickle(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnpickleAccount(nil, blob)
	if err != nil {
		t.Fatal(err)
	}
	if got.IdentityKeys() != a.IdentityKeys() {
		t.Fatal("identity mismatch")
	}
}

func TestFileStorePersistsAccount(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x22}, 32)
	st, err := NewFileStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAccount(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	st2, err := NewFileStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st2.Account(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.IdentityKeys() != a.IdentityKeys() {
		t.Fatalf("reloaded %+v", got)
	}
	if err := st2.Clear(context.Background()); err != nil {
		t.Fatal(err)
	}
	st3, err := NewFileStore(filepath.Join(dir), key)
	if err != nil {
		t.Fatal(err)
	}
	got, err = st3.Account(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatal("clear should drop the account")
	}
}
