package matcha

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

func TestSecretStorageRecoveryRoundTrip(t *testing.T) {
	hs := newE2EHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()
	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	ctx := context.Background()
	if _, err := alice.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := alice.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	recovery, err := alice.CreateSecretStorage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.StoreCrossSigningSecrets(ctx); err != nil {
		t.Fatal(err)
	}

	fresh := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer fresh.Close()
	if err := fresh.UnlockSecretStorage(ctx, recovery); err != nil {
		t.Fatal(err)
	}
	if err := fresh.RestoreCrossSigningSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	priv, err := fresh.crypto.CrossSigningPrivate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if priv.Empty() || len(priv.Master) == 0 {
		t.Fatal("cross-signing secrets were not restored")
	}
	bad := []byte(recovery)
	if bad[0] == '2' {
		bad[0] = '3'
	} else {
		bad[0] = '2'
	}
	if err := fresh.UnlockSecretStorage(ctx, string(bad)); err == nil {
		t.Fatal("expected bad recovery key to fail")
	}
}

func TestSecretStoragePassphrase(t *testing.T) {
	hs := newE2EHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()
	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	ctx := context.Background()
	if err := alice.CreateSecretStoragePassphrase(ctx, "correct horse"); err != nil {
		t.Fatal(err)
	}
	if err := alice.StoreSecret(ctx, "org.example.secret", "hello"); err != nil {
		t.Fatal(err)
	}
	fresh := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer fresh.Close()
	if err := fresh.UnlockSecretStoragePassphrase(ctx, "correct horse"); err != nil {
		t.Fatal(err)
	}
	got, err := fresh.LoadSecret(ctx, "org.example.secret")
	if err != nil {
		t.Fatal(err)
	}
	if got != "hello" {
		t.Fatalf("secret %q", got)
	}
}

func TestSecretShareBetweenDevices(t *testing.T) {
	hs := newE2EHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@alice:example.org", "PHONE", "phone-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()
	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	phone := e2eClient(t, srv.URL, "@alice:example.org", "PHONE", "phone-tok")
	defer phone.Close()
	ctx := context.Background()
	if _, err := alice.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := alice.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.CreateSecretStorage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := alice.StoreCrossSigningSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	if err := alice.SignOwnDevice(ctx, "PHONE"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		crypto.SecretCrossSigningMaster,
		crypto.SecretCrossSigningSelfSigning,
		crypto.SecretCrossSigningUserSigning,
	} {
		if err := phone.RequestSecret(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 4; i++ {
		if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
			t.Fatal(err)
		}
		if _, err := phone.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
			t.Fatal(err)
		}
	}
	priv, err := phone.crypto.CrossSigningPrivate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if priv.Empty() {
		t.Fatalf("phone did not receive secrets errs=%v %v", alice.ToDeviceErrors(), phone.ToDeviceErrors())
	}
	if _, err := phone.QueryKeys(ctx, map[id.UserID][]id.DeviceID{"@alice:example.org": nil}); err != nil {
		t.Fatal(err)
	}
}
