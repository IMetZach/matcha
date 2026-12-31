package matcha

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

func TestKeyBackupRestoreDecryptsHistoricalEvent(t *testing.T) {
	hs, srv, alice, _, room := startMegolmPair(t)
	ctx := context.Background()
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
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "backed up tea"}); err != nil {
		t.Fatal(err)
	}
	backupKey, info, err := alice.CreateKeyBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if backupKey == "" || info == nil || info.Version == "" || !info.Trusted {
		t.Fatalf("created backup %+v key empty=%v", info, backupKey == "")
	}
	if err := alice.UploadRoomKeys(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := alice.KeyBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Count < 1 || got.Algorithm != crypto.KeyBackupAlgorithm {
		t.Fatalf("backup after upload %+v", got)
	}
	if err := alice.UpdateKeyBackup(ctx); err != nil {
		t.Fatal(err)
	}

	hs.add("@alice:example.org", "ALICE2", "alice2-tok")
	alice2 := e2eClient(t, srv.URL, "@alice:example.org", "ALICE2", "alice2-tok")
	t.Cleanup(alice2.Close)
	if _, err := alice2.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	encrypted := encryptedEvent(t, alice2, room)
	if _, err := alice2.DecryptEvent(ctx, encrypted); err == nil {
		t.Fatal("new device decrypted before key backup restore")
	}
	if err := alice2.UnlockSecretStorage(ctx, recovery); err != nil {
		t.Fatal(err)
	}
	if err := alice2.RestoreCrossSigningSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	n, err := alice2.RestoreKeyBackup(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("restored %d sessions", n)
	}
	plain, err := alice2.DecryptEvent(ctx, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if plain.ContentString("body") != "backed up tea" {
		t.Fatalf("decrypted %+v", plain)
	}
}

func TestKeyBackupRejectsUntrustedUploadAndWrongKey(t *testing.T) {
	hs, _, alice, _, room := startMegolmPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "secret"}); err != nil {
		t.Fatal(err)
	}
	created, info, err := alice.CreateKeyBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.UploadRoomKeys(ctx); err != nil {
		t.Fatal(err)
	}

	hs.mu.Lock()
	if backup := hs.backups["@alice:example.org"]; backup != nil {
		backup.auth = json.RawMessage(`{"public_key":"` + info.AuthData.PublicKey + `"}`)
	}
	hs.mu.Unlock()
	unsigned := e2eClient(t, alice.Session().HomeserverURL, "@alice:example.org", "ALICE", "alice-tok")
	t.Cleanup(unsigned.Close)
	if _, err := unsigned.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := unsigned.UploadRoomKeys(ctx); err == nil {
		t.Fatal("unsigned backup accepted an upload")
	}

	fresh := e2eClient(t, alice.Session().HomeserverURL, "@alice:example.org", "ALICE", "alice-tok")
	t.Cleanup(fresh.Close)
	if _, err := fresh.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.RestoreKeyBackup(ctx, "not-a-key"); err == nil {
		t.Fatal("wrong backup key restored sessions")
	}
	n, err := fresh.RestoreKeyBackup(ctx, created)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("restore with typed key restored %d", n)
	}

	if err := alice.DeleteKeyBackup(ctx, info.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.KeyBackup(ctx); err == nil {
		t.Fatal("deleted backup still readable")
	}
}

func encryptedEvent(t *testing.T, c *Client, room id.RoomID) event.Event {
	t.Helper()
	evs, err := c.Store().RecentEvents(context.Background(), room, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range evs {
		if evs[i].Type == event.TypeRoomEncrypted {
			return evs[i]
		}
	}
	t.Fatalf("missing encrypted event: %+v", evs)
	return event.Event{}
}
