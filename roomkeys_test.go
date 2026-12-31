package matcha

import (
	"context"
	"errors"
	"testing"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

func TestForwardRoomKeyToNewOwnDevice(t *testing.T) {
	hs, srv, alice, _, room := startMegolmPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "history"}); err != nil {
		t.Fatal(err)
	}

	hs.add("@alice:example.org", "ALICE2", "alice2-tok")
	alice2 := e2eClient(t, srv.URL, "@alice:example.org", "ALICE2", "alice2-tok")
	t.Cleanup(alice2.Close)
	if _, err := alice2.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	evs, err := alice2.Store().RecentEvents(ctx, room, 0)
	if err != nil {
		t.Fatal(err)
	}
	var encrypted event.Event
	for _, ev := range evs {
		if ev.Type == event.TypeRoomEncrypted {
			encrypted = ev
		}
	}
	if encrypted.EventID == "" {
		t.Fatal("alice2 missing encrypted history")
	}
	if _, err := alice2.DecryptEvent(ctx, encrypted); err == nil {
		t.Fatal("expected missing session before key request")
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	plain, err := alice2.DecryptEvent(ctx, encrypted)
	if err != nil {
		t.Fatalf("after forward: %v errs=%v", err, alice2.ToDeviceErrors())
	}
	if plain.ContentString("body") != "history" {
		t.Fatalf("got %s", plain.ContentString("body"))
	}
}

func TestKeyRequestFromOtherUserIsWithheld(t *testing.T) {
	_, _, alice, bob, room := startMegolmPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "shared"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	evs, err := bob.Store().RecentEvents(ctx, room, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sessionID string
	for _, ev := range evs {
		if ev.Type == event.TypeRoomEncrypted {
			sessionID = ev.ContentString("session_id")
		}
	}
	if sessionID == "" {
		t.Fatal("missing session id")
	}
	err = bob.SendToDevice(ctx, event.TypeRoomKeyRequest, "req1", map[id.UserID]map[id.DeviceID]any{
		"@alice:example.org": {
			"ALICE": map[string]any{
				"action":               "request",
				"request_id":           "req1",
				"requesting_device_id": "BOB",
				"body": map[string]any{
					"algorithm":  crypto.AlgorithmMegolm,
					"room_id":    string(room),
					"session_id": sessionID,
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	var saw bool
	for _, ev := range bob.ToDeviceEvents() {
		if ev.Type == event.TypeRoomKeyWithheld {
			saw = true
			if ev.Content == nil {
				t.Fatal("empty withheld content")
			}
		}
	}
	if !saw {
		t.Fatalf("bob missing withheld notice: %+v", bob.ToDeviceEvents())
	}
}

func TestWithheldKeyIsTypedDecryptFailure(t *testing.T) {
	_, _, _, bob, room := startMegolmPair(t)
	ctx := context.Background()
	ev := event.Event{
		Type:    event.TypeRoomEncrypted,
		EventID: "$missing:example.org",
		RoomID:  string(room),
		Sender:  "@alice:example.org",
		Content: []byte(`{"algorithm":"m.megolm.v1.aes-sha2","ciphertext":"AA","session_id":"sess"}`),
	}
	if err := bob.handleWithheldKey(ctx, "@alice:example.org", []byte(`{
		"algorithm":"m.megolm.v1.aes-sha2",
		"code":"m.unavailable",
		"reason":"no key",
		"room_id":"!enc:example.org",
		"session_id":"sess",
		"sender_key":"abc"
	}`)); err != nil {
		t.Fatal(err)
	}
	_, err := bob.DecryptEvent(ctx, ev)
	var derr *crypto.DecryptError
	if err == nil || !errors.As(err, &derr) || derr.Withheld == nil || derr.Withheld.Code != "m.unavailable" {
		t.Fatalf("got %v", err)
	}
}
