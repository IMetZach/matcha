package crypto

import (
	"encoding/hex"
	"testing"
)

func TestOlmBrokenMACBase64Vector(t *testing.T) {
	// Published example from libolm merge request 16 (Apache-2.0).
	mac, err := hex.DecodeString("7969bb13255e77f8e0225e1d9d050fe6f673ecd9504e38c850c8529ea8b30ae6")
	if err != nil {
		t.Fatal(err)
	}
	got := olmBrokenMACBase64(mac)
	want := "eWm7NyVeVmXgbVhnYlZobllsWm9ibGxzV205aWJHeHo"
	if got != want {
		t.Fatalf("broken base64\n got %s\nwant %s", got, want)
	}
}

func TestSASDecimalAndEmojiKnownBytes(t *testing.T) {
	dec := sasDecimal([]byte{0x00, 0x11, 0x22, 0x33, 0x44})
	if dec[0] != 1000+(0<<5|0x11>>3) {
		t.Fatalf("decimal0 %d", dec[0])
	}
	emoji := sasEmoji([]byte{0, 1, 2, 3, 4, 5})
	if len(emoji) != 7 || emoji[0].Description == "" {
		t.Fatalf("emoji %+v", emoji)
	}
}

func TestSASTwoPartyMAC(t *testing.T) {
	alice := NewVerificationManager()
	bob := NewVerificationManager()
	_, req, err := alice.BeginToDeviceRequest("@alice:example.org", "ALICE", "@bob:example.org", "BOB", "sas-txn")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type: req.Type, Sender: "@alice:example.org", Device: "ALICE", Content: req.Content, TS: reqTimestamp(req),
	}); err != nil {
		t.Fatal(err)
	}
	ready, err := bob.Accept("sas-txn")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Handle("@alice:example.org", "ALICE", VerificationMessage{
		Type: ready.Type, Sender: "@bob:example.org", Device: "BOB", Content: ready.Content,
	}); err != nil {
		t.Fatal(err)
	}
	starts, err := alice.Start("sas-txn", MethodSAS)
	if err != nil {
		t.Fatal(err)
	}
	out, err := bob.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type: starts[0].Type, Sender: "@alice:example.org", Device: "ALICE", Content: starts[0].Content,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Type != "m.key.verification.accept" {
		t.Fatalf("accept %+v", out)
	}
	keysAlice, err := alice.Handle("@alice:example.org", "ALICE", VerificationMessage{
		Type: out[0].Type, Sender: "@bob:example.org", Device: "BOB", Content: out[0].Content,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(keysAlice) != 1 || keysAlice[0].Type != "m.key.verification.key" {
		t.Fatalf("alice key %+v", keysAlice)
	}
	keysBob, err := bob.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type: keysAlice[0].Type, Sender: "@alice:example.org", Device: "ALICE", Content: keysAlice[0].Content,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(keysBob) != 1 || keysBob[0].Type != "m.key.verification.key" {
		t.Fatalf("bob key %+v", keysBob)
	}
	if _, err := alice.Handle("@alice:example.org", "ALICE", VerificationMessage{
		Type: keysBob[0].Type, Sender: "@bob:example.org", Device: "BOB", Content: keysBob[0].Content,
	}); err != nil {
		t.Fatal(err)
	}
	a := alice.Get("sas-txn").Snapshot()
	b := bob.Get("sas-txn").Snapshot()
	if a.SAS == nil || b.SAS == nil || !a.SAS.HaveSAS || !b.SAS.HaveSAS {
		t.Fatalf("SAS missing alice=%+v bob=%+v", a.SAS, b.SAS)
	}
	if a.SAS.Decimal != b.SAS.Decimal {
		t.Fatalf("decimal %v vs %v", a.SAS.Decimal, b.SAS.Decimal)
	}
	if len(a.SAS.Emoji) != 7 || len(b.SAS.Emoji) != 7 {
		t.Fatalf("emoji lens %d %d", len(a.SAS.Emoji), len(b.SAS.Emoji))
	}
	for i := range a.SAS.Emoji {
		if a.SAS.Emoji[i] != b.SAS.Emoji[i] {
			t.Fatalf("emoji %d %+v vs %+v", i, a.SAS.Emoji[i], b.SAS.Emoji[i])
		}
	}
	alice.SetSASKeys("sas-txn", map[string]string{"ed25519:ALICE": "alicepub"}, map[string]string{"ed25519:BOB": "bobpub"})
	bob.SetSASKeys("sas-txn", map[string]string{"ed25519:BOB": "bobpub"}, map[string]string{"ed25519:ALICE": "alicepub"})
	macA, err := alice.ConfirmSAS("sas-txn")
	if err != nil {
		t.Fatal(err)
	}
	macB, err := bob.ConfirmSAS("sas-txn")
	if err != nil {
		t.Fatal(err)
	}
	doneFromB, err := alice.Handle("@alice:example.org", "ALICE", VerificationMessage{
		Type: macB[0].Type, Sender: "@bob:example.org", Device: "BOB", Content: macB[0].Content,
	})
	if err != nil {
		t.Fatal(err)
	}
	doneFromA, err := bob.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type: macA[0].Type, Sender: "@alice:example.org", Device: "ALICE", Content: macA[0].Content,
	})
	if err != nil {
		t.Fatal(err)
	}
	if alice.Get("sas-txn").Snapshot().SAS == nil || !alice.Get("sas-txn").Snapshot().SAS.Verified {
		t.Fatalf("alice not verified done=%+v", doneFromB)
	}
	if bob.Get("sas-txn").Snapshot().SAS == nil || !bob.Get("sas-txn").Snapshot().SAS.Verified {
		t.Fatalf("bob not verified done=%+v", doneFromA)
	}
}

func reqTimestamp(msg VerificationMessage) int64 {
	switch n := msg.Content["timestamp"].(type) {
	case int64:
		return n
	case float64:
		return int64(n)
	default:
		return 0
	}
}

func FuzzSASMessage(f *testing.F) {
	f.Add([]byte(`{"key":"abc","transaction_id":"t"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := NewVerificationManager()
		var content map[string]any
		_ = jsonUnmarshal(data, &content)
		_, _ = m.Handle("@bob:example.org", "BOB", VerificationMessage{
			Type: "m.key.verification.key", Sender: "@alice:example.org", Device: "ALICE", Content: content,
		})
	})
}
