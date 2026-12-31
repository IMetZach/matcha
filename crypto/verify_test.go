package crypto

import (
	"testing"
	"time"

	"github.com/IMetZach/matcha/id"
)

func TestToDeviceVerificationHandshake(t *testing.T) {
	alice := NewVerificationManager()
	bob := NewVerificationManager()
	alice.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	bob.now = alice.now

	v, req, err := alice.BeginToDeviceRequest("@alice:example.org", "ALICE", "@bob:example.org", "BOB", "txn-1")
	if err != nil {
		t.Fatal(err)
	}
	if v.Phase != PhaseRequested {
		t.Fatalf("phase %s", v.Phase)
	}
	if _, err := bob.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type:    req.Type,
		Sender:  "@alice:example.org",
		Device:  "ALICE",
		Content: req.Content,
		TS:      1_700_000_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	got := bob.Get("txn-1")
	if got == nil || got.Phase != PhaseRequested {
		t.Fatalf("bob request: %+v", got)
	}
	ready, err := bob.Accept("txn-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Handle("@alice:example.org", "ALICE", VerificationMessage{
		Type: ready.Type, Sender: "@bob:example.org", Device: "BOB", Content: ready.Content,
	}); err != nil {
		t.Fatal(err)
	}
	if alice.Get("txn-1").Phase != PhaseReady {
		t.Fatalf("alice phase %s", alice.Get("txn-1").Phase)
	}
	starts, err := alice.Start("txn-1", MethodSAS)
	if err != nil {
		t.Fatal(err)
	}
	if len(starts) == 0 || starts[0].Type != "m.key.verification.start" {
		t.Fatalf("start: %+v", starts)
	}
	if _, err := bob.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type: starts[0].Type, Sender: "@alice:example.org", Device: "ALICE", Content: starts[0].Content,
	}); err != nil {
		t.Fatal(err)
	}
	if bob.Get("txn-1").Phase != PhaseStarted {
		t.Fatalf("bob phase %s", bob.Get("txn-1").Phase)
	}
	doneA, err := alice.Done("txn-1")
	if err != nil {
		t.Fatal(err)
	}
	doneB, err := bob.Done("txn-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type: doneA.Type, Sender: "@alice:example.org", Device: "ALICE", Content: doneA.Content,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Handle("@alice:example.org", "ALICE", VerificationMessage{
		Type: doneB.Type, Sender: "@bob:example.org", Device: "BOB", Content: doneB.Content,
	}); err != nil {
		t.Fatal(err)
	}
	if alice.Get("txn-1").Snapshot().Phase != PhaseDone {
		t.Fatalf("alice not done: %+v", alice.Get("txn-1").Snapshot())
	}
	if bob.Get("txn-1").Snapshot().Phase != PhaseDone {
		t.Fatalf("bob not done: %+v", bob.Get("txn-1").Snapshot())
	}
}

func TestInRoomVerificationCancel(t *testing.T) {
	alice := NewVerificationManager()
	bob := NewVerificationManager()
	v, req, err := alice.BeginInRoomRequest("@alice:example.org", "ALICE", "@bob:example.org", "!dm:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.BindInRoomRequestID(v.ID, "$req:example.org"); err != nil {
		t.Fatal(err)
	}
	msg := VerificationMessage{
		Type:    "m.room.message",
		Sender:  "@alice:example.org",
		Device:  "ALICE",
		Content: req.Content,
		EventID: "$req:example.org",
		RoomID:  "!dm:example.org",
	}
	if _, err := bob.Handle("@bob:example.org", "BOB", msg); err != nil {
		t.Fatal(err)
	}
	if bob.Get("$req:example.org") == nil {
		t.Fatal("bob missing in-room request")
	}
	cancel, err := bob.Cancel("$req:example.org", CancelUser, "no")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Handle("@alice:example.org", "ALICE", VerificationMessage{
		Type: cancel.Type, Sender: "@bob:example.org", Device: "BOB", Content: cancel.Content, RoomID: "!dm:example.org",
	}); err != nil {
		t.Fatal(err)
	}
	if alice.Get("$req:example.org").Snapshot().Phase != PhaseCancelled {
		t.Fatalf("phase %s", alice.Get("$req:example.org").Snapshot().Phase)
	}
}

func TestUnknownTransactionCancel(t *testing.T) {
	m := NewVerificationManager()
	out, err := m.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type:    "m.key.verification.ready",
		Sender:  "@alice:example.org",
		Device:  "ALICE",
		Content: map[string]any{"transaction_id": "missing", "from_device": "ALICE", "methods": []any{"m.sas.v1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Content["code"] != CancelUnknownTransaction {
		t.Fatalf("out %+v", out)
	}
}

func TestStaleToDeviceRequestIgnored(t *testing.T) {
	m := NewVerificationManager()
	m.now = func() time.Time { return time.UnixMilli(1_700_000_000_000) }
	_, err := m.Handle("@bob:example.org", "BOB", VerificationMessage{
		Type:   "m.key.verification.request",
		Sender: "@alice:example.org",
		Device: "ALICE",
		Content: map[string]any{
			"from_device":    "ALICE",
			"methods":        []any{"m.sas.v1"},
			"timestamp":      float64(1_700_000_000_000 - 11*60*1000),
			"transaction_id": "old",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.Get("old") != nil {
		t.Fatal("stale request should be ignored")
	}
}

func TestDualStartKeepsSmallerUser(t *testing.T) {
	if !startWins("@alice:example.org", "A", "@bob:example.org", "B") {
		t.Fatal("alice should win")
	}
	if startWins("@bob:example.org", "B", "@alice:example.org", "A") {
		t.Fatal("bob should lose")
	}
	if !startWins("@alice:example.org", "AAA", "@alice:example.org", "BBB") {
		t.Fatal("smaller device should win")
	}
}

func FuzzVerificationDecode(f *testing.F) {
	f.Add([]byte(`{"transaction_id":"t","from_device":"D","methods":["m.sas.v1"]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := NewVerificationManager()
		var content map[string]any
		_ = jsonUnmarshal(data, &content)
		_, _ = m.Handle(id.UserID("@bob:example.org"), "BOB", VerificationMessage{
			Type:    "m.key.verification.request",
			Sender:  "@alice:example.org",
			Device:  "ALICE",
			Content: content,
			TS:      time.Now().UnixMilli(),
		})
	})
}
