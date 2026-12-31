package megolm

import (
	"bytes"
	"strings"
	"testing"

	"github.com/IMetZach/matcha/crypto"
)

// libolm Group message send/receive random bytes (160 needed; extra unused).
const libolmOutboundRandom = "" +
	"0123456789ABDEF0123456789ABCDEF" +
	"0123456789ABDEF0123456789ABCDEF" +
	"0123456789ABDEF0123456789ABCDEF" +
	"0123456789ABDEF0123456789ABCDEF" +
	"0123456789ABDEF0123456789ABCDEF" +
	"0123456789ABDEF0123456789ABCDEF"

// Published libolm inbound fixtures (Apache-2.0). See testdata/ATTRIBUTION.md.
const (
	libolmSessionKey = "AgAAAAAwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMzQ1Njc4OUFCREVGMDEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkRFRjAxMjM0NTY3ODlBQkNERUYwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMw0bdg1BDq4Px/slBow06q8n/B9WBfwWYyNOB8DlUmXGGwrFmaSb9bR/eY8xgERrxmP07hFmD9uqA2p8PMHdnV5ysmgufE6oLZ5+8/mWQOW3VVTnDIlnwd8oHUYRuk8TCQ"
	libolmMessage    = "AwgAEhAcbh6UpbByoyZxufQ+h2B+8XHMjhR69G8F4+qjMaFlnIXusJZX3r8LnRORG9T3DXFdbVuvIWrLyRfm4i8QRbe8VPwGRFG57B1CtmxanuP8bHtnnYqlwPsD"
	libolmBadSigKey  = "AgAAAAAwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMzQ1Njc4OUFCREVGMDEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkRFRjAxMjM0NTY3ODlBQkNERUYwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMztqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop4lx1cSN3Xv1TgfLPW8rhGiW+hHiMxd36nRuxscNv9k4oJA/KP+o0mi1wv44StrEJ1wwx9WZHBUIWkQbaBSuBDw"
	libolmBadSigMsg  = "AwgAEhAcbh6UpbByoyZxufQ+h2B+8XHMjhR69G8nP4pNZGl/3QMgrzCZPmP+F2aPLyKPzxRPBMUkeXRJ6Iqm5NeOdx2eERgTW7P20CM+lL3Xpk+ZUOOPvsSQNaAL"
)

func TestLibolmOutboundSessionKeyAndMessage(t *testing.T) {
	out, err := NewOutboundSessionFrom(strings.NewReader(libolmOutboundRandom))
	if err != nil {
		t.Fatal(err)
	}
	share, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	if share != libolmSessionKey {
		t.Fatalf("session key mismatch\n got %s\nwant %s", share, libolmSessionKey)
	}
	msg, err := out.Encrypt([]byte("Message"))
	if err != nil {
		t.Fatal(err)
	}
	if Encode(msg) != libolmMessage {
		t.Fatalf("ciphertext mismatch\n got %s\nwant %s", Encode(msg), libolmMessage)
	}
}

func TestLibolmInboundDecrypt(t *testing.T) {
	in, err := NewInboundSession(libolmSessionKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Decode(libolmMessage)
	if err != nil {
		t.Fatal(err)
	}
	pt, idx, err := in.Decrypt(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "Message" || idx != 0 {
		t.Fatalf("got %q index %d", pt, idx)
	}
}

func TestLibolmExportImport(t *testing.T) {
	in, err := NewInboundSession(libolmSessionKey)
	if err != nil {
		t.Fatal(err)
	}
	exported, err := in.Export()
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ImportInboundSession(exported)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Decode(libolmMessage)
	if err != nil {
		t.Fatal(err)
	}
	pt, idx, err := imported.Decrypt(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "Message" || idx != 0 {
		t.Fatalf("got %q index %d", pt, idx)
	}
}

func TestLibolmBadSignatureRejected(t *testing.T) {
	in, err := NewInboundSession(libolmBadSigKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Decode(libolmBadSigMsg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Decrypt(raw); err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	in2, err := NewInboundSession(libolmBadSigKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in2.Decrypt(raw); err == nil {
		t.Fatal("expected bad signature")
	}
}

func TestRoundTripAndReplay(t *testing.T) {
	out, err := NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	key, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInboundSession(key)
	if err != nil {
		t.Fatal(err)
	}
	if in.ID() != out.ID() {
		t.Fatalf("session ids differ")
	}
	msg, err := out.Encrypt([]byte("It's a secret to everybody"))
	if err != nil {
		t.Fatal(err)
	}
	pt, idx, err := in.Decrypt(msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "It's a secret to everybody" || idx != 0 {
		t.Fatalf("got %q index %d", pt, idx)
	}
	if _, _, err := in.Decrypt(msg); err != ErrReplay {
		t.Fatalf("replay: %v", err)
	}
}

func TestOutOfOrderAndFastForward(t *testing.T) {
	out, err := NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	key, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInboundSession(key)
	if err != nil {
		t.Fatal(err)
	}
	var msgs [][]byte
	for i := 0; i < 300; i++ {
		m, err := out.Encrypt([]byte{byte(i), byte(i >> 8)})
		if err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m)
	}
	pt, idx, err := in.Decrypt(msgs[299])
	if err != nil {
		t.Fatal(err)
	}
	if idx != 299 || pt[0] != 299&0xff {
		t.Fatalf("fast-forward decrypt idx=%d pt=%v", idx, pt)
	}
	pt, idx, err = in.Decrypt(msgs[0])
	if err != nil {
		t.Fatal(err)
	}
	if idx != 0 || pt[0] != 0 {
		t.Fatalf("early decrypt idx=%d", idx)
	}
	pt, idx, err = in.Decrypt(msgs[255])
	if err != nil {
		t.Fatal(err)
	}
	if idx != 255 {
		t.Fatalf("idx %d", idx)
	}
}

func TestRatchetJumpMatchesSteps(t *testing.T) {
	var data [ratchetLength]byte
	for i := range data {
		data[i] = byte(i)
	}
	step := newRatchet(data)
	jump := newRatchet(data)
	for i := 0; i < 600; i++ {
		step.advance()
	}
	if err := jump.advanceTo(600); err != nil {
		t.Fatal(err)
	}
	if step.counter != jump.counter || !bytes.Equal(step.data[:], jump.data[:]) {
		t.Fatal("jump ratchet diverged from stepwise advance")
	}
}

func TestPickleContinuesSession(t *testing.T) {
	out, err := NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := out.Encrypt([]byte("one")); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x44}, 32)
	blob, err := out.Pickle(key)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnpickleOutbound(key, blob)
	if err != nil {
		t.Fatal(err)
	}
	if restored.ID() != out.ID() || restored.MessageIndex() != 1 {
		t.Fatalf("restored id/index mismatch")
	}
	msg, err := restored.Encrypt([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	share, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInboundSession(share)
	if err != nil {
		t.Fatal(err)
	}
	// Original session key was exported at index 0; inbound can still decrypt index 1.
	pt, idx, err := in.Decrypt(msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "two" || idx != 1 {
		t.Fatalf("got %q idx %d", pt, idx)
	}
	inBlob, err := in.Pickle(key)
	if err != nil {
		t.Fatal(err)
	}
	in2, err := UnpickleInbound(key, inBlob)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in2.Decrypt(msg); err != ErrReplay {
		t.Fatalf("pickled replay: %v", err)
	}
	if _, err := UnpickleOutbound([]byte("nope"), blob); err == nil {
		t.Fatal("wrong key should fail")
	}
}

func TestBadMACRejected(t *testing.T) {
	out, err := NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	share, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInboundSession(share)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := out.Encrypt([]byte("mac"))
	if err != nil {
		t.Fatal(err)
	}
	msg[len(msg)-signatureLength-1] ^= 0xff
	if _, _, err := in.Decrypt(msg); err == nil {
		t.Fatal("expected MAC or signature failure")
	}
}

func TestUnknownIndexBeforeShare(t *testing.T) {
	out, err := NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	early, err := out.Encrypt([]byte("early"))
	if err != nil {
		t.Fatal(err)
	}
	share, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInboundSession(share)
	if err != nil {
		t.Fatal(err)
	}
	if in.FirstKnownIndex() != 1 {
		t.Fatalf("first known %d", in.FirstKnownIndex())
	}
	if _, idx, err := in.Decrypt(early); err != ErrUnknownIndex || idx != 0 {
		t.Fatalf("early decrypt: idx=%d err=%v", idx, err)
	}
	later, err := out.Encrypt([]byte("later"))
	if err != nil {
		t.Fatal(err)
	}
	pt, idx, err := in.Decrypt(later)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "later" || idx != 1 {
		t.Fatalf("got %q idx %d", pt, idx)
	}
	foreign, err := NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	other, err := foreign.Encrypt([]byte("nope"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Decrypt(other); err == nil {
		t.Fatal("foreign session must fail")
	}
}

func FuzzDecrypt(f *testing.F) {
	f.Add([]byte{0x03, 0x08, 0x00})
	f.Add([]byte("not-a-megolm-message"))
	raw, _ := Decode(libolmMessage)
	f.Add(raw)
	in, err := NewInboundSession(libolmSessionKey)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		clone, err := NewInboundSession(libolmSessionKey)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = clone.Decrypt(data)
		_, _, _ = in.Decrypt(append([]byte(nil), data...))
		_, _ = ImportInboundSession(Encode(data))
		_, _ = NewInboundSession(Encode(data))
	})
}

func TestSessionKeyLength(t *testing.T) {
	out, err := NewOutboundSession()
	if err != nil {
		t.Fatal(err)
	}
	share, err := out.SessionKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Decode(share)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != sessionKeyLength || raw[0] != sessionKeyVersion {
		t.Fatalf("session key format %d %d", len(raw), raw[0])
	}
	_ = crypto.AlgorithmMegolm
}
