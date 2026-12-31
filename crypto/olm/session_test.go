package olm

import (
	"bytes"
	"testing"

	"github.com/IMetZach/matcha/crypto"
)

func pair(t *testing.T) (*crypto.Account, *crypto.Account, *Session, *Session) {
	t.Helper()
	alice, err := crypto.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.GenerateOneTimeKeys(1); err != nil {
		t.Fatal(err)
	}
	otk := bob.OneTimeKeys()[0]
	aliceSess, err := NewOutboundSession(alice, bob.Curve25519Public(), otk.Public)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := aliceSess.Encrypt([]byte("It's a secret to everybody"))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Type != MessageTypePreKey {
		t.Fatalf("first message type %d", msg.Type)
	}
	bobSess, pt, err := NewInboundSession(bob, msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "It's a secret to everybody" {
		t.Fatalf("plaintext %q", pt)
	}
	bob.RemoveOneTimeKey(otk.Public)
	if aliceSess.ID() != bobSess.ID() {
		t.Fatalf("session ids differ: %s vs %s", aliceSess.ID(), bobSess.ID())
	}
	return alice, bob, aliceSess, bobSess
}

func TestPreKeyAndNormalRoundTrip(t *testing.T) {
	_, _, alice, bob := pair(t)
	reply, err := bob.Encrypt([]byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	if reply.Type != MessageTypeNormal {
		t.Fatalf("bob message type %d", reply.Type)
	}
	got, err := alice.Decrypt(reply)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "reply" {
		t.Fatalf("got %q", got)
	}
	next, err := alice.Encrypt([]byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if next.Type != MessageTypeNormal {
		t.Fatalf("alice follow-up type %d", next.Type)
	}
	got, err = bob.Decrypt(next)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Fatalf("got %q", got)
	}
}

func TestOutOfOrderDecrypt(t *testing.T) {
	_, _, alice, bob := pair(t)
	reply, err := bob.Encrypt([]byte("establish"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Decrypt(reply); err != nil {
		t.Fatal(err)
	}
	m1, err := alice.Encrypt([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	m2, err := alice.Encrypt([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	m3, err := alice.Encrypt([]byte("three"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := bob.Decrypt(m3)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "three" {
		t.Fatalf("got %q", got)
	}
	got, err = bob.Decrypt(m1)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "one" {
		t.Fatalf("got %q", got)
	}
	got, err = bob.Decrypt(m2)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "two" {
		t.Fatalf("got %q", got)
	}
}

func TestFallbackKeySession(t *testing.T) {
	alice, err := crypto.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.GenerateFallbackKey(); err != nil {
		t.Fatal(err)
	}
	fb, _ := bob.FallbackKey()
	sess, err := NewOutboundSession(alice, bob.Curve25519Public(), fb.Public)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := sess.Encrypt([]byte("fallback"))
	if err != nil {
		t.Fatal(err)
	}
	in, pt, err := NewInboundSession(bob, msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "fallback" || in == nil {
		t.Fatalf("pt=%q", pt)
	}
}

func TestBadMACRejected(t *testing.T) {
	_, _, alice, bob := pair(t)
	reply, err := bob.Encrypt([]byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Decrypt(reply); err != nil {
		t.Fatal(err)
	}
	msg, err := alice.Encrypt([]byte("mac"))
	if err != nil {
		t.Fatal(err)
	}
	msg.Body[len(msg.Body)-1] ^= 0xff
	if _, err := bob.Decrypt(msg); err == nil {
		t.Fatal("expected MAC failure")
	}
}

func TestMatchesInbound(t *testing.T) {
	alice, err := crypto.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.GenerateOneTimeKeys(1); err != nil {
		t.Fatal(err)
	}
	otk := bob.OneTimeKeys()[0]
	out, err := NewOutboundSession(alice, bob.Curve25519Public(), otk.Public)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := out.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	in, _, err := NewInboundSession(bob, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !in.MatchesInbound(msg) {
		t.Fatal("session should match its pre-key message")
	}
	msg2, err := out.Encrypt([]byte("hello2"))
	if err != nil {
		t.Fatal(err)
	}
	if !in.MatchesInbound(msg2) {
		t.Fatal("second pre-key should match")
	}
	got, err := in.Decrypt(msg2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("hello2")) {
		t.Fatalf("got %q", got)
	}
}

func TestSessionPickleContinuesRatchet(t *testing.T) {
	_, _, alice, bob := pair(t)
	reply, err := bob.Encrypt([]byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Decrypt(reply); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x33}, 32)
	blob, err := alice.Pickle(key)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnpickleSession(key, blob)
	if err != nil {
		t.Fatal(err)
	}
	next, err := restored.Encrypt([]byte("after pickle"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := bob.Decrypt(next)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "after pickle" {
		t.Fatalf("got %q", got)
	}
	if _, err := UnpickleSession([]byte("nope"), blob); err == nil {
		t.Fatal("wrong key should fail")
	}
}

func TestVarintRoundTrip(t *testing.T) {
	for _, v := range []uint64{0, 1, 127, 128, 300, 1 << 20} {
		enc := appendUvarint(nil, v)
		got, n, err := readUvarint(enc)
		if err != nil || n != len(enc) || got != v {
			t.Fatalf("varint %d: got %d n=%d err=%v", v, got, n, err)
		}
	}
}

func FuzzDecrypt(f *testing.F) {
	f.Add([]byte{0x03, 0x00})
	f.Add([]byte("not-an-olm-message"))
	alice, _ := crypto.NewAccount()
	bob, _ := crypto.NewAccount()
	_ = bob.GenerateOneTimeKeys(1)
	otk := bob.OneTimeKeys()[0]
	sess, _ := NewOutboundSession(alice, bob.Curve25519Public(), otk.Public)
	msg, _ := sess.Encrypt([]byte("seed"))
	f.Add(msg.Body)
	in, _, _ := NewInboundSession(bob, msg)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = in.Decrypt(Message{Type: MessageTypeNormal, Body: data})
		_, _ = in.Decrypt(Message{Type: MessageTypePreKey, Body: data})
		_, _, _ = NewInboundSession(bob, Message{Type: MessageTypePreKey, Body: data})
	})
}
