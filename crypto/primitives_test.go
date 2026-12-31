package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestHKDFSHA256RFC5869A1(t *testing.T) {
	// RFC 5869 Appendix A.1. Attribution: IETF RFC 5869.
	ikm := mustHex(t, "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	want := mustHex(t, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
	got, err := HKDFSHA256(ikm, salt, info, 42)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("HKDF mismatch\n got %x\nwant %x", got, want)
	}
}

func TestHKDFDefaultSaltMatchesZeroBytes(t *testing.T) {
	secret := bytes.Repeat([]byte{0x0b}, 22)
	a, err := HKDFSHA256(secret, nil, []byte("OLM_ROOT"), 64)
	if err != nil {
		t.Fatal(err)
	}
	b, err := HKDFSHA256(secret, make([]byte, sha256.Size), []byte("OLM_ROOT"), 64)
	if err != nil {
		t.Fatal(err)
	}
	c, err := HKDFSHA256(secret, []byte{0}, []byte("OLM_ROOT"), 64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) || !bytes.Equal(a, c) {
		t.Fatal("default HKDF salt is not equivalent to zero-byte salts under HMAC padding")
	}
}

func TestCurve25519ECDH(t *testing.T) {
	a, err := GenerateCurve25519()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateCurve25519()
	if err != nil {
		t.Fatal(err)
	}
	ab, err := a.ECDH(b.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	ba, err := b.ECDH(a.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, ba) {
		t.Fatal("ECDH shared secrets differ")
	}
	restored, err := Curve25519FromPrivate(a.PrivateBytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored.PublicBytes(), a.PublicBytes()) {
		t.Fatal("restored public key mismatch")
	}
}

func TestEd25519SignVerify(t *testing.T) {
	k, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("matcha")
	sig := k.Sign(msg)
	if !VerifyEd25519(k.PublicBytes(), msg, sig) {
		t.Fatal("signature did not verify")
	}
	if VerifyEd25519(k.PublicBytes(), []byte("other"), sig) {
		t.Fatal("wrong message verified")
	}
	restored, err := Ed25519FromPrivate(k.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored.PublicBytes(), k.PublicBytes()) {
		t.Fatal("restored ed25519 public mismatch")
	}
}

func TestAESCBCRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	iv := bytes.Repeat([]byte{2}, 16)
	pt := []byte("olm authenticated encryption")
	ct, err := AESCBCEncrypt(key, iv, pt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := AESCBCDecrypt(key, iv, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("got %q", got)
	}
	if _, err := AESCBCDecrypt(key, iv, ct[:len(ct)-1]); err == nil {
		t.Fatal("expected padding error")
	}
}

func TestOlmMessageKeysMAC(t *testing.T) {
	mk := bytes.Repeat([]byte{9}, 32)
	pt := []byte("It's a secret to everybody")
	ct, err := OlmEncrypt(mk, pt)
	if err != nil {
		t.Fatal(err)
	}
	framed := append([]byte{0x03}, ct...)
	mac, err := OlmMAC(mk, framed)
	if err != nil {
		t.Fatal(err)
	}
	if err := OlmVerifyMAC(mk, framed, mac); err != nil {
		t.Fatal(err)
	}
	mac[0] ^= 1
	if err := OlmVerifyMAC(mk, framed, mac); err != ErrBadMAC {
		t.Fatalf("got %v, want ErrBadMAC", err)
	}
	got, err := OlmDecrypt(mk, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("got %q", got)
	}
}

func TestCanonicalJSONSpecExamples(t *testing.T) {
	// Examples from the Matrix specification appendices (Apache-2.0).
	cases := []struct {
		in, want string
	}{
		{`{}`, `{}`},
		{`{"one": 1, "two": "Two"}`, `{"one":1,"two":"Two"}`},
		{`{"b":"2","a":"1"}`, `{"a":"1","b":"2"}`},
		{`{"a":"日本語"}`, `{"a":"日本語"}`},
		{`{"本":2,"日":1}`, `{"日":1,"本":2}`},
		{`{"a":"\u65E5"}`, `{"a":"日"}`},
		{`{"a":null}`, `{"a":null}`},
	}
	for _, tc := range cases {
		got, err := CanonicalJSONBytes([]byte(tc.in))
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("CanonicalJSON(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestSignJSONStripsSignatures(t *testing.T) {
	k, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{
		"key": "abc",
		"signatures": map[string]any{
			"@a:example.org": map[string]any{"ed25519:DEV": "sig"},
		},
		"unsigned": map[string]any{"x": 1},
	}
	sigB64, err := SignJSON(k, obj)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := DecodeEd25519Signature(sigB64)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(obj)
	if err := VerifyJSONBytes(k.PublicBytes(), raw, sig); err != nil {
		t.Fatal(err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
