package id

import (
	"bytes"
	"testing"
)

func TestUnpaddedBase64(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", ""},
		{"f", "Zg"},
		{"fo", "Zm8"},
		{"foo", "Zm9v"},
		{"foob", "Zm9vYg"},
		{"fooba", "Zm9vYmE"},
		{"foobar", "Zm9vYmFy"},
	}
	for _, tc := range cases {
		got := EncodeUnpadded([]byte(tc.in))
		if got != tc.want {
			t.Errorf("EncodeUnpadded(%q) = %q, want %q", tc.in, got, tc.want)
		}
		dec, err := DecodeUnpadded(tc.want)
		if err != nil {
			t.Errorf("DecodeUnpadded(%q): %v", tc.want, err)
			continue
		}
		if !bytes.Equal(dec, []byte(tc.in)) {
			t.Errorf("DecodeUnpadded(%q) = %q, want %q", tc.want, dec, tc.in)
		}
	}
	padded, err := DecodeUnpadded("Zg==")
	if err != nil {
		t.Fatal(err)
	}
	if string(padded) != "f" {
		t.Fatalf("padded decode = %q", padded)
	}
	url := EncodeUnpaddedURL([]byte{0xfb, 0xff})
	if url != "-_8" {
		t.Fatalf("EncodeUnpaddedURL = %q, want -_8", url)
	}
	back, err := DecodeUnpaddedURL(url)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, []byte{0xfb, 0xff}) {
		t.Fatalf("url decode = %v", back)
	}
}

func TestParseServerName(t *testing.T) {
	ok := []string{
		"matrix.org",
		"matrix.org:8888",
		"1.2.3.4",
		"1.2.3.4:1234",
		"[1234:5678::abcd]",
		"[1234:5678::abcd]:5678",
		"localhost",
	}
	for _, s := range ok {
		got, err := ParseServerName(s)
		if err != nil {
			t.Errorf("ParseServerName(%q): %v", s, err)
			continue
		}
		if got.String() != s {
			t.Errorf("ParseServerName(%q) = %q", s, got)
		}
	}
	if sn, err := ParseServerName("matrix.org:8448"); err != nil {
		t.Fatal(err)
	} else if sn.Hostname() != "matrix.org" || sn.Port() != 8448 {
		t.Fatalf("host/port = %s %d", sn.Hostname(), sn.Port())
	}
	if sn, err := ParseServerName("[1234:5678::abcd]:5678"); err != nil {
		t.Fatal(err)
	} else if sn.Hostname() != "1234:5678::abcd" || sn.Port() != 5678 {
		t.Fatalf("ipv6 host/port = %s %d", sn.Hostname(), sn.Port())
	}

	bad := []string{
		"",
		"matrix.org:",
		"matrix.org:0",
		"matrix.org:99999",
		"1234:5678::abcd",
		"[not-ipv6]",
		"-bad.example",
		"bad-.example",
		"256.0.0.1",
	}
	for _, s := range bad {
		if _, err := ParseServerName(s); err == nil {
			t.Errorf("ParseServerName(%q) succeeded, want error", s)
		}
	}
}

func TestParseUserID(t *testing.T) {
	u, err := ParseUserID("@alice:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if u.Localpart() != "alice" || u.Domain() != "example.org" {
		t.Fatalf("parts = %q %q", u.Localpart(), u.Domain())
	}
	if _, err := ParseUserIDStrict("@alice:example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseUserID("@Alice:example.org"); err != nil {
		t.Fatal("historical uppercase localpart must be accepted")
	}
	if _, err := ParseUserIDStrict("@Alice:example.org"); err == nil {
		t.Fatal("strict parse should reject uppercase")
	}
	if _, err := ParseUserID("@:example.org"); err != nil {
		t.Fatal("historical empty localpart must be accepted")
	}
	if _, err := ParseUserIDStrict("@:example.org"); err == nil {
		t.Fatal("strict parse should reject empty localpart")
	}

	bad := []string{
		"alice:example.org",
		"@alice",
		"@alice:",
		"@alice:example.org/extra",
		"@" + string(make([]byte, 300)) + ":example.org",
	}
	for _, s := range bad {
		if _, err := ParseUserID(s); err == nil {
			t.Errorf("ParseUserID(%q) succeeded, want error", s)
		}
	}
}

func TestParseRoomAndEventIDs(t *testing.T) {
	if _, err := ParseRoomID("!opaque:example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRoomID("!NmRolesHashWithoutDomain"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRoomID("opaque:example.org"); err == nil {
		t.Fatal("missing sigil")
	}
	if _, err := ParseEventID("$event:example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEventID("$wWgmOSLawPIYFQgqWTxfyiHnxmGhkYsyVhOmSgISxiA"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEventID("$"); err == nil {
		t.Fatal("empty event id")
	}
}

func TestParseRoomAlias(t *testing.T) {
	a, err := ParseRoomAlias("#somewhere:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if a.Localpart() != "somewhere" || a.Domain() != "example.org" {
		t.Fatalf("alias parts = %q %q", a.Localpart(), a.Domain())
	}
	if _, err := ParseRoomAlias("somewhere:example.org"); err == nil {
		t.Fatal("missing sigil")
	}
	if _, err := ParseRoomAlias("#somewhere"); err == nil {
		t.Fatal("missing domain")
	}
}

func TestDeviceID(t *testing.T) {
	if _, err := ParseDeviceID("GHTYAJCE"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDeviceID(""); err == nil {
		t.Fatal("empty")
	}
	id, err := NewDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDeviceID(string(id)); err != nil {
		t.Fatal(err)
	}
	if len(id) != 16 {
		t.Fatalf("len = %d", len(id))
	}
}
