package event

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecodeClientEvent(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "member.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Type != TypeMember {
		t.Fatalf("type = %q", ev.Type)
	}
	if !ev.IsState() {
		t.Fatal("member event should be state")
	}
	if ev.StateKeyValue() != "@user:example.org" {
		t.Fatalf("state_key = %q", ev.StateKeyValue())
	}
	if ev.ContentString("membership") != MembershipJoin {
		t.Fatalf("membership = %q", ev.ContentString("membership"))
	}
	if err := ev.ValidateIDs(); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyStateKeyIsState(t *testing.T) {
	raw := []byte(`{"type":"m.room.name","state_key":"","content":{"name":"Hall"},"event_id":"$abc:example.org","sender":"@a:example.org","origin_server_ts":1}`)
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	if !ev.IsState() {
		t.Fatal("empty state_key still marks a state event")
	}
	out, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"state_key":""`) {
		t.Fatalf("marshal dropped empty state_key: %s", out)
	}
}

func TestMessageEventOmitsStateKey(t *testing.T) {
	raw := []byte(`{"type":"m.room.message","content":{"body":"hi","msgtype":"m.text"},"event_id":"$m:example.org","sender":"@a:example.org","origin_server_ts":1}`)
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.IsState() {
		t.Fatal("message event is not state")
	}
}

func TestStrippedState(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "stripped.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s StrippedState
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if err := s.ValidateStripped(); err != nil {
		t.Fatal(err)
	}
	if s.Type != TypeName || s.StateKey != "" {
		t.Fatalf("stripped = %+v", s)
	}
}

func TestValidateRejectsOversizedType(t *testing.T) {
	ev := Event{Type: strings.Repeat("a", MaxTypeBytes+1)}
	if err := ev.ValidateIDs(); err == nil {
		t.Fatal("expected type size error")
	}
}

func TestValidateRejectsOversizedStateKey(t *testing.T) {
	key := strings.Repeat("k", MaxStateKeyBytes+1)
	ev := Event{Type: TypeMember, StateKey: &key, Sender: "@a:example.org"}
	if err := ev.ValidateIDs(); err == nil {
		t.Fatal("expected state_key size error")
	}
}

func TestCloneIndependent(t *testing.T) {
	raw := []byte(`{"type":"m.room.member","state_key":"@a:example.org","content":{"membership":"join"},"event_id":"$e:example.org","sender":"@a:example.org"}`)
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	cl := ev.Clone()
	cl.Content[0] = 'x'
	*cl.StateKey = "@b:example.org"
	if ev.Content[0] == 'x' {
		t.Fatal("clone shares content")
	}
	if ev.StateKeyValue() != "@a:example.org" {
		t.Fatal("clone shares state_key")
	}
}
