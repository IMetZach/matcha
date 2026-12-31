package matcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

type roomFake struct {
	mu      sync.Mutex
	state   map[string]map[string]json.RawMessage
	direct  json.RawMessage
	actions []string
	aliases []string
	roomID  string
	alias   string
	version string
}

func newRoomFake() *roomFake {
	return &roomFake{
		state:   map[string]map[string]json.RawMessage{},
		roomID:  "!room:example.org",
		alias:   "#hall:example.org",
		version: "12",
		aliases: []string{"#hall:example.org"},
	}
}

func (f *roomFake) put(typ, key string, content json.RawMessage) {
	if f.state[typ] == nil {
		f.state[typ] = map[string]json.RawMessage{}
	}
	f.state[typ][key] = content
}

func (f *roomFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(r.URL.Path, "/directory/room/") && r.Header.Get("Authorization") != "Bearer access" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/_matrix/client/v3/createRoom" && r.Method == http.MethodPost:
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if v, _ := req["room_version"].(string); v != "" {
			f.version = v
		}
		create, _ := json.Marshal(map[string]any{"room_version": f.version, "creator": "@alice:example.org"})
		f.put(event.TypeCreate, "", create)
		f.put(event.TypeMember, "@alice:example.org", json.RawMessage(`{"membership":"join"}`))
		f.put(event.TypePowerLevels, "", json.RawMessage(`{"users":{"@alice:example.org":100},"users_default":0,"events_default":0,"state_default":50,"ban":50,"kick":50,"redact":50,"invite":0}`))
		f.actions = append(f.actions, "create")
		_ = json.NewEncoder(w).Encode(map[string]string{"room_id": f.roomID})
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/join/"):
		f.actions = append(f.actions, "join:"+strings.TrimPrefix(r.URL.Path, "/_matrix/client/v3/join/"))
		_ = json.NewEncoder(w).Encode(map[string]string{"room_id": f.roomID})
	case strings.HasSuffix(r.URL.Path, "/leave"):
		f.actions = append(f.actions, "leave")
		_, _ = w.Write([]byte(`{}`))
	case strings.HasSuffix(r.URL.Path, "/forget"):
		f.actions = append(f.actions, "forget")
		_, _ = w.Write([]byte(`{}`))
	case strings.HasSuffix(r.URL.Path, "/invite"), strings.HasSuffix(r.URL.Path, "/kick"),
		strings.HasSuffix(r.URL.Path, "/ban"), strings.HasSuffix(r.URL.Path, "/unban"):
		parts := strings.Split(r.URL.Path, "/")
		f.actions = append(f.actions, parts[len(parts)-1])
		_, _ = w.Write([]byte(`{}`))
	case strings.Contains(r.URL.Path, "/state/"):
		f.handleState(w, r, body)
	case strings.Contains(r.URL.Path, "/directory/room/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"room_id": f.roomID, "servers": []string{"example.org"}})
	case strings.HasSuffix(r.URL.Path, "/aliases"):
		_ = json.NewEncoder(w).Encode(map[string]any{"aliases": f.aliases})
	case strings.Contains(r.URL.Path, "/account_data/m.direct"):
		if r.Method == http.MethodPut {
			f.direct = append(json.RawMessage(nil), body...)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if len(f.direct) == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND","error":"none"}`))
			return
		}
		_, _ = w.Write(f.direct)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func (f *roomFake) handleState(w http.ResponseWriter, r *http.Request, body []byte) {
	// /rooms/{id}/state/{type}/{key}
	idx := strings.Index(r.URL.Path, "/state/")
	rest := r.URL.Path[idx+len("/state/"):]
	parts := strings.SplitN(rest, "/", 2)
	typ := parts[0]
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	if r.Method == http.MethodPut {
		f.put(typ, key, append(json.RawMessage(nil), body...))
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": "$state:example.org"})
		return
	}
	if f.state[typ] == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND","error":"missing"}`))
		return
	}
	content, ok := f.state[typ][key]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND","error":"missing"}`))
		return
	}
	_, _ = w.Write(content)
}

func TestRoomMembershipAndState(t *testing.T) {
	fake := newRoomFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	rid, err := c.CreateRoom(ctx, CreateRoomOptions{Name: "Hall", RoomVersion: "12", Preset: "private_chat"})
	if err != nil {
		t.Fatal(err)
	}
	if rid != "!room:example.org" {
		t.Fatalf("room = %s", rid)
	}
	ver, err := c.RoomVersion(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if ver != "12" {
		t.Fatalf("version = %q", ver)
	}

	joined, err := c.Join(ctx, "#hall:example.org", nil)
	if err != nil {
		t.Fatal(err)
	}
	if joined != rid {
		t.Fatalf("join = %s", joined)
	}
	if _, err := c.Join(ctx, string(rid), []string{"example.org"}); err != nil {
		t.Fatal(err)
	}

	if err := c.SetRoomName(ctx, rid, "The Hall"); err != nil {
		t.Fatal(err)
	}
	name, err := c.RoomName(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if name != "The Hall" {
		t.Fatalf("name = %q", name)
	}
	if err := c.SetRoomTopic(ctx, rid, "tea"); err != nil {
		t.Fatal(err)
	}
	topic, err := c.RoomTopic(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if topic != "tea" {
		t.Fatalf("topic = %q", topic)
	}
	if err := c.SetJoinRules(ctx, rid, "invite"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetHistoryVisibility(ctx, rid, event.HistoryShared); err != nil {
		t.Fatal(err)
	}
	hv, err := c.HistoryVisibility(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if hv != event.HistoryShared {
		t.Fatalf("history = %q", hv)
	}
	if err := c.SetCanonicalAlias(ctx, rid, "#hall:example.org"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEncryption(ctx, rid, "m.megolm.v1.aes-sha2"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetRoomAvatar(ctx, rid, "mxc://example.org/abc"); err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	fake.put(event.TypeTombstone, "", json.RawMessage(`{"body":"upgraded","replacement_room":"!new:example.org"}`))
	fake.mu.Unlock()
	rep, err := c.Tombstone(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if rep != "!new:example.org" {
		t.Fatalf("replacement = %s", rep)
	}

	pl, err := c.PowerLevels(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if !pl.Creator || !pl.CanSend(event.TypeName, true) {
		t.Fatalf("power = %+v", pl)
	}
	if !pl.CanSend("m.room.message", false) {
		t.Fatal("creator should send messages")
	}

	alias, err := id.ParseRoomAlias("#hall:example.org")
	if err != nil {
		t.Fatal(err)
	}
	resolved, servers, err := c.ResolveAlias(ctx, alias)
	if err != nil {
		t.Fatal(err)
	}
	if resolved != rid || len(servers) != 1 {
		t.Fatalf("resolve = %s %v", resolved, servers)
	}
	listed, err := c.ListAliases(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0] != alias {
		t.Fatalf("aliases = %v", listed)
	}

	bob := id.UserID("@bob:example.org")
	if err := c.Invite(ctx, rid, bob); err != nil {
		t.Fatal(err)
	}
	if err := c.Kick(ctx, rid, bob); err != nil {
		t.Fatal(err)
	}
	if err := c.Ban(ctx, rid, bob); err != nil {
		t.Fatal(err)
	}
	if err := c.Unban(ctx, rid, bob); err != nil {
		t.Fatal(err)
	}
	if err := c.Leave(ctx, rid); err != nil {
		t.Fatal(err)
	}
	if err := c.Forget(ctx, rid); err != nil {
		t.Fatal(err)
	}

	if err := c.SetDirectRooms(ctx, map[id.UserID][]id.RoomID{bob: {rid}}); err != nil {
		t.Fatal(err)
	}
	direct, err := c.DirectRooms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(direct[bob]) != 1 || direct[bob][0] != rid {
		t.Fatalf("direct = %v", direct)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	want := []string{"create", "join:#hall:example.org", "join:!room:example.org", "invite", "kick", "ban", "unban", "leave", "forget"}
	if strings.Join(fake.actions, ",") != strings.Join(want, ",") {
		t.Fatalf("actions = %v", fake.actions)
	}
}

func TestJoinOlderRoomVersion(t *testing.T) {
	fake := newRoomFake()
	fake.version = "1"
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	rid, err := c.CreateRoom(context.Background(), CreateRoomOptions{RoomVersion: "1"})
	if err != nil {
		t.Fatal(err)
	}
	ver, err := c.RoomVersion(context.Background(), rid)
	if err != nil {
		t.Fatal(err)
	}
	if ver != "1" {
		t.Fatalf("version = %q", ver)
	}
}
