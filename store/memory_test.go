package store

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

func stateEvent(typ, key, id string) event.Event {
	return event.Event{
		Type:     typ,
		StateKey: event.StateKeyPtr(key),
		EventID:  id,
		Sender:   "@alice:example.org",
		Content:  json.RawMessage(`{"ok":true}`),
	}
}

func msgEvent(id string) event.Event {
	return event.Event{
		Type:    "m.room.message",
		EventID: id,
		Sender:  "@alice:example.org",
		Content: json.RawMessage(`{"body":"` + id + `","msgtype":"m.text"}`),
	}
}

func TestTokenPersistence(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	tok, err := m.SyncToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "" {
		t.Fatalf("initial token = %q", tok)
	}
	if err := m.SetSyncToken(ctx, "s72595_4483_1934"); err != nil {
		t.Fatal(err)
	}
	tok, err = m.SyncToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "s72595_4483_1934" {
		t.Fatalf("token = %q", tok)
	}
}

func TestStateUpsertOrder(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	room := id.RoomID("!room:example.org")
	first := stateEvent(event.TypeName, "", "$name1:example.org")
	first.Content = json.RawMessage(`{"name":"One"}`)
	second := stateEvent(event.TypeName, "", "$name2:example.org")
	second.Content = json.RawMessage(`{"name":"Two"}`)
	if err := m.UpsertState(ctx, room, first); err != nil {
		t.Fatal(err)
	}
	if err := m.UpsertState(ctx, room, second); err != nil {
		t.Fatal(err)
	}
	got, err := m.StateEvent(ctx, room, event.TypeName, "")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.EventID != "$name2:example.org" {
		t.Fatalf("state = %+v", got)
	}
	if got.ContentString("name") != "Two" {
		t.Fatalf("name = %q", got.ContentString("name"))
	}
}

func TestTimelineApplyOrderAndDedup(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	room := id.RoomID("!room:example.org")
	if err := m.AppendTimeline(ctx, room, []event.Event{msgEvent("$a:example.org"), msgEvent("$b:example.org")}); err != nil {
		t.Fatal(err)
	}
	if err := m.AppendTimeline(ctx, room, []event.Event{msgEvent("$b:example.org"), msgEvent("$c:example.org")}); err != nil {
		t.Fatal(err)
	}
	got, err := m.RecentEvents(ctx, room, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("len = %d", len(got))
	}
	if got[0].EventID != "$a:example.org" || got[1].EventID != "$b:example.org" || got[2].EventID != "$c:example.org" {
		t.Fatalf("order = %v %v %v", got[0].EventID, got[1].EventID, got[2].EventID)
	}
	if err := m.PrependTimeline(ctx, room, []event.Event{msgEvent("$z:example.org"), msgEvent("$a:example.org")}); err != nil {
		t.Fatal(err)
	}
	got, err = m.RecentEvents(ctx, room, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].EventID != "$b:example.org" || got[1].EventID != "$c:example.org" {
		t.Fatalf("recent = %+v", got)
	}
	all, err := m.RecentEvents(ctx, room, 0)
	if err != nil {
		t.Fatal(err)
	}
	if all[0].EventID != "$z:example.org" {
		t.Fatalf("prepend first = %s", all[0].EventID)
	}
}

func TestAccountDataAndMembership(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	room := id.RoomID("!room:example.org")
	if err := m.SetAccountData(ctx, event.TypeDirect, json.RawMessage(`{"@bob:example.org":["!room:example.org"]}`)); err != nil {
		t.Fatal(err)
	}
	raw, err := m.AccountData(ctx, event.TypeDirect)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"@bob:example.org":["!room:example.org"]}` {
		t.Fatalf("account data = %s", raw)
	}
	if err := m.SetRoomAccountData(ctx, room, "m.fully_read", json.RawMessage(`{"event_id":"$a:example.org"}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.SetMembership(ctx, room, event.MembershipJoin); err != nil {
		t.Fatal(err)
	}
	mem, err := m.RoomMembership(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if mem != event.MembershipJoin {
		t.Fatalf("membership = %q", mem)
	}
	rooms, err := m.Rooms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rooms) != 1 || rooms[0] != room {
		t.Fatalf("rooms = %v", rooms)
	}
}

func TestConcurrentReaders(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	room := id.RoomID("!room:example.org")
	if err := m.AppendTimeline(ctx, room, []event.Event{msgEvent("$a:example.org")}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if _, err := m.RecentEvents(ctx, room, 10); err != nil {
					t.Errorf("read: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestReplaceEvent(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	room := id.RoomID("!room:example.org")
	orig := msgEvent("$a:example.org")
	if err := m.AppendTimeline(ctx, room, []event.Event{orig}); err != nil {
		t.Fatal(err)
	}
	redacted := orig.Clone()
	redacted.Content = json.RawMessage(`{}`)
	if err := m.ReplaceEvent(ctx, room, redacted); err != nil {
		t.Fatal(err)
	}
	got, err := m.Event(ctx, room, "$a:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || string(got.Content) != "{}" {
		t.Fatalf("replaced = %+v", got)
	}
}

func TestInviteState(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	room := id.RoomID("!inv:example.org")
	in := []event.StrippedState{{
		Type:     event.TypeName,
		Sender:   "@alice:example.org",
		StateKey: "",
		Content:  json.RawMessage(`{"name":"Invite"}`),
	}}
	if err := m.SetInviteState(ctx, room, in); err != nil {
		t.Fatal(err)
	}
	got, err := m.InviteState(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != event.TypeName {
		t.Fatalf("invite = %+v", got)
	}
}
