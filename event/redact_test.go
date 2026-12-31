package event

import (
	"encoding/json"
	"testing"
)

func TestRedactTableVersions1To12(t *testing.T) {
	msg := Event{
		Type:    TypeMessage,
		EventID: "$m:example.org",
		Sender:  "@a:example.org",
		RoomID:  "!r:example.org",
		Content: json.RawMessage(`{"body":"secret","msgtype":"m.text","m.relates_to":{"rel_type":"m.replace","event_id":"$o:example.org"}}`),
	}
	member := Event{
		Type:     TypeMember,
		EventID:  "$mem:example.org",
		Sender:   "@a:example.org",
		StateKey: StateKeyPtr("@a:example.org"),
		Content:  json.RawMessage(`{"membership":"join","displayname":"A","join_authorised_via_users_server":"@b:example.org","third_party_invite":{"signed":{"token":"t"},"display_name":"x"}}`),
	}
	create := Event{
		Type:     TypeCreate,
		EventID:  "$c:example.org",
		Sender:   "@a:example.org",
		StateKey: StateKeyPtr(""),
		Content:  json.RawMessage(`{"creator":"@a:example.org","room_version":"1","m.federate":true,"predecessor":{"room_id":"!old:example.org"}}`),
	}
	join := Event{
		Type:     TypeJoinRules,
		EventID:  "$j:example.org",
		Sender:   "@a:example.org",
		StateKey: StateKeyPtr(""),
		Content:  json.RawMessage(`{"join_rule":"restricted","allow":[{"type":"m.room_membership"}]}`),
	}
	pl := Event{
		Type:     TypePowerLevels,
		EventID:  "$p:example.org",
		Sender:   "@a:example.org",
		StateKey: StateKeyPtr(""),
		Content:  json.RawMessage(`{"ban":50,"invite":0,"users":{},"users_default":0,"events_default":0,"state_default":50,"kick":50,"redact":50,"events":{}}`),
	}
	aliases := Event{
		Type:     "m.room.aliases",
		EventID:  "$al:example.org",
		Sender:   "@a:example.org",
		StateKey: StateKeyPtr("example.org"),
		Content:  json.RawMessage(`{"aliases":["#a:example.org"]}`),
	}
	hist := Event{
		Type:     TypeHistoryVisibility,
		EventID:  "$h:example.org",
		Sender:   "@a:example.org",
		StateKey: StateKeyPtr(""),
		Content:  json.RawMessage(`{"history_visibility":"shared"}`),
	}
	redactEv := Event{
		Type:    TypeRedaction,
		EventID: "$rd:example.org",
		Sender:  "@a:example.org",
		Redacts: "$m:example.org",
		Content: json.RawMessage(`{"reason":"spam","redacts":"$m:example.org"}`),
	}

	for v := 1; v <= 12; v++ {
		ver := itoa(v)
		got := Redact(msg, ver)
		if string(got.Content) != "{}" {
			t.Fatalf("v%d message content = %s", v, got.Content)
		}

		got = Redact(member, ver)
		m, _ := got.ContentMap()
		if m["membership"] != "join" {
			t.Fatalf("v%d member membership dropped", v)
		}
		if _, ok := m["displayname"]; ok {
			t.Fatalf("v%d member displayname kept", v)
		}
		_, hasJoinAuth := m["join_authorised_via_users_server"]
		if v >= 9 && !hasJoinAuth {
			t.Fatalf("v%d missing join_authorised_via_users_server", v)
		}
		if v < 9 && hasJoinAuth {
			t.Fatalf("v%d kept join_authorised_via_users_server", v)
		}
		_, hasTPI := m["third_party_invite"]
		if v >= 11 && !hasTPI {
			t.Fatalf("v%d missing third_party_invite.signed", v)
		}
		if v < 11 && hasTPI {
			t.Fatalf("v%d kept third_party_invite", v)
		}

		got = Redact(create, ver)
		m, _ = got.ContentMap()
		if v >= 11 {
			if m["room_version"] != "1" || m["predecessor"] == nil {
				t.Fatalf("v%d create should keep all keys: %#v", v, m)
			}
		} else {
			if m["creator"] != "@a:example.org" {
				t.Fatalf("v%d create creator dropped", v)
			}
			if _, ok := m["room_version"]; ok {
				t.Fatalf("v%d create kept room_version", v)
			}
		}

		got = Redact(join, ver)
		m, _ = got.ContentMap()
		if m["join_rule"] != "restricted" {
			t.Fatalf("v%d join_rule dropped", v)
		}
		_, hasAllow := m["allow"]
		if v >= 8 && !hasAllow {
			t.Fatalf("v%d join_rules missing allow", v)
		}
		if v < 8 && hasAllow {
			t.Fatalf("v%d join_rules kept allow", v)
		}

		got = Redact(pl, ver)
		m, _ = got.ContentMap()
		if m["ban"] != float64(50) {
			t.Fatalf("v%d power ban dropped", v)
		}
		_, hasInvite := m["invite"]
		if v >= 11 && !hasInvite {
			t.Fatalf("v%d power_levels missing invite", v)
		}
		if v < 11 && hasInvite {
			t.Fatalf("v%d power_levels kept invite", v)
		}

		got = Redact(aliases, ver)
		m, _ = got.ContentMap()
		_, hasAliases := m["aliases"]
		if v <= 6 && !hasAliases {
			t.Fatalf("v%d aliases dropped", v)
		}
		if v >= 7 && hasAliases {
			t.Fatalf("v%d aliases kept", v)
		}

		got = Redact(hist, ver)
		if got.ContentString("history_visibility") != "shared" {
			t.Fatalf("v%d history_visibility dropped", v)
		}

		got = Redact(redactEv, ver)
		m, _ = got.ContentMap()
		_, hasRedacts := m["redacts"]
		if v >= 11 && !hasRedacts {
			t.Fatalf("v%d redaction missing content.redacts", v)
		}
		if v < 11 && hasRedacts {
			t.Fatalf("v%d redaction kept content.redacts", v)
		}
		if _, ok := m["reason"]; ok {
			t.Fatalf("v%d redaction kept reason", v)
		}
	}
}

func TestRedactsID(t *testing.T) {
	old := Event{Type: TypeRedaction, Redacts: "$a:example.org", Content: json.RawMessage(`{}`)}
	if old.RedactsID() != "$a:example.org" {
		t.Fatalf("top-level redacts = %q", old.RedactsID())
	}
	modern := Event{Type: TypeRedaction, Content: json.RawMessage(`{"redacts":"$b:example.org"}`)}
	if modern.RedactsID() != "$b:example.org" {
		t.Fatalf("content redacts = %q", modern.RedactsID())
	}
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return "1" + string(rune('0'+n-10))
}
