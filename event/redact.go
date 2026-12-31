package event

import (
	"encoding/json"
	"strconv"
)

// RedactsID returns the event ID this redaction targets. Room versions
// before 11 use the top-level redacts field; version 11 and later use
// content.redacts. Either location is accepted on receive.
func (e Event) RedactsID() string {
	if e.Redacts != "" {
		return e.Redacts
	}
	return e.ContentString("redacts")
}

// Redact returns a copy of e with content keys stripped according to the
// room version redaction algorithm. Client-Server fields that the
// algorithm keeps (event_id, type, room_id, sender, state_key,
// origin_server_ts) stay in place. unsigned is reduced to
// redacted_because when that field is set.
func Redact(e Event, roomVersion string) Event {
	out := e.Clone()
	out.Content = redactContent(e, roomVersion)
	because := out.Unsigned.RedactedBecause
	out.Unsigned = Unsigned{}
	if because != nil {
		out.Unsigned.RedactedBecause = because
	}
	return out
}

func redactContent(e Event, roomVersion string) json.RawMessage {
	src, err := e.ContentMap()
	if err != nil {
		return json.RawMessage(`{}`)
	}
	if e.Type == TypeCreate && parseRoomVersion(roomVersion) >= 11 {
		b, err := json.Marshal(src)
		if err != nil {
			return json.RawMessage(`{}`)
		}
		return b
	}
	allowed := allowedRedactedKeys(e.Type, roomVersion)
	if allowed == nil && e.Type != TypeMember {
		return json.RawMessage(`{}`)
	}
	dst := map[string]any{}
	for _, key := range allowed {
		if v, ok := src[key]; ok {
			dst[key] = v
		}
	}
	if e.Type == TypeMember && parseRoomVersion(roomVersion) >= 11 {
		if raw, ok := src["third_party_invite"].(map[string]any); ok {
			if signed, ok := raw["signed"]; ok {
				dst["third_party_invite"] = map[string]any{"signed": signed}
			}
		}
	}
	b, err := json.Marshal(dst)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

func allowedRedactedKeys(eventType, roomVersion string) []string {
	v := parseRoomVersion(roomVersion)
	switch eventType {
	case TypeMember:
		keys := []string{"membership"}
		if v >= 9 {
			keys = append(keys, "join_authorised_via_users_server")
		}
		return keys
	case TypeCreate:
		if v >= 11 {
			return nil // all keys, handled by caller
		}
		return []string{"creator"}
	case TypeJoinRules:
		keys := []string{"join_rule"}
		if v >= 8 {
			keys = append(keys, "allow")
		}
		return keys
	case TypePowerLevels:
		keys := []string{"ban", "events", "events_default", "kick", "redact", "state_default", "users", "users_default"}
		if v >= 11 {
			keys = append(keys, "invite")
		}
		return keys
	case "m.room.aliases":
		if v <= 6 {
			return []string{"aliases"}
		}
		return nil
	case TypeHistoryVisibility:
		return []string{"history_visibility"}
	case TypeRedaction:
		if v >= 11 {
			return []string{"redacts"}
		}
		return nil
	default:
		return nil
	}
}

func parseRoomVersion(roomVersion string) int {
	if roomVersion == "" {
		return 1
	}
	n, err := strconv.Atoi(roomVersion)
	if err != nil || n < 1 {
		return 1
	}
	return n
}
