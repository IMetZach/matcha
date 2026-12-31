package event

import (
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/IMetZach/matcha/id"
)

// Size limits from the Client-Server API. The 64 KiB cap applies to the
// federation encoding of a complete event.
const (
	MaxEventBytes    = 65536
	MaxStateKeyBytes = 255
	MaxTypeBytes     = 255
)

// Event is a Client-Server room event. Homeservers convert federation PDUs
// into this shape before returning them to clients. Event bodies are
// untrusted; callers must validate content before using it.
type Event struct {
	Content        json.RawMessage `json:"content"`
	EventID        string          `json:"event_id,omitempty"`
	OriginServerTS int64           `json:"origin_server_ts,omitempty"`
	RoomID         string          `json:"room_id,omitempty"`
	Sender         string          `json:"sender,omitempty"`
	// StateKey is a pointer so an empty state key is distinct from a
	// missing one. State events always include state_key; message events
	// omit it.
	StateKey *string     `json:"state_key,omitempty"`
	Type     string      `json:"type"`
	Unsigned Unsigned    `json:"unsigned,omitempty"`
	Sticky   *StickyData `json:"sticky,omitempty"`
	// Redacts is the target event ID on m.room.redaction in room
	// versions before 11. Version 11 and later put redacts in content.
	Redacts string `json:"redacts,omitempty"`
}

// StrippedState is a reduced state event used on invites, knocks, and
// other places a potential joiner sees a room before joining. Only
// sender, type, state_key, and content are present.
type StrippedState struct {
	Content  json.RawMessage `json:"content"`
	Sender   string          `json:"sender"`
	StateKey string          `json:"state_key"`
	Type     string          `json:"type"`
}

// Unsigned is optional extra information the homeserver attaches.
type Unsigned struct {
	Age                       int64           `json:"age,omitempty"`
	DelayID                   string          `json:"delay_id,omitempty"`
	Membership                string          `json:"membership,omitempty"`
	PrevContent               json.RawMessage `json:"prev_content,omitempty"`
	PrevSender                string          `json:"prev_sender,omitempty"`
	RedactedBecause           *Event          `json:"redacted_because,omitempty"`
	Relations                 json.RawMessage `json:"m.relations,omitempty"`
	ReplacesState             string          `json:"replaces_state,omitempty"`
	StickyDurationRemainingMS int64           `json:"sticky_duration_remaining_ms,omitempty"`
	TransactionID             string          `json:"transaction_id,omitempty"`
}

// StickyData marks a v1.20 sticky event.
type StickyData struct {
	DurationMS int64 `json:"duration_ms,omitempty"`
}

// IsState reports whether e is a state event (state_key is present).
func (e Event) IsState() bool {
	return e.StateKey != nil
}

// StateKeyValue returns the state key, or empty if this is not a state event.
func (e Event) StateKeyValue() string {
	if e.StateKey == nil {
		return ""
	}
	return *e.StateKey
}

// StateKeyPtr returns a pointer to key, including the empty string.
func StateKeyPtr(key string) *string {
	return &key
}

// Clone returns a deep copy of e.
func (e Event) Clone() Event {
	out := e
	if e.Content != nil {
		out.Content = append(json.RawMessage(nil), e.Content...)
	}
	if e.StateKey != nil {
		k := *e.StateKey
		out.StateKey = &k
	}
	if e.Unsigned.PrevContent != nil {
		out.Unsigned.PrevContent = append(json.RawMessage(nil), e.Unsigned.PrevContent...)
	}
	if e.Unsigned.RedactedBecause != nil {
		r := e.Unsigned.RedactedBecause.Clone()
		out.Unsigned.RedactedBecause = &r
	}
	if e.Unsigned.Relations != nil {
		out.Unsigned.Relations = append(json.RawMessage(nil), e.Unsigned.Relations...)
	}
	if e.Sticky != nil {
		s := *e.Sticky
		out.Sticky = &s
	}
	return out
}

// Clone returns a deep copy of s.
func (s StrippedState) Clone() StrippedState {
	out := s
	if s.Content != nil {
		out.Content = append(json.RawMessage(nil), s.Content...)
	}
	return out
}

// ValidateIDs checks identifier grammar and field size limits. It does
// not require every ClientEvent field, because sync timelines omit
// room_id and invite state is stripped.
func (e Event) ValidateIDs() error {
	if e.Type == "" {
		return fmt.Errorf("event: missing type")
	}
	if len(e.Type) > MaxTypeBytes {
		return fmt.Errorf("event: type longer than %d bytes", MaxTypeBytes)
	}
	if !utf8.ValidString(e.Type) {
		return fmt.Errorf("event: type is not valid UTF-8")
	}
	if e.EventID != "" {
		if _, err := id.ParseEventID(e.EventID); err != nil {
			return fmt.Errorf("event: event_id: %w", err)
		}
	}
	if e.RoomID != "" {
		if _, err := id.ParseRoomID(e.RoomID); err != nil {
			return fmt.Errorf("event: room_id: %w", err)
		}
	}
	if e.Sender != "" {
		if _, err := id.ParseUserID(e.Sender); err != nil {
			return fmt.Errorf("event: sender: %w", err)
		}
	}
	if e.StateKey != nil && len(*e.StateKey) > MaxStateKeyBytes {
		return fmt.Errorf("event: state_key longer than %d bytes", MaxStateKeyBytes)
	}
	return nil
}

// ValidateStripped checks stripped-state required fields and sizes.
func (s StrippedState) ValidateStripped() error {
	if s.Type == "" {
		return fmt.Errorf("event: stripped state missing type")
	}
	if len(s.Type) > MaxTypeBytes {
		return fmt.Errorf("event: type longer than %d bytes", MaxTypeBytes)
	}
	if len(s.StateKey) > MaxStateKeyBytes {
		return fmt.Errorf("event: state_key longer than %d bytes", MaxStateKeyBytes)
	}
	if s.Sender != "" {
		if _, err := id.ParseUserID(s.Sender); err != nil {
			return fmt.Errorf("event: sender: %w", err)
		}
	}
	return nil
}

// ContentMap decodes content into a map. Invalid JSON returns an error.
func (e Event) ContentMap() (map[string]any, error) {
	if len(e.Content) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(e.Content, &m); err != nil {
		return nil, fmt.Errorf("event: content: %w", err)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

// ContentString returns content[key] when it is a string.
func (e Event) ContentString(key string) string {
	m, err := e.ContentMap()
	if err != nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

// WithRoomID returns a copy of e with RoomID set. Sync timelines omit
// room_id on each event; callers fill it in from the surrounding room.
func (e Event) WithRoomID(roomID string) Event {
	out := e.Clone()
	if out.RoomID == "" {
		out.RoomID = roomID
	}
	return out
}
