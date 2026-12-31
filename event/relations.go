package event

import (
	"encoding/json"
	"strings"
)

// InReplyTo is the m.in_reply_to object on a rich reply.
type InReplyTo struct {
	EventID string `json:"event_id"`
}

// RelatesTo is content.m.relates_to. Replies may omit RelType and EventID
// and only set InReplyTo.
type RelatesTo struct {
	EventID       string     `json:"event_id,omitempty"`
	RelType       string     `json:"rel_type,omitempty"`
	Key           string     `json:"key,omitempty"`
	InReplyTo     *InReplyTo `json:"m.in_reply_to,omitempty"`
	IsFallingBack bool       `json:"is_falling_back,omitempty"`
}

// Mentions is content.m.mentions.
type Mentions struct {
	UserIDs []string `json:"user_ids,omitempty"`
	Room    bool     `json:"room,omitempty"`
}

// RelatesTo returns the parsed m.relates_to object, or nil if absent or invalid.
func (e Event) RelatesTo() *RelatesTo {
	m, err := e.ContentMap()
	if err != nil {
		return nil
	}
	raw, ok := m["m.relates_to"]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var rel RelatesTo
	if err := json.Unmarshal(b, &rel); err != nil {
		return nil
	}
	if rel.RelType == "" && rel.EventID == "" && (rel.InReplyTo == nil || rel.InReplyTo.EventID == "") {
		return nil
	}
	return &rel
}

// ReplyTo returns the replied-to event ID, or empty.
func (e Event) ReplyTo() string {
	rel := e.RelatesTo()
	if rel == nil || rel.InReplyTo == nil {
		return ""
	}
	return rel.InReplyTo.EventID
}

// RelType returns m.relates_to.rel_type, or empty.
func (e Event) RelType() string {
	rel := e.RelatesTo()
	if rel == nil {
		return ""
	}
	return rel.RelType
}

// RelEventID returns m.relates_to.event_id, or empty.
func (e Event) RelEventID() string {
	rel := e.RelatesTo()
	if rel == nil {
		return ""
	}
	return rel.EventID
}

// IsReplacement reports whether e is an m.replace edit.
func (e Event) IsReplacement() bool {
	return e.RelType() == RelReplace
}

// IsAnnotation reports whether e is an m.annotation (typically m.reaction).
func (e Event) IsAnnotation() bool {
	return e.RelType() == RelAnnotation
}

// AnnotationKey returns the annotation key, usually an emoji.
func (e Event) AnnotationKey() string {
	rel := e.RelatesTo()
	if rel == nil || rel.RelType != RelAnnotation {
		return ""
	}
	return rel.Key
}

// ThreadRoot returns the m.thread root event ID, or empty.
func (e Event) ThreadRoot() string {
	rel := e.RelatesTo()
	if rel == nil || rel.RelType != RelThread {
		return ""
	}
	return rel.EventID
}

// ReferenceTarget returns the m.reference target event ID, or empty.
func (e Event) ReferenceTarget() string {
	rel := e.RelatesTo()
	if rel == nil || rel.RelType != RelReference {
		return ""
	}
	return rel.EventID
}

// Mentions returns content.m.mentions, or nil if absent.
func (e Event) Mentions() *Mentions {
	m, err := e.ContentMap()
	if err != nil {
		return nil
	}
	raw, ok := m["m.mentions"]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var mentions Mentions
	if err := json.Unmarshal(b, &mentions); err != nil {
		return nil
	}
	return &mentions
}

// NewContent returns m.new_content from a replacement event.
func (e Event) NewContent() json.RawMessage {
	m, err := e.ContentMap()
	if err != nil {
		return nil
	}
	raw, ok := m["m.new_content"]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	return b
}

// ApplyReplacement returns a copy of original whose content is replaced by
// replacement.m.new_content, keeping original m.relates_to. Invalid
// replacements return original unchanged and false.
func ApplyReplacement(original, replacement Event) (Event, bool) {
	if !ValidReplacement(original, replacement) {
		return original, false
	}
	out := original.Clone()
	newContent := replacement.NewContent()
	var next map[string]any
	if err := json.Unmarshal(newContent, &next); err != nil || next == nil {
		return original, false
	}
	delete(next, "m.relates_to")
	origMap, err := original.ContentMap()
	if err == nil {
		if rel, ok := origMap["m.relates_to"]; ok {
			next["m.relates_to"] = rel
		}
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return original, false
	}
	out.Content = encoded
	return out, true
}

// ValidReplacement reports whether replacement may edit original.
func ValidReplacement(original, replacement Event) bool {
	if original.EventID == "" || replacement.RelType() != RelReplace {
		return false
	}
	if replacement.RelEventID() != original.EventID {
		return false
	}
	if original.RoomID != "" && replacement.RoomID != "" && original.RoomID != replacement.RoomID {
		return false
	}
	if original.Sender == "" || replacement.Sender == "" || original.Sender != replacement.Sender {
		return false
	}
	if original.Type != replacement.Type {
		return false
	}
	if original.IsState() || replacement.IsState() {
		return false
	}
	if original.IsReplacement() {
		return false
	}
	if len(replacement.NewContent()) == 0 {
		return false
	}
	return true
}

// StripReplyFallback removes the legacy quote prefix from a reply body and
// formatted_body, as clients SHOULD still do on receive.
func StripReplyFallback(body, formattedBody string) (string, string) {
	return stripBodyFallback(body), stripHTMLFallback(formattedBody)
}

func stripBodyFallback(body string) string {
	if body == "" {
		return body
	}
	lines := strings.Split(body, "\n")
	i := 0
	for i < len(lines) && strings.HasPrefix(lines[i], "> ") {
		i++
	}
	if i == 0 {
		return body
	}
	for i < len(lines) && lines[i] == "" {
		i++
	}
	return strings.Join(lines[i:], "\n")
}

func stripHTMLFallback(formatted string) string {
	const start = "<mx-reply>"
	const end = "</mx-reply>"
	if !strings.HasPrefix(formatted, start) {
		return formatted
	}
	i := strings.Index(formatted, end)
	if i < 0 {
		return formatted
	}
	return formatted[i+len(end):]
}
