package id

import "fmt"

// EventID is a Matrix event identifier. Some room versions include a domain
// ($opaque:domain); later versions omit it ($opaque).
type EventID string

// String returns the event ID as a string.
func (e EventID) String() string { return string(e) }

// ParseEventID parses an event ID. Clients treat event IDs as opaque; this
// checks the sigil, length, UTF-8, and optional domain form.
func ParseEventID(s string) (EventID, error) {
	if err := parseOpaqueID(s, '$', true); err != nil {
		return "", fmt.Errorf("id: event ID: %w", err)
	}
	return EventID(s), nil
}
