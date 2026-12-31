package id

import (
	"fmt"
	"strings"
)

// RoomID is a Matrix room identifier. Some room versions include a domain
// (!opaque:domain); later versions omit it (!opaque).
type RoomID string

// String returns the room ID as a string.
func (r RoomID) String() string { return string(r) }

// Domain returns the domain if the room ID includes one.
func (r RoomID) Domain() ServerName {
	s := string(r)
	i := strings.IndexByte(s, ':')
	if i < 0 || i+1 >= len(s) {
		return ""
	}
	return ServerName(s[i+1:])
}

// ParseRoomID parses a room ID. Clients treat room IDs as opaque; this
// checks the sigil, length, UTF-8, and optional domain form.
func ParseRoomID(s string) (RoomID, error) {
	if err := parseOpaqueID(s, '!', true); err != nil {
		return "", fmt.Errorf("id: room ID: %w", err)
	}
	return RoomID(s), nil
}
