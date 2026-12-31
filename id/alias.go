package id

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// RoomAlias is a Matrix room alias of the form #localpart:domain.
type RoomAlias string

// String returns the room alias as a string.
func (a RoomAlias) String() string { return string(a) }

// Localpart returns the alias localpart, or empty if malformed.
func (a RoomAlias) Localpart() string {
	s := string(a)
	if !strings.HasPrefix(s, "#") {
		return ""
	}
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return ""
	}
	return s[1:i]
}

// Domain returns the alias domain, or empty if malformed.
func (a RoomAlias) Domain() ServerName {
	s := string(a)
	i := strings.IndexByte(s, ':')
	if i < 0 || i+1 >= len(s) {
		return ""
	}
	return ServerName(s[i+1:])
}

// ParseRoomAlias parses a room alias.
func ParseRoomAlias(s string) (RoomAlias, error) {
	if !strings.HasPrefix(s, "#") {
		return "", fmt.Errorf("id: room alias must start with #")
	}
	if len(s) > maxIDBytes {
		return "", fmt.Errorf("id: room alias longer than %d bytes", maxIDBytes)
	}
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("id: room alias is not valid UTF-8")
	}
	rest := s[1:]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return "", fmt.Errorf("id: room alias missing domain")
	}
	local := rest[:colon]
	domain := rest[colon+1:]
	if _, err := parseDomain(domain); err != nil {
		return "", fmt.Errorf("id: room alias domain: %w", err)
	}
	for _, r := range local {
		if r == ':' || r == 0 || isSurrogate(r) {
			return "", fmt.Errorf("id: room alias localpart contains invalid character")
		}
	}
	return RoomAlias(s), nil
}
