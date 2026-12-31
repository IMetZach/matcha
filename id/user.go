package id

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const maxIDBytes = 255

// UserID is a Matrix user identifier of the form @localpart:domain.
type UserID string

// String returns the user ID as a string.
func (u UserID) String() string { return string(u) }

// Localpart returns the localpart, or empty if the ID is malformed.
func (u UserID) Localpart() string {
	s := string(u)
	if !strings.HasPrefix(s, "@") {
		return ""
	}
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return ""
	}
	return s[1:i]
}

// Domain returns the server name, or empty if the ID is malformed.
func (u UserID) Domain() ServerName {
	s := string(u)
	i := strings.IndexByte(s, ':')
	if i < 0 || i+1 >= len(s) {
		return ""
	}
	return ServerName(s[i+1:])
}

// ParseUserID parses a user ID. Historical localparts are accepted: any
// non-surrogate Unicode code points except ':' and NUL, including the empty
// localpart.
func ParseUserID(s string) (UserID, error) {
	if err := validateUserID(s, false); err != nil {
		return "", err
	}
	return UserID(s), nil
}

// ParseUserIDStrict parses a user ID using the current localpart grammar.
func ParseUserIDStrict(s string) (UserID, error) {
	if err := validateUserID(s, true); err != nil {
		return "", err
	}
	return UserID(s), nil
}

// NewUserID builds a user ID from a localpart and domain using the strict grammar.
func NewUserID(localpart string, domain ServerName) (UserID, error) {
	return ParseUserIDStrict("@" + localpart + ":" + string(domain))
}

func validateUserID(s string, strict bool) error {
	if !strings.HasPrefix(s, "@") {
		return fmt.Errorf("id: user ID must start with @")
	}
	if len(s) > maxIDBytes {
		return fmt.Errorf("id: user ID longer than %d bytes", maxIDBytes)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("id: user ID is not valid UTF-8")
	}
	rest := s[1:]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return fmt.Errorf("id: user ID missing domain")
	}
	local := rest[:colon]
	domain := rest[colon+1:]
	if _, err := parseDomain(domain); err != nil {
		return fmt.Errorf("id: user ID domain: %w", err)
	}
	if strict {
		if local == "" {
			return fmt.Errorf("id: user ID localpart is empty")
		}
		for i := 0; i < len(local); i++ {
			if !strictUserIDChar(local[i]) {
				return fmt.Errorf("id: user ID localpart contains invalid character")
			}
		}
		return nil
	}
	for _, r := range local {
		if r == ':' || r == 0 || !utf8.ValidRune(r) || isSurrogate(r) {
			return fmt.Errorf("id: user ID localpart contains invalid character")
		}
	}
	return nil
}

func strictUserIDChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '=' || b == '-' || b == '/' || b == '+'
}

func isSurrogate(r rune) bool {
	return r >= 0xD800 && r <= 0xDFFF
}
