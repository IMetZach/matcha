package id

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

func parseOpaqueID(s string, sigil byte, allowDomain bool) error {
	if len(s) == 0 || s[0] != sigil {
		return fmt.Errorf("must start with %c", sigil)
	}
	if len(s) > maxIDBytes {
		return fmt.Errorf("longer than %d bytes", maxIDBytes)
	}
	if len(s) == 1 {
		return fmt.Errorf("missing opaque part")
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("not valid UTF-8")
	}
	rest := s[1:]
	local, domain, hasDomain := rest, "", false
	if allowDomain {
		if i := strings.IndexByte(rest, ':'); i >= 0 {
			local = rest[:i]
			domain = rest[i+1:]
			hasDomain = true
		}
	} else if strings.ContainsRune(rest, ':') {
		return fmt.Errorf("must not contain ':'")
	}
	if local == "" {
		return fmt.Errorf("missing opaque part")
	}
	for _, r := range local {
		if r == 0 || isSurrogate(r) {
			return fmt.Errorf("contains invalid character")
		}
	}
	if hasDomain {
		if _, err := parseDomain(domain); err != nil {
			return fmt.Errorf("domain: %w", err)
		}
	}
	return nil
}
