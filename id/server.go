package id

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
)

// ServerName is a Matrix homeserver name: hostname with an optional port.
type ServerName string

// String returns the server name as a string.
func (s ServerName) String() string { return string(s) }

// Hostname returns the hostname portion of the server name, without brackets
// around an IPv6 literal.
func (s ServerName) Hostname() string {
	host, _ := splitServerName(string(s))
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

// Port returns the explicit port, or 0 if none is present.
func (s ServerName) Port() int {
	_, port := splitServerName(string(s))
	if port == "" {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}

// ParseServerName parses a Matrix server name.
func ParseServerName(s string) (ServerName, error) {
	if s == "" {
		return "", fmt.Errorf("id: empty server name")
	}
	if len(s) > 255 {
		return "", fmt.Errorf("id: server name longer than 255 bytes")
	}
	host, port := splitServerName(s)
	if host == "" {
		return "", fmt.Errorf("id: server name missing hostname")
	}
	if err := validateHostname(host); err != nil {
		return "", err
	}
	if port != "" {
		if err := validatePort(port); err != nil {
			return "", err
		}
	}
	return ServerName(s), nil
}

func splitServerName(s string) (host, port string) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return s, ""
		}
		host = s[:end+1]
		rest := s[end+1:]
		if strings.HasPrefix(rest, ":") {
			return host, rest[1:]
		}
		return host, ""
	}
	// A colon after the last IPv4/DNS label is a port. IPv6 without brackets
	// is invalid in this grammar, so a single trailing :port is unambiguous
	// except for bare IPv6, which the hostname validator rejects.
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.Contains(s, "]") {
		maybePort := s[i+1:]
		if maybePort != "" && isAllDigits(maybePort) && strings.Count(s, ":") == 1 {
			return s[:i], maybePort
		}
	}
	return s, ""
}

func validatePort(port string) error {
	if port == "" || len(port) > 5 || !isAllDigits(port) {
		return fmt.Errorf("id: invalid server name port %q", port)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("id: invalid server name port %q", port)
	}
	return nil
}

func validateHostname(host string) error {
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return fmt.Errorf("id: unterminated IPv6 server name")
		}
		inner := host[1 : len(host)-1]
		ip := net.ParseIP(inner)
		if ip == nil || ip.To4() != nil {
			return fmt.Errorf("id: invalid IPv6 server name %q", host)
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return fmt.Errorf("id: IPv6 server name must use brackets")
		}
		return validateIPv4Literal(host)
	}
	if looksLikeIPv4(host) {
		return fmt.Errorf("id: invalid IPv4 server name %q", host)
	}
	return validateDNSName(host)
}

func looksLikeIPv4(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || !isAllDigits(p) {
			return false
		}
	}
	return true
}

func validateIPv4Literal(host string) error {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return fmt.Errorf("id: invalid IPv4 server name %q", host)
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 || !isAllDigits(p) {
			return fmt.Errorf("id: invalid IPv4 server name %q", host)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 {
			return fmt.Errorf("id: invalid IPv4 server name %q", host)
		}
	}
	return nil
}

func validateDNSName(host string) error {
	if host == "" || len(host) > 255 {
		return fmt.Errorf("id: invalid DNS server name %q", host)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return fmt.Errorf("id: invalid DNS server name %q", host)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("id: invalid DNS server name %q", host)
		}
		for i, r := range label {
			if r > unicode.MaxASCII {
				return fmt.Errorf("id: invalid DNS server name %q", host)
			}
			ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
			if !ok {
				return fmt.Errorf("id: invalid DNS server name %q", host)
			}
			if r == '-' && (i == 0 || i == len(label)-1) {
				return fmt.Errorf("id: invalid DNS server name %q", host)
			}
		}
	}
	return nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseDomain(domain string) (ServerName, error) {
	return ParseServerName(domain)
}
