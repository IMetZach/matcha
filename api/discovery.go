package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const maxWellKnownRedirects = 10

// HomeserverInfo is the m.homeserver or m.identity_server object.
type HomeserverInfo struct {
	BaseURL string `json:"base_url"`
}

// DiscoveryInformation is the JSON body of /.well-known/matrix/client
// and the optional well_known field on login.
type DiscoveryInformation struct {
	Homeserver     *HomeserverInfo            `json:"m.homeserver"`
	IdentityServer *HomeserverInfo            `json:"m.identity_server,omitempty"`
	Extra          map[string]json.RawMessage `json:"-"`
}

// WellKnownResult is the outcome of client well-known discovery.
type WellKnownResult struct {
	// Ignored is true when the well-known resource returned 404.
	Ignored bool
	Info    *DiscoveryInformation
}

// FetchWellKnown GETs wellKnownURL, following 30x redirects and rejecting loops.
func (c *Client) FetchWellKnown(ctx context.Context, wellKnownURL string) (*WellKnownResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	client := c.redirectSafeClient()
	current := wellKnownURL
	seen := map[string]struct{}{}

	for hop := 0; hop <= maxWellKnownRedirects; hop++ {
		if _, ok := seen[current]; ok {
			return nil, fmt.Errorf("api: well-known redirect loop at %s", current)
		}
		seen[current] = struct{}{}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)

		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("api: well-known: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("api: well-known body: %w", readErr)
		}

		if isRedirect(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			if loc == "" {
				return nil, fmt.Errorf("api: well-known redirect missing Location")
			}
			next, err := resolveRedirect(current, loc)
			if err != nil {
				return nil, err
			}
			current = next
			continue
		}

		if resp.StatusCode == http.StatusNotFound {
			return &WellKnownResult{Ignored: true}, nil
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("api: well-known HTTP %d", resp.StatusCode)
		}
		if len(bytesTrimSpace(body)) == 0 {
			return nil, fmt.Errorf("api: well-known body is empty")
		}
		info, err := ParseDiscoveryInformation(body)
		if err != nil {
			return nil, err
		}
		return &WellKnownResult{Info: info}, nil
	}
	return nil, fmt.Errorf("api: well-known exceeded %d redirects", maxWellKnownRedirects)
}

// ParseDiscoveryInformation parses a well-known or login well_known object.
func ParseDiscoveryInformation(body []byte) (*DiscoveryInformation, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("api: well-known JSON: %w", err)
	}
	info := &DiscoveryInformation{Extra: map[string]json.RawMessage{}}
	if b, ok := raw["m.homeserver"]; ok {
		var hs HomeserverInfo
		if err := json.Unmarshal(b, &hs); err != nil {
			return nil, fmt.Errorf("api: m.homeserver: %w", err)
		}
		info.Homeserver = &hs
		delete(raw, "m.homeserver")
	}
	if b, ok := raw["m.identity_server"]; ok {
		var id HomeserverInfo
		if err := json.Unmarshal(b, &id); err != nil {
			return nil, fmt.Errorf("api: m.identity_server: %w", err)
		}
		info.IdentityServer = &id
		delete(raw, "m.identity_server")
	}
	for k, v := range raw {
		info.Extra[k] = v
	}
	return info, nil
}

// ValidateHomeserverURL parses raw as an HTTP(S) URL and strips a trailing slash.
func ValidateHomeserverURL(raw string) (string, error) {
	u, err := parseBaseURL(raw)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// WellKnownURL builds the well-known client discovery URL for a server name.
// scheme is typically "https"; tests may pass "http".
func WellKnownURL(scheme, serverName string) (string, error) {
	host, _, _ := splitHostPort(serverName)
	if host == "" {
		return "", fmt.Errorf("api: empty server name")
	}
	if scheme == "" {
		scheme = "https"
	}
	u := url.URL{
		Scheme: scheme,
		Host:   host,
		Path:   "/.well-known/matrix/client",
	}
	return u.String(), nil
}

func (c *Client) redirectSafeClient() *http.Client {
	base := c.httpClient
	clone := *base
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &clone
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func resolveRedirect(current, location string) (string, error) {
	base, err := url.Parse(current)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(location)
	if err != nil {
		return "", fmt.Errorf("api: well-known Location: %w", err)
	}
	return base.ResolveReference(ref).String(), nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func splitHostPort(serverName string) (host, port string, err error) {
	// Reuse the same split rules as identifier parsing without importing a cycle:
	// hostname extraction is duplicated in a small form here.
	s := serverName
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return s, "", nil
		}
		host = s[:end+1]
		rest := s[end+1:]
		if strings.HasPrefix(rest, ":") {
			return host, rest[1:], nil
		}
		return host, "", nil
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 && strings.Count(s, ":") == 1 {
		return s[:i], s[i+1:], nil
	}
	return s, "", nil
}
